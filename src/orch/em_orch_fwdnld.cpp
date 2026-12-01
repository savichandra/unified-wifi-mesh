/************************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:

  Copyright 2025 RDK Management

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 **************************************************************************/

#include "em_orch_fwdnld.h"
#include <algorithm>
#include <new>
#include <utility>
#include <type_traits>

static_assert(std::is_nothrow_move_assignable<em_fwdnld_request_t>::value,
    "Admission must not allocate after reserving a request slot");

std::chrono::seconds em_orch_fwdnld_t::parse_lifecycle_timeout(const char *value) noexcept
{
    if (!value || !*value)
        return default_lifecycle_timeout;
    unsigned int seconds = 0;
    for (; *value; ++value) {
        if (*value < '0' || *value > '9')
            return default_lifecycle_timeout;
        const auto digit = static_cast<unsigned int>(*value - '0');
        if (seconds > (static_cast<unsigned int>(max_lifecycle_timeout.count()) - digit) / 10U)
            return default_lifecycle_timeout;
        seconds = seconds * 10U + digit;
    }
    const auto timeout = std::chrono::seconds(seconds);
    return timeout >= min_lifecycle_timeout && timeout <= max_lifecycle_timeout ?
        timeout : default_lifecycle_timeout;
}

em_orch_fwdnld_t::em_orch_fwdnld_t(std::chrono::seconds timeout) noexcept
    : m_lifecycle_timeout(timeout >= min_lifecycle_timeout && timeout <= max_lifecycle_timeout ?
        timeout : default_lifecycle_timeout)
{
}

static bool same_request(const em_fwdnld_request_t &a, const em_fwdnld_request_t &b)
{
    return a.request_id == b.request_id && a.manufacturer == b.manufacturer &&
        a.oui == b.oui && a.model == b.model && a.hardware_version == b.hardware_version &&
        a.target_version == b.target_version &&
        a.image_name == b.image_name && a.url == b.url &&
        a.checksum_algorithm == b.checksum_algorithm && a.checksum == b.checksum &&
        a.file_size == b.file_size && a.max_retries == b.max_retries &&
        a.auto_activate == b.auto_activate;
}

size_t em_orch_fwdnld_t::find_request(std::string_view id) const
{
    for (size_t i = 0; i < m_requests.size(); ++i) {
        if (m_requests[i].state != request_state::free && std::string_view(m_requests[i].request.request_id) == id)
            return i;
    }
    return m_requests.size();
}

em_fwdnld_admission_t em_orch_fwdnld_t::admit(em_fwdnld_request_t &&request, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t existing = find_request(request.request_id);
    if (existing != m_requests.size()) {
        return same_request(m_requests[existing].request, request) ?
            em_fwdnld_admission_t::duplicate : em_fwdnld_admission_t::conflict;
    }
    for (auto &slot : m_requests) {
        if (slot.state == request_state::free) {
            slot.request = std::move(request);
            slot.deadline = now + admission_ttl;
            slot.state = request_state::admitted;
            return em_fwdnld_admission_t::accepted;
        }
    }
    return em_fwdnld_admission_t::full;
}

bool em_orch_fwdnld_t::active(em_fwdnld_device_state_t state)
{
    using device_state = em_fwdnld_device_state_t;
    return state == device_state::reserved || state == device_state::request_sent ||
        state == device_state::service_accepted || state == device_state::path_dispatching ||
        state == device_state::path_request_sent || state == device_state::upgrade_active ||
        state == device_state::path_ack_timeout;
}

bool em_orch_fwdnld_t::has_active_devices(size_t parent) const
{
    for (const auto &device : m_devices) {
        if (device.parent == parent && active(device.state))
            return true;
    }
    return false;
}

bool em_orch_fwdnld_t::matches(const device_slot &device, const em_fwdnld_service_message_t &message)
{
    return device.agent == message.source && device.controller == message.destination &&
        device.transaction == message.transaction && device.message_id == message.message_id;
}

void em_orch_fwdnld_t::terminate(size_t index, clock::time_point now)
{
    for (auto &device : m_devices) {
        if (device.parent == index && active(device.state))
            device.state = em_fwdnld_device_state_t::cancelled;
    }
    m_requests[index].state = request_state::terminal;
    m_requests[index].deadline = now + retention;
}

em_orch_fwdnld_t::progress_t em_orch_fwdnld_t::process(clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    progress_t result{};
    // At most one notice per request slot per invocation. Fixed-size IDs avoid
    // allocations on the controller event thread. US-06 bounds IDs to 64 bytes.
    const auto record = [&result](const request_slot &slot, notice_kind kind) {
        auto &notice = result.notices[result.notice_count++];
        const auto count = std::min(slot.request.request_id.size(), notice.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, notice.request_id.begin());
        notice.kind = kind;
    };
    const auto record_device = [&result](const request_slot &slot, const device_slot &device) {
        auto &notice = result.device_notices[result.device_notice_count++];
        const auto count = std::min(slot.request.request_id.size(), notice.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, notice.request_id.begin());
        notice.agent = device.agent;
        notice.message_id = device.message_id;
        notice.state = device.state;
        notice.phase = device.phase;
    };
    for (size_t i = 0; i < m_requests.size(); ++i) {
        auto &slot = m_requests[i];
        if (slot.state == request_state::free)
            continue;
        if (slot.state == request_state::terminal) {
            if (now >= slot.deadline) {
                size_t released = 0;
                for (auto &device : m_devices) {
                    if (device.state != em_fwdnld_device_state_t::free && device.parent == i) {
                        device = device_slot{};
                        ++released;
                    }
                }
                record(slot, notice_kind::retention_expired);
                result.notices[result.notice_count - 1].released_devices = released;
                slot = request_slot{};
            }
        } else if (slot.state == request_state::awaiting_service) {
            using device_state = em_fwdnld_device_state_t;
            for (auto &device : m_devices) {
                if (device.parent != i)
                    continue;
                if (device.state == device_state::upgrade_active ||
                        device.state == device_state::path_ack_timeout) {
                    if (now < device.lifecycle_deadline)
                        continue;
                    device.state = (device.phase == em_fwdnld_phase_t::rebooting ||
                        device.phase == em_fwdnld_phase_t::upgrade_booted) ?
                        device_state::reboot_unconfirmed : device_state::upgrade_timeout;
                } else if (now < device.deadline) {
                    continue;
                } else if (device.state == device_state::request_sent) {
                    device.state = device_state::response_timeout;
                } else if (device.state == device_state::service_accepted ||
                        device.state == device_state::path_dispatching) {
                    device.state = device_state::handoff_timeout;
                } else if (device.state == device_state::path_request_sent) {
                    // F105 may have been lost after the Agent admitted the upgrade.
                    // Preserve the handshake timeout but retain the device reservation.
                    if (slot.request.auto_activate && now < device.lifecycle_deadline)
                        device.state = device_state::path_ack_timeout;
                    else
                        device.state = slot.request.auto_activate ?
                            device_state::upgrade_timeout : device_state::handoff_timeout;
                } else {
                    continue;
                }
                record_device(slot, device);
            }
            if (!has_active_devices(i))
                terminate(i, now);
        } else if (now >= slot.deadline) {
            if (slot.state != request_state::dispatching) {
                slot.selection = selection_t{};
                slot.selection.status = selection_status::expired;
            }
            terminate(i, now);
            record(slot, notice_kind::expired);
        } else if (slot.state == request_state::admitted) {
            // US-08 selects once. Later inventory/onboarding events never reopen it.
            slot.state = request_state::awaiting_inventory;
            record(slot, notice_kind::awaiting_inventory);
        }
    }
    return result;
}

bool em_orch_fwdnld_t::copy_request(std::string_view request_id, em_fwdnld_request_t &output, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::awaiting_inventory ||
        now >= m_requests[parent].deadline)
        return false;
    try {
        em_fwdnld_request_t copy(m_requests[parent].request);
        output = std::move(copy);
        return true;
    } catch (const std::bad_alloc &) {
        return false;
    }
}

bool em_orch_fwdnld_t::complete_selection(std::string_view request_id, const selection_t &selection, clock::time_point now)
{
    if (selection.count > selection.agents.size() || selection.remote_count > selection.agents.size() ||
        selection.count > selection.remote_count || selection.unavailable > selection.remote_count - selection.count ||
        (selection.status == selection_status::no_match && selection.unavailable != 0) ||
        (selection.status == selection_status::inventory_unavailable && selection.unavailable == 0) ||
        (selection.status != selection_status::matched && selection.status != selection_status::no_match &&
         selection.status != selection_status::capacity_exceeded &&
         selection.status != selection_status::inventory_unavailable) ||
        (selection.status == selection_status::matched) != (selection.count != 0)) {
        return false;
    }
    for (size_t i = 0; i < selection.count; ++i) {
        if (!em_fwdnld_valid_al_mac(selection.agents[i])) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (selection.agents[i] == selection.agents[j]) {
                return false;
            }
        }
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::awaiting_inventory ||
        now >= m_requests[parent].deadline) {
        return false;
    }
    // Never close a request that already owns a service transaction.
    for (const auto &device : m_devices) {
        if (device.parent == parent && device.state != em_fwdnld_device_state_t::free) {
            return false;
        }
    }
    auto &slot = m_requests[parent];
    slot.selection = selection;
    if (selection.status == selection_status::matched) {
        slot.state = request_state::dispatching;
    } else {
        terminate(parent, now);
    }
    return true;
}

bool em_orch_fwdnld_t::copy_selection(std::string_view request_id, selection_t &output,
    clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::terminal ||
        m_requests[parent].selection.status == selection_status::pending || now >= m_requests[parent].deadline) {
        return false;
    }
    output = m_requests[parent].selection;
    return true;
}

em_fwdnld_reservation_t em_orch_fwdnld_t::reserve_device(std::string_view request_id,
    const em_fwdnld_al_mac_t &agent, const em_fwdnld_al_mac_t &controller,
    const em_fwdnld_al_mac_t &colocated, const em_fwdnld_transaction_id_t &transaction,
    uint16_t message_id, clock::time_point now)
{
    if (!em_fwdnld_valid_al_mac(agent) || !em_fwdnld_valid_al_mac(controller) || !em_fwdnld_valid_al_mac(colocated) ||
        agent == controller || agent == colocated || message_id == 0 ||
        !em_fwdnld_valid_transaction_id(transaction))
        return em_fwdnld_reservation_t::invalid;

    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::dispatching ||
        now >= m_requests[parent].deadline)
        return em_fwdnld_reservation_t::not_ready;

    const auto &selection = m_requests[parent].selection;
    const auto end = selection.agents.begin() + static_cast<std::ptrdiff_t>(selection.count);
    if (std::find(selection.agents.begin(), end, agent) == end) {
        return em_fwdnld_reservation_t::invalid;
    }

    device_slot *available = nullptr;
    for (auto &device : m_devices) {
        if (device.state == em_fwdnld_device_state_t::free) {
            if (!available)
                available = &device;
            continue;
        }
        if (device.parent == parent && device.agent == agent)
            return em_fwdnld_reservation_t::duplicate;
        if (device.transaction == transaction)
            return em_fwdnld_reservation_t::invalid;
        if (device.agent == agent && active(device.state))
            return em_fwdnld_reservation_t::busy;
    }
    if (!available)
        return em_fwdnld_reservation_t::full;
    *available = device_slot{};
    available->parent = parent;
    available->agent = agent;
    available->transaction = transaction;
    available->controller = controller;
    available->message_id = message_id;
    available->state = em_fwdnld_device_state_t::reserved;
    return em_fwdnld_reservation_t::reserved;
}

bool em_orch_fwdnld_t::finish_device(std::string_view request_id, const em_fwdnld_al_mac_t &agent,
    const em_fwdnld_transaction_id_t &transaction, em_fwdnld_device_state_t outcome, clock::time_point now)
{
    if (outcome != em_fwdnld_device_state_t::request_sent && outcome != em_fwdnld_device_state_t::failed &&
        outcome != em_fwdnld_device_state_t::cancelled)
        return false;
    // Record a synchronous transport result even if the admission deadline elapsed.
    // All dispatch mutations run on the controller event thread.
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::dispatching)
        return false;
    for (auto &device : m_devices) {
        if (device.parent == parent && device.agent == agent && device.transaction == transaction &&
            device.state == em_fwdnld_device_state_t::reserved) {
            device.state = outcome;
            if (outcome == em_fwdnld_device_state_t::request_sent)
                device.deadline = now + response_timeout;
            return true;
        }
    }
    return false;
}

bool em_orch_fwdnld_t::complete_dispatch(std::string_view request_id, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::dispatching)
        return false;
    for (const auto &device : m_devices) {
        if (device.parent == parent && device.state == em_fwdnld_device_state_t::reserved)
            return false;
    }
    if (has_active_devices(parent))
        m_requests[parent].state = request_state::awaiting_service;
    else
        terminate(parent, now);
    return true;
}

em_orch_fwdnld_t::response_t em_orch_fwdnld_t::record_service_response(
    const em_fwdnld_service_message_t &message, clock::time_point now)
{
    using device_state = em_fwdnld_device_state_t;
    using service_status = em_fwdnld_service_status_t;
    response_t result{};
    if (message.kind != em_fwdnld_service_kind_t::response ||
            !em_fwdnld_valid_service_status(message.status)) {
        result.result = response_result::mismatch;
        return result;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &device : m_devices) {
        if (device.state == device_state::free || device.transaction != message.transaction)
            continue;
        auto &slot = m_requests[device.parent];
        const auto count = std::min(slot.request.request_id.size(), result.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, result.request_id.begin());
        if (!matches(device, message)) {
            result.result = response_result::mismatch;
        } else if (device.state == device_state::response_timeout ||
                device.state == device_state::handoff_timeout ||
                device.state == device_state::path_ack_timeout ||
                (device.state == device_state::request_sent && now >= device.deadline) ||
                ((device.state == device_state::service_accepted ||
                    device.state == device_state::path_dispatching ||
                    device.state == device_state::path_request_sent) && now >= device.deadline) ||
                (slot.state == request_state::terminal && now >= slot.deadline)) {
            result.result = response_result::expired;
        } else if (device.response_recorded) {
            result.result = device.response_status == message.status ? response_result::duplicate :
                response_result::mismatch;
        } else if (slot.state != request_state::awaiting_service || device.state != device_state::request_sent) {
            result.result = response_result::not_pending;
        } else {
            device.response_recorded = true;
            device.response_status = message.status;
            if (message.status == service_status::success) {
                device.state = device_state::service_accepted;
                device.deadline = now + handoff_timeout;
            } else if (message.status == service_status::already_current) {
                device.state = device_state::already_current;
            } else {
                device.state = device_state::service_rejected;
            }
            if (!has_active_devices(device.parent))
                terminate(device.parent, now);
            result.result = response_result::recorded;
        }
        return result;
    }
    return result;
}

bool em_orch_fwdnld_t::copy_service_request(const em_fwdnld_service_message_t &response,
    em_fwdnld_request_t &output, clock::time_point now)
{
    return copy_service_request_impl(response, output, false, now);
}

bool em_orch_fwdnld_t::claim_service_request(const em_fwdnld_service_message_t &response,
    em_fwdnld_request_t &output, clock::time_point now)
{
    return copy_service_request_impl(response, output, true, now);
}

bool em_orch_fwdnld_t::copy_service_request_impl(const em_fwdnld_service_message_t &response,
    em_fwdnld_request_t &output, bool claim, clock::time_point now)
{
    if (response.kind != em_fwdnld_service_kind_t::response ||
            response.status != em_fwdnld_service_status_t::success)
        return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &device : m_devices) {
        if (device.state != em_fwdnld_device_state_t::service_accepted ||
                now >= device.deadline || !matches(device, response) ||
                m_requests[device.parent].state != request_state::awaiting_service)
            continue;
        try {
            em_fwdnld_request_t copy(m_requests[device.parent].request);
            output = std::move(copy);
            if (claim)
                device.state = em_fwdnld_device_state_t::path_dispatching;
            return true;
        } catch (const std::bad_alloc &) {
            return false;
        }
    }
    return false;
}

bool em_orch_fwdnld_t::finish_path_request(const em_fwdnld_service_message_t &response,
    uint16_t path_mid, bool sent, clock::time_point now)
{
    using state = em_fwdnld_device_state_t;
    if (response.kind != em_fwdnld_service_kind_t::response ||
            response.status != em_fwdnld_service_status_t::success ||
            (sent && (path_mid == 0 || path_mid == response.message_id)))
        return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &device : m_devices) {
        if (device.state != state::path_dispatching ||
                !matches(device, response) || m_requests[device.parent].state != request_state::awaiting_service)
            continue;
        device.path_message_id = path_mid;
        device.state = sent ? state::path_request_sent : state::path_request_failed;
        if (sent && m_requests[device.parent].request.auto_activate)
            device.lifecycle_deadline = now + m_lifecycle_timeout;
        // Retain the original handoff deadline. The independent lifecycle
        // deadline begins when an activation-capable path request is submitted.
        if (!has_active_devices(device.parent))
            terminate(device.parent, now);
        return true;
    }
    return false;
}

em_orch_fwdnld_t::response_t em_orch_fwdnld_t::record_path_response(
    const em_fwdnld_service_message_t &message, clock::time_point now)
{
    using state = em_fwdnld_device_state_t;
    response_t result{};
    if (message.kind != em_fwdnld_service_kind_t::path_response ||
            !em_fwdnld_valid_path_status(message.path_status) || !message.message_id ||
            !message.service_message_id || message.message_id == message.service_message_id) {
        result.result = response_result::mismatch;
        return result;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &device : m_devices) {
        if (device.state == state::free || device.transaction != message.transaction)
            continue;
        auto &slot = m_requests[device.parent];
        const auto count = std::min(slot.request.request_id.size(), result.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, result.request_id.begin());
        if (device.agent != message.source || device.controller != message.destination ||
                device.message_id != message.service_message_id || device.path_message_id != message.message_id) {
            result.result = response_result::mismatch;
        } else if (device.state == state::handoff_timeout || device.state == state::path_ack_timeout ||
                (device.state == state::path_request_sent && now >= device.deadline) ||
                ((device.state == state::upgrade_active || device.state == state::upgrade_timeout ||
                    device.state == state::reboot_unconfirmed) && now >= device.lifecycle_deadline) ||
                (slot.state == request_state::terminal && now >= slot.deadline)) {
            result.result = response_result::expired;
        } else if (device.path_response_recorded) {
            result.result = device.path_response_status == message.path_status ?
                response_result::duplicate : response_result::mismatch;
        } else if (device.state == state::upgrade_active || device.state == state::upgrade_failed) {
            // A correlated F106 may precede F105 on the wire. Never regress an
            // observed upgrade or accept a contradictory negative response.
            if (message.path_status != em_fwdnld_path_status_t::accepted)
                result.result = response_result::mismatch;
            else if (now >= device.deadline)
                result.result = response_result::expired;
            else {
                device.path_response_recorded = true;
                device.path_response_status = message.path_status;
                result.result = response_result::recorded;
            }
        } else if (slot.state != request_state::awaiting_service || device.state != state::path_request_sent) {
            result.result = response_result::not_pending;
        } else {
            device.path_response_recorded = true;
            device.path_response_status = message.path_status;
            device.state = message.path_status != em_fwdnld_path_status_t::accepted ?
                state::path_rejected : (slot.request.auto_activate ? state::upgrade_active : state::path_accepted);
            if (!has_active_devices(device.parent))
                terminate(device.parent, now);
            result.result = response_result::recorded;
        }
        return result;
    }
    return result;
}

namespace {
// Failure codes correspond to the last successful stage at which they can
// occur. A delayed failure from an earlier stage must not release ownership.
unsigned int phase_failure_stage(em_fwdnld_phase_t phase)
{
    using p = em_fwdnld_phase_t;
    switch (phase) {
        case p::download_failed: return 1;
        case p::decompress_failed: return 3;
        case p::validation_failed: return 4;
        case p::flash_failed: return 5;
        case p::reboot_failed: return 7;
        case p::activation_failed: return 6;
        default: return 0;
    }
}
} // namespace

em_orch_fwdnld_t::notification_t em_orch_fwdnld_t::record_notification(
    const em_fwdnld_service_message_t &message, clock::time_point now)
{
    if (message.post_reboot)
        return record_postboot_notification(message, now);
    using state = em_fwdnld_device_state_t;
    using phase = em_fwdnld_phase_t;
    using result_t = notification_result;
    notification_t result{};
    if (message.kind != em_fwdnld_service_kind_t::notification ||
            !em_fwdnld_valid_phase(message.phase) || !message.message_id ||
            !message.service_message_id || !message.path_message_id ||
            message.service_message_id == message.path_message_id ||
            !em_fwdnld_valid_transaction_id(message.transaction)) {
        result.result = result_t::mismatch;
        return result;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &device : m_devices) {
        if (device.state == state::free || device.transaction != message.transaction)
            continue;
        auto &slot = m_requests[device.parent];
        const auto count = std::min(slot.request.request_id.size(), result.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, result.request_id.begin());
        if (device.agent != message.source || device.controller != message.destination ||
                device.message_id != message.service_message_id ||
                device.path_message_id != message.path_message_id) {
            result.result = result_t::mismatch;
        } else if ((slot.state == request_state::terminal && now >= slot.deadline) ||
                (device.lifecycle_deadline != clock::time_point{} && now >= device.lifecycle_deadline)) {
            result.result = result_t::expired;
        } else if (!slot.request.auto_activate) {
            result.result = result_t::not_pending;
        } else if (device.phase == message.phase) {
            result.result = result_t::duplicate;
        } else if (slot.state != request_state::awaiting_service ||
                (device.state != state::upgrade_active && device.state != state::path_request_sent &&
                 device.state != state::path_ack_timeout)) {
            result.result = result_t::not_pending;
        } else {
            const unsigned int next = static_cast<unsigned int>(message.phase);
            const unsigned int last = static_cast<unsigned int>(device.phase);
            const bool failure = next >= static_cast<unsigned int>(phase::download_failed);
            if (device.phase != phase::unknown &&
                    ((!failure && next < last) || (failure && phase_failure_stage(message.phase) < last))) {
                result.result = result_t::stale;
                return result;
            }
            device.phase = message.phase;
            device.notification_mid = message.message_id;
            device.last_observed = now;
            device.state = failure ? state::upgrade_failed : state::upgrade_active;
            if (!has_active_devices(device.parent))
                terminate(device.parent, now);
            result.result = result_t::recorded;
        }
        return result;
    }
    return result;
}

// Post-reboot F106 v2 notifications have no transaction ID or service/path
// MIDs. Correlate only with an *active* reservation that reached Rebooting,
// and verify the image identity against the original target firmware.
// Never accept a stale successful marker for a new download still flashing.
em_orch_fwdnld_t::notification_t em_orch_fwdnld_t::record_postboot_notification(
    const em_fwdnld_service_message_t &message, clock::time_point now)
{
    using state = em_fwdnld_device_state_t;
    using phase = em_fwdnld_phase_t;
    using result_t = notification_result;
    notification_t result{};
    if (!message.post_reboot || message.kind != em_fwdnld_service_kind_t::notification ||
            !em_fwdnld_postboot_phase(message.phase) || !message.message_id ||
            !em_fwdnld_valid_al_mac(message.source) ||
            !em_fwdnld_valid_al_mac(message.destination) ||
            !em_fwdnld_valid_text(message.target_version.data(), EM_FWDNLD_VERSION_MAX_LEN, true)) {
        result.result = result_t::mismatch;
        return result;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    device_slot *match = nullptr;
    for (auto &device : m_devices) {
        if (device.state == state::free || device.agent != message.source ||
                device.controller != message.destination)
            continue;
        const auto &slot = m_requests[device.parent];
        if (slot.state != request_state::awaiting_service || !slot.request.auto_activate ||
                (device.state != state::upgrade_active && device.state != state::path_ack_timeout))
            continue;
        if (match) {
            result.result = result_t::mismatch; // ambiguous AL identity
            return result;
        }
        match = &device;
    }
    if (!match)
        return result; // no active request: ignore historical NVRAM outcome
    auto &slot = m_requests[match->parent];
    const auto count = std::min(slot.request.request_id.size(), result.request_id.size() - 1);
    std::copy_n(slot.request.request_id.begin(), count, result.request_id.begin());
    if (match->lifecycle_deadline == clock::time_point{} ||
            now >= match->lifecycle_deadline) {
        result.result = result_t::expired;
        return result;
    }
    if (match->phase != phase::rebooting && match->phase != phase::upgrade_booted) {
        result.result = result_t::not_pending;
        return result;
    }
    if (match->phase == message.phase) {
        result.result = result_t::duplicate;
        return result;
    }
    const bool same_image = slot.request.target_version == message.target_version.data();
    if ((message.phase == phase::upgrade_rolled_back && same_image) ||
            (message.phase != phase::upgrade_rolled_back && !same_image)) {
        result.result = result_t::mismatch;
        return result;
    }
    if (message.phase == phase::upgrade_booted && match->phase != phase::rebooting) {
        result.result = result_t::stale;
        return result;
    }
    match->phase = message.phase;
    match->notification_mid = message.message_id;
    match->last_observed = now;
    if (message.phase == phase::upgrade_confirmed)
        match->state = state::upgrade_confirmed;
    else if (message.phase == phase::upgrade_rolled_back)
        match->state = state::upgrade_rolled_back;
    if (!has_active_devices(match->parent))
        terminate(match->parent, now);
    result.result = result_t::recorded;
    return result;
}

bool em_orch_fwdnld_t::copy_device_status(std::string_view request_id,
    const em_fwdnld_al_mac_t &agent, device_status_t &output)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto parent = find_request(request_id);
    if (parent == m_requests.size())
        return false;
    for (const auto &device : m_devices) {
        if (device.state == em_fwdnld_device_state_t::free || device.parent != parent ||
                device.agent != agent)
            continue;
        output = {device.state, device.phase, device.notification_mid,
            device.last_observed, device.lifecycle_deadline};
        return true;
    }
    return false;
}

bool em_orch_fwdnld_t::cancel_request(std::string_view request_id, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state == request_state::terminal)
        return false;
    for (const auto &device : m_devices) {
        if (device.parent == parent && (device.state == em_fwdnld_device_state_t::upgrade_active ||
                device.state == em_fwdnld_device_state_t::path_ack_timeout ||
                (device.state == em_fwdnld_device_state_t::path_request_sent &&
                 m_requests[parent].request.auto_activate)))
            return false; // no protocol abort; do not unlock an upgrade in flight
    }
    terminate(parent, now);
    return true;
}
