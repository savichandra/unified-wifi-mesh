// SPDX-License-Identifier: Apache-2.0

#include "em_configuration.h"
#include "em_orch_fwdnld.h"

#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {
using encode = em_fwdnld_encode_result_t;
using registry = em_orch_fwdnld_t;
using admission = em_fwdnld_admission_t;
using reservation = em_fwdnld_reservation_t;
using device_state = em_fwdnld_device_state_t;
using selection_status = registry::selection_status;

constexpr em_fwdnld_al_mac_t controller{{0x02, 0, 0, 0, 0, 1}};
constexpr em_fwdnld_al_mac_t agent_a{{0x02, 0, 0, 0, 0, 2}};
constexpr em_fwdnld_al_mac_t agent_b{{0x02, 0, 0, 0, 0, 3}};
constexpr em_fwdnld_transaction_id_t transaction_a{{1}};
constexpr em_fwdnld_transaction_id_t transaction_b{{2}};
constexpr auto t0 = registry::clock::time_point{};

em_fwdnld_request_t make_request(const char *id = "US08-1")
{
    em_fwdnld_request_t request{};
    request.request_id = id;
    request.manufacturer = "Example";
    request.oui = "D89C8E";
    request.model = "Extender";
    request.hardware_version = "1";
    request.current_version = "1.0";
    request.target_version = "2.0";
    request.image_name = "fw.bin";
    request.url = "https://example.invalid/fw.bin";
    request.checksum_algorithm = "SHA-256";
    request.checksum.resize(32);
    for (size_t i = 0; i < request.checksum.size(); ++i) {
        request.checksum[i] = static_cast<uint8_t>(i);
    }
    request.file_size = 0x01020304;
    request.max_retries = 3;
    request.auto_activate = true;
    return request;
}

uint16_t read_u16(const uint8_t *p)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

registry::selection_t select_one(const em_fwdnld_al_mac_t &agent)
{
    registry::selection_t selection{};
    selection.agents[0] = agent;
    selection.count = 1;
    selection.remote_count = 1;
    selection.status = selection_status::matched;
    return selection;
}

} // namespace

TEST(FwdnldService, ExactRequestAndResponseWireLayout)
{
    using kind = em_fwdnld_service_kind_t;
    using status = em_fwdnld_service_status_t;
    std::array<uint8_t, EM_FWDNLD_SERVICE_MAX_FRAME_SIZE> frame{};
    size_t size = 0;
    ASSERT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a,
        transaction_a, 0x1234, "5.2.0", frame.data(), frame.size(), size), encode::success);
    const std::array<uint8_t, 56> expected{{
        0x02,0,0,0,0,2, 0x02,0,0,0,0,1, 0x89,0x3a,
        0,0,0,4,0x12,0x34,0,0x80,
        0x0b,0,28,0xd8,0x9c,0x8e,0xf1,0x02,0x02,
        1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        5,'5','.','2','.','0',0,0,0
    }};
    ASSERT_EQ(size, expected.size());
    EXPECT_TRUE(std::equal(expected.begin(), expected.end(), frame.begin()));
    EXPECT_EQ(read_u16(frame.data() + 18), 0x1234U);
    em_fwdnld_service_message_t decoded{};
    ASSERT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::request);
    EXPECT_EQ(decoded.source, controller);
    EXPECT_EQ(decoded.destination, agent_a);
    EXPECT_EQ(decoded.message_id, 0x1234U);
    EXPECT_EQ(decoded.transaction, transaction_a);
    EXPECT_STREQ(decoded.target_version.data(), "5.2.0");
    ASSERT_EQ(em_configuration_t::create_fwdnld_service_response_msg(decoded.destination, decoded.source,
        decoded.transaction, decoded.message_id, status::success, frame.data(), frame.size(), size), encode::success);
    EXPECT_EQ(size, 51U);
    EXPECT_EQ(read_u16(frame.data() + 18), 0x1234U);
    EXPECT_EQ(read_u16(frame.data() + 23), 23U);
    EXPECT_EQ(read_u16(frame.data() + 28), 0xf103U);
    EXPECT_EQ(frame[30], 2U);
    EXPECT_EQ(frame[47], 0U);
    ASSERT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::response);
    EXPECT_EQ(decoded.source, agent_a);
    EXPECT_EQ(decoded.destination, controller);
    EXPECT_EQ(decoded.transaction, transaction_a);
    EXPECT_EQ(decoded.status, status::success);
    EXPECT_EQ(decoded.message_id, 0x1234U);
    // Ethernet may include padding after the EOM. No FCS is provided to this API.
    std::fill(frame.begin() + size, frame.begin() + 60, 0xa5);
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), 60, decoded), kind::response);
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), 61, decoded), kind::invalid);
}

TEST(FwdnldService, BoundedVersionAndNoPartialOutput)
{
    std::array<uint8_t, EM_FWDNLD_SERVICE_MAX_FRAME_SIZE> frame{};
    frame.fill(0xa5);
    const auto untouched = frame;
    size_t size = 999;
    const std::string maximum(EM_FWDNLD_VERSION_MAX_LEN, 'a');
    EXPECT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, transaction_a,
        1, maximum, frame.data(), frame.size() - 1, size), encode::insufficient_capacity);
    EXPECT_EQ(frame, untouched);
    EXPECT_EQ(size, 999U);
    for (const auto &invalid : {std::string{}, std::string("  "), std::string("a\0b", 3),
            maximum + "a", std::string("a\n")}) {
        EXPECT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, transaction_a,
            1, invalid, frame.data(), frame.size(), size), encode::invalid_input);
        EXPECT_EQ(frame, untouched);
        EXPECT_EQ(size, 999U);
    }
    ASSERT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, transaction_a,
        1, maximum, frame.data(), frame.size(), size), encode::success);
    EXPECT_EQ(size, 115U);
    em_fwdnld_service_message_t decoded{};
    ASSERT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded),
        em_fwdnld_service_kind_t::request);
    EXPECT_EQ(std::string(decoded.target_version.data()), maximum);
}

TEST(FwdnldService, RejectsMalformedAndIgnoresUnrelatedVendorTraffic)
{
    using kind = em_fwdnld_service_kind_t;
    using status = em_fwdnld_service_status_t;
    std::array<uint8_t, EM_FWDNLD_SERVICE_MAX_FRAME_SIZE> frame{};
    size_t size = 0;
    EXPECT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, controller, transaction_a,
        1, "2", frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, {},
        1, "2", frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, transaction_a,
        0, "2", frame.data(), frame.size(), size), encode::invalid_input);
    ASSERT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, transaction_a,
        1, "2", frame.data(), frame.size(), size), encode::success);
    em_fwdnld_service_message_t decoded{};
    decoded.message_id = 0xeeee;
    for (size_t len = 0; len < size; ++len) {
        const auto result = em_configuration_t::decode_fwdnld_service_msg(frame.data(), len, decoded);
        EXPECT_TRUE(result == kind::invalid || result == kind::not_service);
        EXPECT_EQ(decoded.message_id, 0xeeeeU);
    }
    const auto valid = frame;
    for (const auto offset : {14U, 15U, 20U, 21U, 24U, 30U, 47U, 49U}) {
        frame = valid;
        frame[offset] ^= 0x7f;
        EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::invalid);
        EXPECT_EQ(decoded.message_id, 0xeeeeU);
    }
    frame = valid;
    frame[48] = 0; // embedded NUL is not a valid firmware version
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::invalid);
    frame = valid;
    frame[25] ^= 0xff;
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::not_service);
    ASSERT_EQ(em_configuration_t::create_fwdnld_service_response_msg(agent_a, controller, transaction_a,
        1, status::already_current, frame.data(), frame.size(), size), encode::success);
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::response);
    EXPECT_EQ(decoded.status, status::already_current);
    frame[47] = 0xff;
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, decoded), kind::invalid);
}

TEST(FwdnldService, DeviceIdentityV2HasNoCapabilityOctet)
{
    const uint8_t oui[] = {0xd8, 0x9c, 0x8e};
    em_fwdnld_device_info_t identity{};
    std::strcpy(identity.manufacturer_oui, "AABBCC");
    std::strcpy(identity.hardware_version, "1.0");
    std::strcpy(identity.software_version, "5.2.0");
    std::array<uint8_t, EM_FWDNLD_DEVICE_INFO_MAX_WIRE_LEN> wire{};
    const auto len = em_fwdnld_encode_device_info(&identity, oui, wire.data(), wire.size());
    ASSERT_EQ(len, 19U);
    EXPECT_EQ(wire[5], 2U);
    EXPECT_EQ(wire[6], 0xaaU);
    EXPECT_EQ(wire[7], 0xbbU);
    EXPECT_EQ(wire[8], 0xccU);
    EXPECT_EQ(wire[9], 3U);
    em_fwdnld_device_info_t decoded{};
    ASSERT_TRUE(em_fwdnld_decode_device_info(wire.data(), len, oui, &decoded));
    EXPECT_STREQ(decoded.software_version, "5.2.0");
    wire[5] = 1;
    EXPECT_FALSE(em_fwdnld_decode_device_info(wire.data(), len, oui, &decoded));
}

namespace {
em_fwdnld_service_message_t make_response(const em_fwdnld_al_mac_t &agent = agent_a,
    const em_fwdnld_transaction_id_t &transaction = transaction_a, uint16_t mid = 0x1234,
    em_fwdnld_service_status_t status = em_fwdnld_service_status_t::success)
{
    em_fwdnld_service_message_t response{};
    response.kind = em_fwdnld_service_kind_t::response;
    response.source = agent;
    response.destination = controller;
    response.transaction = transaction;
    response.message_id = mid;
    response.status = status;
    return response;
}
} // namespace

TEST(FwdnldRegistry, SelectionRequiredAndDispatchIsOneShot)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    EXPECT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::not_ready);
    const auto progress = orch.process(t0);
    ASSERT_EQ(progress.notice_count, 1U);
    EXPECT_EQ(progress.notices[0].kind, registry::notice_kind::awaiting_inventory);
    EXPECT_EQ(orch.process(t0 + std::chrono::seconds(2)).notice_count, 0U);
    ASSERT_TRUE(orch.complete_selection("US08-1", select_one(agent_a), t0));
    EXPECT_EQ(orch.reserve_device("US08-1", agent_b, controller, controller, transaction_b, 0x1234, t0),
        reservation::invalid);
    EXPECT_EQ(orch.reserve_device("US08-1", agent_a, controller, agent_a, transaction_a, 0x1234, t0),
        reservation::invalid);
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::reserved);
    EXPECT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_b, 0x1234, t0),
        reservation::duplicate);
    EXPECT_FALSE(orch.complete_dispatch("US08-1", t0));
    EXPECT_FALSE(orch.finish_device("US08-1", agent_a, transaction_b, device_state::request_sent, t0));
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
    EXPECT_EQ(orch.process(t0 + std::chrono::seconds(1)).notice_count, 0U);
    EXPECT_FALSE(orch.complete_selection("US08-1", select_one(agent_b), t0));
    EXPECT_EQ(orch.admit(make_request(), t0), admission::duplicate);
    auto changed = make_request();
    changed.target_version = "3.0";
    EXPECT_EQ(orch.admit(std::move(changed), t0), admission::conflict);
    registry::selection_t selected{};
    EXPECT_FALSE(orch.copy_selection("US08-1", selected, t0));
    const auto response = make_response(agent_a, transaction_a, 0x1234,
        em_fwdnld_service_status_t::already_current);
    ASSERT_EQ(orch.record_service_response(response, t0).result, registry::response_result::recorded);
    ASSERT_TRUE(orch.copy_selection("US08-1", selected, t0));
    EXPECT_EQ(selected.agents[0], agent_a);
}

TEST(FwdnldRegistry, NoMatchOrUnavailableNeverReopens)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    ASSERT_EQ(orch.process(t0).notice_count, 1U);
    registry::selection_t empty{};
    empty.status = selection_status::no_match;
    ASSERT_TRUE(orch.complete_selection("US08-1", empty, t0));
    EXPECT_FALSE(orch.complete_selection("US08-1", select_one(agent_a), t0));
    EXPECT_EQ(orch.process(t0 + std::chrono::seconds(2)).notice_count, 0U);
    ASSERT_EQ(orch.admit(make_request("US08-2"), t0), admission::accepted);
    ASSERT_EQ(orch.process(t0).notice_count, 1U);
    empty.status = selection_status::inventory_unavailable;
    EXPECT_FALSE(orch.complete_selection("US08-2", empty, t0));
    empty.remote_count = 1;
    empty.unavailable = 1;
    ASSERT_TRUE(orch.complete_selection("US08-2", empty, t0));
    EXPECT_EQ(orch.process(t0 + std::chrono::seconds(3)).notice_count, 0U);
    EXPECT_EQ(orch.reserve_device("US08-2", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::not_ready);
}

TEST(FwdnldRegistry, DeviceFailureDoesNotBlockOtherDevices)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    ASSERT_EQ(orch.process(t0).notice_count, 1U);
    auto selection = select_one(agent_a);
    selection.agents[1] = agent_b;
    selection.count = selection.remote_count = 2;
    ASSERT_TRUE(orch.complete_selection("US08-1", selection, t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::failed, t0));
    EXPECT_EQ(orch.reserve_device("US08-1", agent_b, controller, controller, transaction_a, 0x1234, t0),
        reservation::invalid);
    ASSERT_EQ(orch.reserve_device("US08-1", agent_b, controller, controller, transaction_b, 0x1234, t0),
        reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_b, transaction_b, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
}

TEST(FwdnldRegistry, BusyRetentionAndExpiry)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    ASSERT_EQ(orch.process(t0).notice_count, 1U);
    ASSERT_TRUE(orch.complete_selection("US08-1", select_one(agent_a), t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::reserved);
    const auto finish = t0 + registry::admission_ttl + std::chrono::seconds(1);
    // A synchronous result may arrive just after the admission deadline.
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, finish));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", finish));
    ASSERT_EQ(orch.admit(make_request("US08-2"), finish), admission::accepted);
    ASSERT_EQ(orch.process(finish).notice_count, 1U);
    ASSERT_TRUE(orch.complete_selection("US08-2", select_one(agent_a), finish));
    EXPECT_EQ(orch.reserve_device("US08-2", agent_a, controller, controller, transaction_b, 0x1234, finish),
        reservation::busy);
    ASSERT_TRUE(orch.complete_dispatch("US08-2", finish));
    const auto response_expired = finish + registry::response_timeout;
    EXPECT_EQ(orch.record_service_response(make_response(), response_expired).result,
        registry::response_result::expired);
    const auto timeout = orch.process(response_expired);
    ASSERT_EQ(timeout.device_notice_count, 1U);
    EXPECT_EQ(timeout.device_notices[0].state, device_state::response_timeout);
    const auto expired = response_expired + registry::retention;
    const auto cleanup = orch.process(expired);
    ASSERT_EQ(cleanup.notice_count, 2U);
    EXPECT_EQ(cleanup.notices[0].kind, registry::notice_kind::retention_expired);
    EXPECT_EQ(cleanup.notices[0].released_devices, 1U);
    ASSERT_EQ(orch.admit(make_request(), expired), admission::accepted);
    ASSERT_EQ(orch.process(expired).notice_count, 1U);
    ASSERT_TRUE(orch.complete_selection("US08-1", select_one(agent_a), expired));
    EXPECT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, expired),
        reservation::reserved);
}

TEST(FwdnldRegistry, AdmissionExpiryDoesNotDispatch)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    const auto expiry = t0 + registry::admission_ttl;
    const auto progress = orch.process(expiry);
    ASSERT_EQ(progress.notice_count, 1U);
    EXPECT_EQ(progress.notices[0].kind, registry::notice_kind::expired);
    EXPECT_FALSE(orch.complete_selection("US08-1", select_one(agent_a), expiry));
    EXPECT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, expiry),
        reservation::not_ready);
}

TEST(FwdnldRegistry, CorrelatesBothAlMacsMidAndTransaction)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    orch.process(t0);
    ASSERT_TRUE(orch.complete_selection("US08-1", select_one(agent_a), t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
    using result = registry::response_result;
    auto response = make_response();
    em_fwdnld_request_t retained{};
    EXPECT_FALSE(orch.copy_service_request(response, retained, t0));
    EXPECT_EQ(orch.record_service_response(make_response(agent_a, transaction_b), t0).result, result::unknown);
    EXPECT_EQ(orch.record_service_response(make_response(agent_b), t0).result, result::mismatch);
    EXPECT_EQ(orch.record_service_response(make_response(agent_a, transaction_a, 0x1235), t0).result,
        result::mismatch);
    response.destination = agent_b;
    EXPECT_EQ(orch.record_service_response(response, t0).result, result::mismatch);
    response = make_response();
    EXPECT_EQ(orch.record_service_response(response, t0).result, result::recorded);
    EXPECT_EQ(orch.record_service_response(response, t0).result, result::duplicate);
    response.status = em_fwdnld_service_status_t::service_busy;
    EXPECT_EQ(orch.record_service_response(response, t0).result, result::mismatch);
    ASSERT_TRUE(orch.copy_service_request(make_response(), retained, t0));
    EXPECT_EQ(retained.url, make_request().url);
    EXPECT_EQ(retained.checksum, make_request().checksum);
    EXPECT_EQ(retained.target_version, make_request().target_version);
    const auto expiry = t0 + registry::handoff_timeout;
    EXPECT_FALSE(orch.copy_service_request(make_response(), retained, expiry));
    const auto timeout = orch.process(expiry);
    ASSERT_EQ(timeout.device_notice_count, 1U);
    EXPECT_EQ(timeout.device_notices[0].state, device_state::handoff_timeout);
    EXPECT_EQ(orch.record_service_response(make_response(), expiry).result, result::expired);
    EXPECT_EQ(orch.process(expiry + registry::retention).notices[0].released_devices, 1U);
}

TEST(FwdnldRegistry, MultiAgentResponsesAreIndependent)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    orch.process(t0);
    auto selection = select_one(agent_a);
    selection.agents[1] = agent_b;
    selection.count = selection.remote_count = 2;
    ASSERT_TRUE(orch.complete_selection("US08-1", selection, t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, 0x1234, t0),
        reservation::reserved);
    ASSERT_EQ(orch.reserve_device("US08-1", agent_b, controller, controller, transaction_b, 0x1235, t0),
        reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, t0));
    ASSERT_TRUE(orch.finish_device("US08-1", agent_b, transaction_b, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
    auto rejected = make_response(agent_b, transaction_b, 0x1235, em_fwdnld_service_status_t::already_current);
    EXPECT_EQ(orch.record_service_response(rejected, t0).result, registry::response_result::recorded);
    em_fwdnld_request_t retained{};
    EXPECT_FALSE(orch.copy_service_request(rejected, retained, t0));
    EXPECT_EQ(orch.record_service_response(make_response(), t0).result, registry::response_result::recorded);
    EXPECT_TRUE(orch.copy_service_request(make_response(), retained, t0 + registry::response_timeout));
    const auto expiry = t0 + registry::handoff_timeout;
    EXPECT_EQ(orch.process(expiry).device_notice_count, 1U);
    const auto cleanup = orch.process(expiry + registry::retention);
    ASSERT_EQ(cleanup.notice_count, 1U);
    EXPECT_EQ(cleanup.notices[0].released_devices, 2U);
}
