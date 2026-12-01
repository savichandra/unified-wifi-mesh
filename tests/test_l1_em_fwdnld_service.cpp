// SPDX-License-Identifier: Apache-2.0

#include "em_configuration.h"
#include "em_orch_fwdnld.h"
#include "em_orch_fwdnld_selector.h"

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

TEST(FwdnldInput, AcceptsRequestWithoutCurrentFirmwareVersion)
{
    // Include all supported optional fields as well as the mandatory fields.
    std::array<bus_data_prop_t, 14> input{};
    size_t count = 0;
    const auto append = [&](const char *name) -> bus_data_prop_t & {
        auto &field = input.at(count);
        std::strcpy(field.name, name);
        field.name_len = static_cast<unsigned int>(std::strlen(name) + 1);
        field.is_data_set = true;
        if (count != 0) {
            input[count - 1].next_data = &field;
        }
        ++count;
        return field;
    };
    const auto add_string = [&](const char *name, const char *value) {
        auto &field = append(name);
        field.value.data_type = bus_data_type_string;
        // The parser borrows the input; it never modifies the string bytes.
        field.value.raw_data.bytes = const_cast<char *>(value);
        field.value.raw_data_len = static_cast<unsigned int>(std::strlen(value) + 1);
    };
    const auto add_uint = [&](const char *name, uint32_t value) {
        auto &field = append(name);
        field.value.data_type = bus_data_type_uint32;
        field.value.raw_data.u32 = value;
        field.value.raw_data_len = sizeof(value);
    };
    add_string("ExtFwDwnldReqId", "US09-Input");
    add_string("ManufacturerOUI", "d89c8e");
    add_string("HardwareModel", "Extender");
    add_string("HardwareVersion", "1");
    add_string("TargetFirmwareVersion", "2.0");
    add_string("URL", "https://example.invalid/fw.bin");
    auto &url_field = input[count - 1];
    add_string("CheckSumAlgorithm", "SHA-256");
    auto &activate = append("AutoActivate");
    activate.value.data_type = bus_data_type_boolean;
    activate.value.raw_data.b = false;
    activate.value.raw_data_len = sizeof(bool);
    std::array<uint8_t, 32> checksum{};
    auto &digest = append("CheckSum");
    digest.value.data_type = bus_data_type_bytes;
    digest.value.raw_data.bytes = checksum.data();
    digest.value.raw_data_len = static_cast<unsigned int>(checksum.size());

    em_fwdnld_request_t parsed{};
    ASSERT_EQ(em_fwdnld_parse_input(input.data(), parsed), bus_error_success);
    EXPECT_EQ(parsed.target_version, "2.0");
    EXPECT_EQ(parsed.oui, "D89C8E");
    EXPECT_EQ(parsed.max_retries, 3U);
    EXPECT_EQ(parsed.file_size, 0U);

    add_string("Manufacturer", "Example");
    add_string("FirmwareName", "fw.bin");
    add_uint("FileSize", 1024);
    add_uint("MaxRetryCount", 5);
    ASSERT_EQ(em_fwdnld_parse_input(input.data(), parsed), bus_error_success);
    EXPECT_EQ(parsed.manufacturer, "Example");
    EXPECT_EQ(parsed.image_name, "fw.bin");
    EXPECT_EQ(parsed.file_size, 1024U);
    EXPECT_EQ(parsed.max_retries, 5U);

    // The shared path-wire URL limit is enforced before request admission.
    std::string maximum_url = "https://example.invalid/";
    maximum_url.resize(EM_FWDNLD_URL_MAX_LEN, 'a');
    url_field.value.raw_data.bytes = maximum_url.data();
    url_field.value.raw_data_len = static_cast<unsigned int>(maximum_url.size() + 1);
    ASSERT_EQ(em_fwdnld_parse_input(input.data(), parsed), bus_error_success);
    EXPECT_EQ(parsed.url, maximum_url);
    const std::string oversized_url = maximum_url + "a";
    url_field.value.raw_data.bytes = const_cast<char *>(oversized_url.data());
    url_field.value.raw_data_len = static_cast<unsigned int>(oversized_url.size() + 1);
    EXPECT_EQ(em_fwdnld_parse_input(input.data(), parsed), bus_error_invalid_input);
    EXPECT_EQ(parsed.url, maximum_url);
    url_field.value.raw_data.bytes = maximum_url.data();
    url_field.value.raw_data_len = static_cast<unsigned int>(maximum_url.size() + 1);

    // The removed input is an unknown field, not a silently ignored filter.
    add_string("CurrentFirmwareVersion", "1.0");
    parsed.request_id = "unchanged";
    ASSERT_EQ(em_fwdnld_parse_input(input.data(), parsed), bus_error_invalid_input);
    EXPECT_EQ(parsed.request_id, "unchanged");
    EXPECT_EQ(parsed.target_version, "2.0");
}

TEST(FwdnldSelector, SelectsDifferentRunningVersionsForTheSameTarget)
{
    using reason = em_orch_fwdnld_selector_t::reason;
    const auto request = make_request();
    const em_fwdnld_al_mac_t agent_c{{0x02, 0, 0, 0, 0, 4}};
    const em_fwdnld_al_mac_t agent_d{{0x02, 0, 0, 0, 0, 5}};
    em_fwdnld_inventory_snapshot_t snapshot{};
    snapshot.state = em_fwdnld_inventory_state_t::valid;
    std::strcpy(snapshot.identity.manufacturer, request.manufacturer.c_str());
    std::strcpy(snapshot.identity.model, request.model.c_str());
    auto &info = snapshot.identity.device_info;
    std::strcpy(info.manufacturer_oui, request.oui.c_str());
    std::strcpy(info.hardware_version, request.hardware_version.c_str());

    em_orch_fwdnld_selector_t selector;
    // Visit the two eligible extenders in reverse AL order to check sorting.
    std::strcpy(info.software_version, "1.1");
    EXPECT_EQ(selector.observe(request, agent_b.data(), false, snapshot), reason::matched);
    std::strcpy(info.software_version, "1.0");
    EXPECT_EQ(selector.observe(request, agent_a.data(), false, snapshot), reason::matched);
    std::strcpy(info.software_version, request.target_version.c_str());
    EXPECT_EQ(selector.observe(request, agent_c.data(), false, snapshot), reason::already_current);
    std::strcpy(info.software_version, "1.0");
    std::strcpy(info.hardware_version, "2");
    EXPECT_EQ(selector.observe(request, agent_d.data(), false, snapshot), reason::hardware_version);

    const auto selection = selector.result();
    EXPECT_EQ(selection.status, selection_status::matched);
    EXPECT_EQ(selection.remote_count, 4U);
    EXPECT_EQ(selection.unavailable, 0U);
    ASSERT_EQ(selection.count, 2U);
    EXPECT_EQ(selection.agents[0], agent_a);
    EXPECT_EQ(selection.agents[1], agent_b);
}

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


namespace {
using kind = em_fwdnld_service_kind_t;
using service_status = em_fwdnld_service_status_t;
using algorithm = em_fwdnld_checksum_algorithm_t;
constexpr uint16_t service_mid = 0x1234;
constexpr uint16_t path_mid = 0x1235;
using path_frame_t = std::array<uint8_t, EM_FWDNLD_PATH_MAX_FRAME_SIZE>;

em_fwdnld_request_t maximum_path_request()
{
    auto request = make_request();
    request.request_id.assign(EM_FWDNLD_REQUEST_ID_MAX_LEN, 'R');
    request.target_version.assign(EM_FWDNLD_VERSION_MAX_LEN, 'V');
    request.image_name.assign(EM_FWDNLD_IMAGE_NAME_MAX_LEN, 'N');
    request.url = "https://example.invalid/";
    request.url.resize(EM_FWDNLD_URL_MAX_LEN, 'u');
    request.checksum_algorithm = "SHA-512";
    request.checksum.resize(EM_FWDNLD_CHECKSUM_MAX_LEN, 0xa5);
    request.max_retries = EM_FWDNLD_MAX_RETRY_COUNT;
    return request;
}

encode encode_path(const em_fwdnld_request_t &request, path_frame_t &frame, size_t &size)
{
    return em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, agent_a,
        transaction_a, path_mid, service_mid, request, frame.data(), frame.size(), size);
}

kind decode_path(const path_frame_t &frame, size_t size, em_fwdnld_path_request_t &path)
{
    em_fwdnld_service_message_t header{};
    return em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, header, &path);
}

void prepare_path_registry(registry &orch)
{
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    orch.process(t0);
    ASSERT_TRUE(orch.complete_selection("US08-1", select_one(agent_a), t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, service_mid, t0),
        reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
}
} // namespace

TEST(FwdnldPath, MaximumFrameAndExactWireFields)
{
    const auto request = maximum_path_request();
    path_frame_t frame{};
    size_t size = 0;
    ASSERT_EQ(encode_path(request, frame, size), encode::success);
    EXPECT_EQ(size, 1408U);
    EXPECT_EQ(size, EM_FWDNLD_PATH_MAX_FRAME_SIZE);
    EXPECT_TRUE(size <= EM_FWDNLD_PATH_ETH_FRAME_LIMIT);
    EXPECT_TRUE(std::equal(agent_a.begin(), agent_a.end(), frame.begin()));
    EXPECT_TRUE(std::equal(controller.begin(), controller.end(), frame.begin() + 6));
    EXPECT_EQ(read_u16(frame.data() + 12), 0x893aU);
    EXPECT_EQ(read_u16(frame.data() + 16), 0x0004U);
    EXPECT_EQ(read_u16(frame.data() + 18), path_mid);
    EXPECT_EQ(frame[20], 0U);
    EXPECT_EQ(frame[21], 0x80U);
    EXPECT_EQ(frame[22], 0x0bU);
    EXPECT_EQ(read_u16(frame.data() + 23), size - 28);
    EXPECT_EQ(frame[25], 0xd8U);
    EXPECT_EQ(frame[26], 0x9cU);
    EXPECT_EQ(frame[27], 0x8eU);
    EXPECT_EQ(read_u16(frame.data() + 28), EM_FWDNLD_LAYER3_PATH_REQUEST_SUBTYPE);
    EXPECT_EQ(frame[30], EM_FWDNLD_PATH_VERSION);
    EXPECT_TRUE(std::equal(transaction_a.begin(), transaction_a.end(), frame.begin() + 31));
    EXPECT_EQ(read_u16(frame.data() + 47), service_mid);
    EXPECT_EQ(frame[49], EM_FWDNLD_REQUEST_ID_MAX_LEN);
    EXPECT_EQ(frame[size - 3], 0U);
    EXPECT_EQ(read_u16(frame.data() + size - 2), 0U);

    em_fwdnld_path_request_t path{};
    ASSERT_EQ(decode_path(frame, size, path), kind::path_request);
    EXPECT_EQ(path.service.kind, kind::path_request);
    EXPECT_EQ(path.service.source, controller);
    EXPECT_EQ(path.service.destination, agent_a);
    EXPECT_EQ(path.service.transaction, transaction_a);
    EXPECT_EQ(path.service.message_id, path_mid);
    EXPECT_EQ(path.service_message_id, service_mid);
    EXPECT_EQ(std::string(path.request_id.data()), request.request_id);
    EXPECT_EQ(std::string(path.service.target_version.data()), request.target_version);
    EXPECT_EQ(std::string(path.image_name.data()), request.image_name);
    EXPECT_EQ(std::string(path.url.data()), request.url);
    EXPECT_EQ(path.checksum_algorithm, algorithm::sha512);
    EXPECT_TRUE(std::equal(request.checksum.begin(), request.checksum.end(), path.checksum.begin()));
    EXPECT_EQ(path.file_size, 0x01020304U);
    EXPECT_EQ(path.max_retries, EM_FWDNLD_MAX_RETRY_COUNT);
    EXPECT_TRUE(path.auto_activate);
}

TEST(FwdnldPath, AllChecksumAlgorithmsAndOptionalDefaults)
{
    for (const auto &spec : em_fwdnld_checksum_specs) {
        auto request = make_request();
        request.image_name.clear();
        request.file_size = 0;
        request.auto_activate = false;
        request.checksum_algorithm = std::string(spec.name);
        request.checksum.assign(spec.size, 0);
        request.checksum.back() = 0xff;
        path_frame_t frame{};
        size_t size = 0;
        ASSERT_EQ(encode_path(request, frame, size), encode::success);
        EXPECT_EQ(size, 64 + request.request_id.size() + request.target_version.size() +
            request.image_name.size() + request.url.size() + request.checksum.size());
        em_fwdnld_path_request_t path{};
        ASSERT_EQ(decode_path(frame, size, path), kind::path_request);
        EXPECT_EQ(path.checksum_algorithm, spec.algorithm);
        EXPECT_EQ(em_fwdnld_checksum_length(path.checksum_algorithm), spec.size);
        EXPECT_TRUE(std::equal(request.checksum.begin(), request.checksum.end(), path.checksum.begin()));
        EXPECT_TRUE(std::all_of(path.checksum.begin() + static_cast<std::ptrdiff_t>(spec.size),
            path.checksum.end(), [](uint8_t value) { return value == 0; }));
        EXPECT_EQ(path.image_name[0], '\0');
        EXPECT_EQ(path.file_size, 0U);
        EXPECT_EQ(path.max_retries, 3U);
        EXPECT_FALSE(path.auto_activate);
    }
}

TEST(FwdnldPath, InvalidEncoderInputsDoNotModifyOutput)
{
    path_frame_t frame{};
    frame.fill(0xa5);
    const auto untouched = frame;
    size_t size = 777;
    const auto valid = make_request();
    const auto reject = [&](const em_fwdnld_request_t &request) {
        EXPECT_EQ(encode_path(request, frame, size), encode::invalid_input);
        EXPECT_EQ(frame, untouched);
        EXPECT_EQ(size, 777U);
    };
    auto request = valid;
    request.url = maximum_path_request().url + "x";
    reject(request);
    request = valid; request.request_id = "bad id"; reject(request);
    request = valid; request.request_id.assign(EM_FWDNLD_REQUEST_ID_MAX_LEN + 1, 'a'); reject(request);
    request = valid; request.target_version = " "; reject(request);
    request = valid; request.target_version.assign(EM_FWDNLD_VERSION_MAX_LEN + 1, 'x'); reject(request);
    request = valid; request.image_name = std::string("a\0b", 3); reject(request);
    request = valid; request.image_name.assign(EM_FWDNLD_IMAGE_NAME_MAX_LEN + 1, 'a'); reject(request);
    request = valid; request.url = "http://example.invalid/fw"; reject(request);
    request = valid; request.url = "https://user@example.invalid/fw"; reject(request);
    request = valid; request.checksum_algorithm = "MD5"; reject(request);
    request = valid; request.checksum.pop_back(); reject(request);
    request = valid; request.max_retries = EM_FWDNLD_MAX_RETRY_COUNT + 1; reject(request);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, agent_a,
        transaction_a, path_mid, path_mid, valid, frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, agent_a,
        transaction_a, path_mid, 0, valid, frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, agent_a,
        transaction_a, 0, service_mid, valid, frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, controller,
        transaction_a, path_mid, service_mid, valid, frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, agent_a,
        {}, path_mid, service_mid, valid, frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_request_msg(controller, agent_a,
        transaction_a, path_mid, service_mid, maximum_path_request(), frame.data(), frame.size() - 1, size),
        encode::insufficient_capacity);
    EXPECT_EQ(frame, untouched);
    EXPECT_EQ(size, 777U);
}

TEST(FwdnldPath, MalformedLengthsFieldsAndHeadersAreRejected)
{
    const auto request = maximum_path_request();
    path_frame_t frame{};
    size_t size = 0;
    ASSERT_EQ(encode_path(request, frame, size), encode::success);
    const auto valid = frame;
    em_fwdnld_path_request_t output{};
    output.service.message_id = 0xeeee;
    output.request_id[0] = 'Z';
    const auto unchanged = output;
    em_fwdnld_service_message_t header{};
    header.message_id = 0xdddd;
    for (size_t len = 0; len < size; ++len) {
        const auto result = em_configuration_t::decode_fwdnld_service_msg(frame.data(), len, header, &output);
        EXPECT_TRUE(result == kind::invalid || result == kind::not_service);
        EXPECT_EQ(header.message_id, 0xddddU);
        EXPECT_TRUE(em_fwdnld_same_path(output, unchanged));
    }
    const auto reject = [&](size_t offset, uint8_t value) {
        frame = valid;
        frame[offset] = value;
        EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, header, &output), kind::invalid);
        EXPECT_EQ(header.message_id, 0xddddU);
        EXPECT_TRUE(em_fwdnld_same_path(output, unchanged));
    };
    const size_t target_len_offset = 50 + request.request_id.size();
    const size_t name_len_offset = target_len_offset + 1 + request.target_version.size();
    const size_t url_len_offset = name_len_offset + 1 + request.image_name.size();
    const size_t algorithm_offset = url_len_offset + 2 + request.url.size();
    reject(14, 1); reject(15, 1); reject(20, 1); reject(21, 0);
    reject(23, 0); reject(24, 0); reject(30, 2);
    reject(48, static_cast<uint8_t>(path_mid)); // original service MID equals path MID
    reject(49, 65); reject(50, 0); reject(target_len_offset, 65);
    reject(target_len_offset + 1, 0); reject(name_len_offset, 129);
    reject(url_len_offset + 1, 1); // URL 1025 instead of 1024
    reject(url_len_offset + 2, 'x'); // invalid scheme
    reject(algorithm_offset, 0xff); reject(algorithm_offset, 1); // digest size mismatch
    reject(size - 5, 11); reject(size - 4, 2); reject(size - 3, 1); reject(size - 1, 1);
    frame = valid;
    frame[47] = frame[48] = 0;
    EXPECT_EQ(decode_path(frame, size, output), kind::invalid);
    frame = valid;
    frame[29] = 0x7f; // unrelated vendor subtype
    EXPECT_EQ(decode_path(frame, size, output), kind::not_service);
    std::vector<uint8_t> extra(valid.begin(), valid.end());
    extra.push_back(0);
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(extra.data(), extra.size(), header, &output), kind::invalid);
    EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(valid.data(), size, header), kind::invalid);
    EXPECT_TRUE(em_fwdnld_same_path(output, unchanged));
}

TEST(FwdnldPath, MatchesOriginalNegotiationAndDetectsConflicts)
{
    const auto request = make_request();
    path_frame_t frame{};
    size_t size = 0;
    ASSERT_EQ(encode_path(request, frame, size), encode::success);
    em_fwdnld_path_request_t path{};
    ASSERT_EQ(decode_path(frame, size, path), kind::path_request);
    em_fwdnld_service_message_t service{};
    ASSERT_EQ(em_configuration_t::create_fwdnld_service_request_msg(controller, agent_a, transaction_a,
        service_mid, request.target_version, frame.data(), frame.size(), size), encode::success);
    ASSERT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, service), kind::request);
    EXPECT_TRUE(em_fwdnld_path_matches_service(path, service));
    auto changed = path;
    changed.service.source = agent_b;
    EXPECT_FALSE(em_fwdnld_path_matches_service(changed, service));
    changed = path; changed.service.destination = agent_b;
    EXPECT_FALSE(em_fwdnld_path_matches_service(changed, service));
    changed = path; changed.service.transaction = transaction_b;
    EXPECT_FALSE(em_fwdnld_path_matches_service(changed, service));
    changed = path; ++changed.service_message_id;
    EXPECT_FALSE(em_fwdnld_path_matches_service(changed, service));
    changed = path; changed.service.target_version[0] = 'x';
    EXPECT_FALSE(em_fwdnld_path_matches_service(changed, service));
    changed = path; changed.service.message_id = service_mid;
    EXPECT_FALSE(em_fwdnld_path_matches_service(changed, service));
    EXPECT_TRUE(em_fwdnld_same_path(path, path));
    changed = path; changed.url[0] = 'x';
    EXPECT_FALSE(em_fwdnld_same_path(path, changed));
    changed = path; changed.checksum[0] ^= 1;
    EXPECT_FALSE(em_fwdnld_same_path(path, changed));
}

TEST(FwdnldRegistry, PathClaimIsSingleUseAndPreservesHandoffDeadline)
{
    registry orch;
    prepare_path_registry(orch);
    const auto response = make_response();
    em_fwdnld_request_t retained{};
    EXPECT_FALSE(orch.claim_service_request(response, retained, t0));
    EXPECT_EQ(orch.record_service_response(response, t0).result, registry::response_result::recorded);
    auto mismatch = response;
    mismatch.message_id = path_mid;
    EXPECT_FALSE(orch.claim_service_request(mismatch, retained, t0));
    ASSERT_TRUE(orch.claim_service_request(response, retained, t0));
    EXPECT_EQ(retained.url, make_request().url);
    EXPECT_FALSE(orch.claim_service_request(response, retained, t0));
    EXPECT_EQ(orch.record_service_response(response, t0).result, registry::response_result::duplicate);
    EXPECT_FALSE(orch.finish_path_request(response, service_mid, true, t0));
    ASSERT_TRUE(orch.finish_path_request(response, path_mid, true, t0 + std::chrono::seconds(5)));
    EXPECT_FALSE(orch.finish_path_request(response, path_mid, true, t0));
    EXPECT_FALSE(orch.claim_service_request(response, retained, t0));
    EXPECT_EQ(orch.record_service_response(response, t0).result, registry::response_result::duplicate);
    // Still active until the original handoff deadline, not 30 seconds from send.
    const auto later = t0 + std::chrono::seconds(10);
    ASSERT_EQ(orch.admit(make_request("US10-busy"), later), admission::accepted);
    orch.process(later);
    ASSERT_TRUE(orch.complete_selection("US10-busy", select_one(agent_a), later));
    EXPECT_EQ(orch.reserve_device("US10-busy", agent_a, controller, controller, transaction_b, 0x2345, later),
        reservation::busy);
    ASSERT_TRUE(orch.complete_dispatch("US10-busy", later));
    const auto deadline = t0 + registry::handoff_timeout;
    EXPECT_EQ(orch.record_service_response(response, deadline).result, registry::response_result::expired);
    const auto timeout = orch.process(deadline);
    ASSERT_EQ(timeout.device_notice_count, 1U);
    EXPECT_EQ(timeout.device_notices[0].state, device_state::handoff_timeout);
    EXPECT_FALSE(orch.claim_service_request(response, retained, deadline));
    const auto cleanup = orch.process(deadline + registry::retention);
    EXPECT_EQ(cleanup.notices[0].released_devices, 1U);
}

TEST(FwdnldRegistry, UnsuccessfulOrExpiredResponseCannotClaimPath)
{
    for (const auto status : {service_status::already_current, service_status::service_busy,
            service_status::service_not_ready, service_status::internal_error}) {
        registry orch;
        prepare_path_registry(orch);
        const auto response = make_response(agent_a, transaction_a, service_mid, status);
        ASSERT_EQ(orch.record_service_response(response, t0).result, registry::response_result::recorded);
        em_fwdnld_request_t retained{};
        EXPECT_FALSE(orch.claim_service_request(response, retained, t0));
        EXPECT_FALSE(orch.claim_service_request(make_response(), retained, t0));
        EXPECT_FALSE(orch.finish_path_request(response, path_mid, true, t0));
    }
    registry orch;
    prepare_path_registry(orch);
    const auto response = make_response();
    EXPECT_EQ(orch.record_service_response(response, t0 + registry::response_timeout).result,
        registry::response_result::expired);
    em_fwdnld_request_t retained{};
    EXPECT_FALSE(orch.claim_service_request(response, retained, t0 + registry::response_timeout));
}

TEST(FwdnldRegistry, PathTransportFailureIsTerminalForOnlyThatDevice)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    orch.process(t0);
    auto selection = select_one(agent_a);
    selection.agents[1] = agent_b;
    selection.count = selection.remote_count = 2;
    ASSERT_TRUE(orch.complete_selection("US08-1", selection, t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, service_mid, t0), reservation::reserved);
    ASSERT_EQ(orch.reserve_device("US08-1", agent_b, controller, controller, transaction_b, 0x2345, t0), reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, t0));
    ASSERT_TRUE(orch.finish_device("US08-1", agent_b, transaction_b, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
    const auto first = make_response();
    const auto second = make_response(agent_b, transaction_b, 0x2345);
    ASSERT_EQ(orch.record_service_response(first, t0).result, registry::response_result::recorded);
    em_fwdnld_request_t retained{};
    ASSERT_TRUE(orch.claim_service_request(first, retained, t0));
    ASSERT_TRUE(orch.finish_path_request(first, path_mid, false, t0));
    EXPECT_FALSE(orch.claim_service_request(first, retained, t0));
    EXPECT_EQ(orch.record_service_response(first, t0).result, registry::response_result::duplicate);
    ASSERT_EQ(orch.record_service_response(second, t0).result, registry::response_result::recorded);
    ASSERT_TRUE(orch.claim_service_request(second, retained, t0));
    ASSERT_TRUE(orch.finish_path_request(second, 0x2346, true, t0));
    const auto deadline = t0 + registry::handoff_timeout;
    const auto progress = orch.process(deadline);
    ASSERT_EQ(progress.device_notice_count, 1U);
    EXPECT_EQ(progress.device_notices[0].agent, agent_b);
    EXPECT_EQ(orch.process(deadline + registry::retention).notices[0].released_devices, 2U);
}

namespace {
using path_status = em_fwdnld_path_status_t;
using response_result = registry::response_result;

em_fwdnld_service_message_t make_path_response(
    const em_fwdnld_service_message_t &service = make_response(), uint16_t mid = path_mid,
    path_status status = path_status::accepted)
{
    auto response = service;
    response.kind = kind::path_response;
    response.service_message_id = service.message_id;
    response.message_id = mid;
    response.path_status = status;
    return response;
}

void submit_path(registry &orch, const em_fwdnld_service_message_t &service = make_response(),
    uint16_t mid = path_mid, bool sent = true)
{
    ASSERT_EQ(orch.record_service_response(service, t0).result, response_result::recorded);
    em_fwdnld_request_t metadata{};
    ASSERT_TRUE(orch.claim_service_request(service, metadata, t0));
    ASSERT_TRUE(orch.finish_path_request(service, mid, sent, t0));
}
} // namespace

TEST(FwdnldPathResponse, ExactWireLayoutAndAllStatusCodes)
{
    for (unsigned int code = 0; code <= 4; ++code) {
        std::array<uint8_t, 60> frame{};
        size_t size = 0;
        const auto status = static_cast<path_status>(code);
        ASSERT_EQ(em_configuration_t::create_fwdnld_layer3_path_response_msg(agent_a, controller,
            transaction_a, path_mid, service_mid, status, frame.data(), frame.size(), size), encode::success);
        EXPECT_EQ(size, 53U);
        EXPECT_TRUE(std::equal(controller.begin(), controller.end(), frame.begin()));
        EXPECT_TRUE(std::equal(agent_a.begin(), agent_a.end(), frame.begin() + 6));
        EXPECT_EQ(read_u16(frame.data() + 12), 0x893aU);
        EXPECT_EQ(read_u16(frame.data() + 16), 0x0004U);
        EXPECT_EQ(read_u16(frame.data() + 18), path_mid);
        EXPECT_EQ(frame[20], 0U);
        EXPECT_EQ(frame[21], 0x80U);
        EXPECT_EQ(frame[22], 0x0bU);
        EXPECT_EQ(read_u16(frame.data() + 23), 25U);
        EXPECT_EQ(frame[25], 0xd8U);
        EXPECT_EQ(frame[26], 0x9cU);
        EXPECT_EQ(frame[27], 0x8eU);
        EXPECT_EQ(read_u16(frame.data() + 28), 0xf105U);
        EXPECT_EQ(frame[30], 1U);
        EXPECT_TRUE(std::equal(transaction_a.begin(), transaction_a.end(), frame.begin() + 31));
        EXPECT_EQ(read_u16(frame.data() + 47), service_mid);
        EXPECT_EQ(frame[49], code);
        EXPECT_EQ(frame[50], 0U);
        EXPECT_EQ(read_u16(frame.data() + 51), 0U);
        em_fwdnld_service_message_t output{};
        ASSERT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), size, output), kind::path_response);
        EXPECT_EQ(output.kind, kind::path_response);
        EXPECT_EQ(output.source, agent_a);
        EXPECT_EQ(output.destination, controller);
        EXPECT_EQ(output.transaction, transaction_a);
        EXPECT_EQ(output.message_id, path_mid);
        EXPECT_EQ(output.service_message_id, service_mid);
        EXPECT_EQ(output.path_status, status);
        EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(frame.data(), frame.size(), output), kind::path_response);
    }
}

TEST(FwdnldPathResponse, RejectsMalformedAndPreservesOutput)
{
    std::array<uint8_t, 61> frame{};
    size_t size = 0;
    ASSERT_EQ(em_configuration_t::create_fwdnld_layer3_path_response_msg(agent_a, controller,
        transaction_a, path_mid, service_mid, path_status::accepted, frame.data(), frame.size(), size), encode::success);
    em_fwdnld_service_message_t output{};
    output.message_id = 0xabcd;
    output.kind = kind::response;
    const auto invalid = [&](const std::array<uint8_t, 61> &input, size_t length) {
        EXPECT_EQ(em_configuration_t::decode_fwdnld_service_msg(input.data(), length, output), kind::invalid);
        EXPECT_EQ(output.kind, kind::response);
        EXPECT_EQ(output.message_id, 0xabcdU);
    };
    for (size_t length = 30; length < size; ++length)
        invalid(frame, length);
    invalid(frame, 61);
    auto bad = frame; bad[30] = 2; invalid(bad, size);
    bad = frame; bad[49] = 5; invalid(bad, size);
    bad = frame; bad[47] = bad[48] = 0; invalid(bad, size);
    bad = frame; bad[47] = frame[18]; bad[48] = frame[19]; invalid(bad, size);
    bad = frame; bad[18] = bad[19] = 0; invalid(bad, size);
    bad = frame; bad[50] = 1; invalid(bad, size);
    bad = frame; bad[24] = 24; invalid(bad, size);
    bad = frame; bad[20] = 1; invalid(bad, size);
    const auto original = frame;
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_response_msg(agent_a, controller,
        transaction_a, path_mid, path_mid, path_status::accepted, frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_response_msg(agent_a, controller,
        transaction_a, path_mid, service_mid, static_cast<path_status>(255), frame.data(), frame.size(), size), encode::invalid_input);
    EXPECT_EQ(em_configuration_t::create_fwdnld_layer3_path_response_msg(agent_a, controller,
        transaction_a, path_mid, service_mid, path_status::accepted, frame.data(), 52, size), encode::insufficient_capacity);
    EXPECT_EQ(frame, original);
    EXPECT_EQ(size, 53U);
}

TEST(FwdnldRegistry, PathResponseCorrelatesAndCompletesExactlyOnce)
{
    registry orch;
    prepare_path_registry(orch);
    auto ack = make_path_response();
    EXPECT_EQ(orch.record_path_response(ack, t0).result, response_result::mismatch); // no path MID assigned
    submit_path(orch);
    auto bad = ack; bad.source = agent_b;
    EXPECT_EQ(orch.record_path_response(bad, t0).result, response_result::mismatch);
    bad = ack; bad.destination = agent_b;
    EXPECT_EQ(orch.record_path_response(bad, t0).result, response_result::mismatch);
    bad = ack; bad.transaction = transaction_b;
    EXPECT_EQ(orch.record_path_response(bad, t0).result, response_result::unknown);
    bad = ack; ++bad.message_id;
    EXPECT_EQ(orch.record_path_response(bad, t0).result, response_result::mismatch);
    bad = ack; --bad.service_message_id;
    EXPECT_EQ(orch.record_path_response(bad, t0).result, response_result::mismatch);
    const auto accepted = t0 + std::chrono::seconds(1);
    const auto result = orch.record_path_response(ack, accepted);
    EXPECT_EQ(result.result, response_result::recorded);
    EXPECT_STREQ(result.request_id.data(), "US08-1");
    EXPECT_EQ(orch.record_path_response(ack, accepted + std::chrono::seconds(5)).result, response_result::duplicate);
    bad = ack; bad.path_status = path_status::path_conflict;
    EXPECT_EQ(orch.record_path_response(bad, accepted).result, response_result::mismatch);
    EXPECT_EQ(orch.process(t0 + registry::handoff_timeout).device_notice_count, 0U);
    const auto expiry = accepted + registry::retention;
    EXPECT_EQ(orch.record_path_response(ack, expiry).result, response_result::expired);
    const auto cleanup = orch.process(expiry);
    ASSERT_EQ(cleanup.notice_count, 1U);
    EXPECT_EQ(cleanup.notices[0].released_devices, 1U);
    EXPECT_EQ(orch.record_path_response(ack, expiry).result, response_result::unknown);
}

TEST(FwdnldRegistry, PathResponseRejectsAllNegativeCodesWithoutHandoffTimeout)
{
    for (unsigned int code = 1; code <= 4; ++code) {
        registry orch;
        prepare_path_registry(orch);
        submit_path(orch);
        const auto reply = make_path_response(make_response(), path_mid, static_cast<path_status>(code));
        EXPECT_EQ(orch.record_path_response(reply, t0).result, response_result::recorded);
        EXPECT_EQ(orch.record_path_response(reply, t0).result, response_result::duplicate);
        EXPECT_EQ(orch.record_path_response(make_path_response(), t0).result, response_result::mismatch);
        EXPECT_EQ(orch.process(t0 + registry::handoff_timeout).device_notice_count, 0U);
        const auto cleanup = orch.process(t0 + registry::retention);
        ASSERT_EQ(cleanup.notice_count, 1U);
        EXPECT_EQ(cleanup.notices[0].released_devices, 1U);
    }
}

TEST(FwdnldRegistry, LateOrUnsubmittedPathResponseCannotCompleteTransaction)
{
    registry orch;
    prepare_path_registry(orch);
    submit_path(orch);
    const auto deadline = t0 + registry::handoff_timeout;
    EXPECT_EQ(orch.record_path_response(make_path_response(), deadline).result, response_result::expired);
    const auto progress = orch.process(deadline);
    ASSERT_EQ(progress.device_notice_count, 1U);
    EXPECT_EQ(progress.device_notices[0].state, device_state::handoff_timeout);
    EXPECT_EQ(orch.record_path_response(make_path_response(), deadline).result, response_result::expired);
    registry failed;
    prepare_path_registry(failed);
    submit_path(failed, make_response(), path_mid, false);
    EXPECT_EQ(failed.record_path_response(make_path_response(), t0).result, response_result::not_pending);
}

TEST(FwdnldRegistry, MultiplePathResponsesCompleteParentOnlyAfterLastDevice)
{
    registry orch;
    ASSERT_EQ(orch.admit(make_request(), t0), admission::accepted);
    orch.process(t0);
    auto selection = select_one(agent_a);
    selection.agents[1] = agent_b;
    selection.count = selection.remote_count = 2;
    ASSERT_TRUE(orch.complete_selection("US08-1", selection, t0));
    ASSERT_EQ(orch.reserve_device("US08-1", agent_a, controller, controller, transaction_a, service_mid, t0), reservation::reserved);
    ASSERT_EQ(orch.reserve_device("US08-1", agent_b, controller, controller, transaction_b, 0x2345, t0), reservation::reserved);
    ASSERT_TRUE(orch.finish_device("US08-1", agent_a, transaction_a, device_state::request_sent, t0));
    ASSERT_TRUE(orch.finish_device("US08-1", agent_b, transaction_b, device_state::request_sent, t0));
    ASSERT_TRUE(orch.complete_dispatch("US08-1", t0));
    const auto first = make_response();
    const auto second = make_response(agent_b, transaction_b, 0x2345);
    submit_path(orch, first, path_mid);
    submit_path(orch, second, 0x2346);
    EXPECT_EQ(orch.record_path_response(make_path_response(first), t0).result, response_result::recorded);
    EXPECT_EQ(orch.record_path_response(make_path_response(first), t0).result, response_result::duplicate);
    const auto later = t0 + std::chrono::seconds(5);
    EXPECT_EQ(orch.record_path_response(make_path_response(second, 0x2346, path_status::path_conflict), later).result,
        response_result::recorded);
    EXPECT_EQ(orch.process(t0 + registry::handoff_timeout).device_notice_count, 0U);
    EXPECT_EQ(orch.process(t0 + registry::retention).notice_count, 0U);
    const auto cleanup = orch.process(later + registry::retention);
    ASSERT_EQ(cleanup.notice_count, 1U);
    EXPECT_EQ(cleanup.notices[0].released_devices, 2U);
}
