/**************************************************************************
 * Copyright 2026 RDK Management
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **************************************************************************/
#include <gtest/gtest.h>
#include "em_fwdnld_platform.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace {
using status_t = em_fwdnld_platform_status_t;
using stage_mode_t = em_fwdnld_platform_mode_t;
constexpr char status_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadStatus";
constexpr char protocol[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadProtocol";
constexpr char url[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadURL";
constexpr char image[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareToDownload";
constexpr char algorithm[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadChecksumAlgorithm";
constexpr char checksum[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadChecksum";
constexpr char file_size[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadFileSize";
constexpr char retries[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadMaxRetryCount";
constexpr char activate[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadAutoActivate";

struct value_t {
    bus_data_type_t type = bus_data_type_string;
    std::string text{};
    uint32_t number = 0;
    bool flag = false;
};

// Model the existing consumer bus descriptor; never register a provider or
// invoke real RBUS/HAL. No SDK-specific bus_handle_t layout is assumed.
struct fake_bus_t {
    static fake_bus_t *active;
    wifi_bus_desc_t desc{};
    bus_handle_t handle{};
    std::map<std::string, value_t> values{};
    std::vector<std::string> reads{};
    std::vector<std::string> writes{};
    std::string fail_get{};
    std::string fail_set{};
    std::string ignore_set{};
    std::string fail_readback{};
    size_t busy_after = 0;
    size_t allocated = 0;
    size_t freed = 0;
    bool include_terminator = false;

    explicit fake_bus_t(bool extended = false)
    {
        active = this;
        desc.bus_data_get_fn = get;
        desc.bus_data_free_fn = release;
        desc.bus_set_fn = set;
        values[status_name].text = "Not Started";
        values[protocol];
        values[url];
        values[image];
        if (extended) {
            values[algorithm];
            values[checksum];
            values[file_size].type = bus_data_type_uint32;
            values[retries].type = bus_data_type_uint32;
            values[activate].type = bus_data_type_boolean;
        }
    }
    ~fake_bus_t() { active = nullptr; }
    fake_bus_t(const fake_bus_t &) = delete;
    fake_bus_t &operator=(const fake_bus_t &) = delete;

    static bus_error_t get(bus_handle_t *, const char *name, raw_data_t *out)
    {
        auto &self = *active;
        self.reads.emplace_back(name);
        const auto it = self.values.find(name);
        if (it == self.values.end() || self.fail_get == name ||
                (!self.writes.empty() && self.fail_readback == name))
            return bus_error_invalid_input;
        const auto &value = it->second;
        *out = raw_data_t{};
        out->data_type = value.type;
        if (value.type == bus_data_type_string) {
            const size_t size = value.text.size() + 1U;
            out->raw_data.bytes = std::malloc(size);
            if (!out->raw_data.bytes)
                return bus_error_out_of_resources;
            ++self.allocated;
            std::memcpy(out->raw_data.bytes, value.text.c_str(), size);
            out->raw_data_len = static_cast<unsigned int>(value.text.size() +
                (self.include_terminator ? 1U : 0U));
        } else if (value.type == bus_data_type_uint32) {
            out->raw_data.u32 = value.number;
        } else if (value.type == bus_data_type_boolean) {
            out->raw_data.b = value.flag;
        }
        return bus_error_success;
    }

    static void release(raw_data_t *data)
    {
        if (data->data_type == bus_data_type_string && data->raw_data.bytes) {
            std::free(data->raw_data.bytes);
            data->raw_data.bytes = nullptr;
            ++active->freed;
        }
    }

    static bus_error_t set(bus_handle_t *, const char *name, raw_data_t *data)
    {
        auto &self = *active;
        self.writes.emplace_back(name);
        const auto it = self.values.find(name);
        if (it == self.values.end() || it->second.type != data->data_type ||
                self.fail_set == name)
            return bus_error_invalid_input;
        if (self.ignore_set != name) {
            auto &value = it->second;
            if (value.type == bus_data_type_string) {
                value.text.assign(static_cast<const char *>(data->raw_data.bytes), data->raw_data_len);
            } else if (value.type == bus_data_type_uint32) {
                value.number = data->raw_data.u32;
            } else if (value.type == bus_data_type_boolean) {
                value.flag = data->raw_data.b;
            }
        }
        if (self.busy_after && self.writes.size() == self.busy_after)
            self.values[status_name].text = "In Progress";
        return bus_error_success;
    }

    em_fwdnld_platform_result_t stage(const em_fwdnld_path_request_t &path, stage_mode_t mode)
    {
        return em_fwdnld_platform_stage_metadata(desc, handle, path, mode);
    }
};
fake_bus_t *fake_bus_t::active = nullptr;

template <size_t N>
void put(std::array<char, N> &out, std::string_view value)
{
    ASSERT_TRUE(value.size() < N);
    out.fill(0);
    std::copy(value.begin(), value.end(), out.begin());
}

em_fwdnld_path_request_t make_path(std::string_view link = "https://fw.example.com/images/extender.wic.bz2",
    std::string_view name = "extender.wic.bz2")
{
    em_fwdnld_path_request_t path{};
    path.service.kind = em_fwdnld_service_kind_t::path_request;
    path.service.transaction[0] = 1;
    path.service.message_id = 11;
    path.service_message_id = 10;
    put(path.request_id, "FW-PM-001");
    put(path.service.target_version, "2.0");
    put(path.image_name, name);
    put(path.url, link);
    path.checksum_algorithm = em_fwdnld_checksum_algorithm_t::sha256;
    for (size_t i = 0; i < path.checksum.size(); ++i)
        path.checksum[i] = static_cast<uint8_t>(i);
    path.file_size = 104857600;
    path.max_retries = 3;
    path.auto_activate = false;
    return path;
}
} // namespace

TEST(FirmwarePlatform, ModeRequiresExplicitOptIn)
{
    EXPECT_EQ(em_fwdnld_platform_mode(nullptr), stage_mode_t::disabled);
    EXPECT_EQ(em_fwdnld_platform_mode(""), stage_mode_t::disabled);
    EXPECT_EQ(em_fwdnld_platform_mode("off"), stage_mode_t::disabled);
    EXPECT_EQ(em_fwdnld_platform_mode("legacy"), stage_mode_t::legacy);
    EXPECT_EQ(em_fwdnld_platform_mode("extended"), stage_mode_t::extended);
    EXPECT_EQ(em_fwdnld_platform_mode("true"), stage_mode_t::invalid);
    fake_bus_t bus;
    EXPECT_EQ(bus.stage(make_path(), stage_mode_t::disabled).status, status_t::disabled);
    EXPECT_EQ(bus.stage(make_path(), stage_mode_t::invalid).status, status_t::invalid_mode);
    EXPECT_TRUE(bus.reads.empty());
    EXPECT_TRUE(bus.writes.empty());
}

TEST(FirmwarePlatform, LegacyStagesExactlyThreeExistingProperties)
{
    fake_bus_t bus;
    auto path = make_path();
    const auto result = bus.stage(path, stage_mode_t::legacy);
    EXPECT_EQ(result.status, status_t::legacy_metadata_staged);
    EXPECT_EQ(result.writes_completed, 3U);
    const std::vector<std::string> expected{protocol, url, image};
    EXPECT_EQ(bus.writes, expected);
    EXPECT_EQ(bus.values[protocol].text, "https");
    EXPECT_EQ(bus.values[url].text, "https://fw.example.com/images");
    EXPECT_EQ(bus.values[image].text, "extender.wic.bz2");
    EXPECT_EQ(bus.allocated, bus.freed);
    EXPECT_EQ(path.file_size, 104857600U);
    EXPECT_EQ(path.service.transaction[0], 1U);
}

TEST(FirmwarePlatform, OptionalImageNameDerivedAndPortPreserved)
{
    fake_bus_t bus;
    bus.include_terminator = true;
    EXPECT_EQ(bus.stage(make_path("https://fw.example.com:8443/fw.bin", ""), stage_mode_t::legacy).status,
        status_t::legacy_metadata_staged);
    EXPECT_EQ(bus.values[url].text, "https://fw.example.com:8443");
    EXPECT_EQ(bus.values[image].text, "fw.bin");
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, ExtendedPreflightMissingPropertyNeverWritesOrFallsBack)
{
    fake_bus_t bus;
    const auto result = bus.stage(make_path(), stage_mode_t::extended);
    EXPECT_EQ(result.status, status_t::preflight_failed);
    EXPECT_STREQ(result.property, algorithm);
    EXPECT_EQ(result.writes_completed, 0U);
    EXPECT_TRUE(bus.writes.empty());
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, ExtendedForwardsAllSupportedExecutionFields)
{
    fake_bus_t bus(true);
    auto path = make_path();
    path.auto_activate = true;
    const auto result = bus.stage(path, stage_mode_t::extended);
    EXPECT_EQ(result.status, status_t::metadata_staged);
    EXPECT_EQ(result.writes_completed, 8U);
    const std::vector<std::string> expected{protocol, url, image, algorithm, checksum,
        file_size, retries, activate};
    EXPECT_EQ(bus.writes, expected);
    EXPECT_EQ(bus.values[url].text, "https://fw.example.com/images");
    EXPECT_EQ(bus.values[algorithm].text, "SHA-256");
    EXPECT_EQ(bus.values[checksum].text, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    EXPECT_EQ(bus.values[file_size].number, 104857600U);
    EXPECT_EQ(bus.values[retries].number, 3U);
    EXPECT_TRUE(bus.values[activate].flag);
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, ExtendedDigestLengthsAndZeroValues)
{
    for (const auto &spec : em_fwdnld_checksum_specs) {
        fake_bus_t bus(true);
        auto path = make_path();
        path.checksum_algorithm = spec.algorithm;
        path.checksum.fill(0xff);
        path.checksum[0] = 0;
        path.file_size = 0;
        path.max_retries = 0;
        path.auto_activate = false;
        EXPECT_EQ(bus.stage(path, stage_mode_t::extended).status, status_t::metadata_staged);
        EXPECT_EQ(bus.values[algorithm].text, std::string(spec.name));
        EXPECT_EQ(bus.values[checksum].text, std::string("00") + std::string((spec.size - 1U) * 2U, 'f'));
        EXPECT_EQ(bus.values[file_size].number, 0U);
        EXPECT_EQ(bus.values[retries].number, 0U);
        EXPECT_FALSE(bus.values[activate].flag);
        EXPECT_EQ(bus.allocated, bus.freed);
    }
}

TEST(FirmwarePlatform, RejectsUnsafeOrUnrepresentableUrl)
{
    const char *invalid[] = {
        "https://fw.example.com/fw.bin?token=abc",
        "https://fw.example.com/fw'bad.bin",
        "https://fw.example.com/a;bad/fw.bin",
        "https://fw.example.com/../fw.bin",
        "https://fw.example.com/a%20b/fw.bin",
        "https://fw.example.com//fw.bin",
        "https://fw.example.com/fw/",
        "https://fw.example.com/-fw.bin",
        "https://fw.example.com/.hidden",
        "https://fw.example.com:65536/fw.bin",
        "https://fw.example.com:abc/fw.bin",
        "https://[::1]/fw.bin",
        "https://fw.example.com"
    };
    for (const auto *link : invalid) {
        fake_bus_t bus;
        const auto result = bus.stage(make_path(link, ""), stage_mode_t::legacy);
        EXPECT_EQ(result.status, status_t::unsupported_url);
        EXPECT_TRUE(bus.writes.empty());
        EXPECT_TRUE(bus.reads.empty());
    }
}

TEST(FirmwarePlatform, RejectsMismatchedImageName)
{
    fake_bus_t bus;
    EXPECT_EQ(bus.stage(make_path("https://fw.example.com/image.bin", "different.bin"), stage_mode_t::legacy).status,
        status_t::filename_mismatch);
    EXPECT_TRUE(bus.reads.empty());
    EXPECT_TRUE(bus.writes.empty());
}

TEST(FirmwarePlatform, RejectsNonTerminatedMetadataAndInvalidChecksum)
{
    fake_bus_t bus(true);
    auto path = make_path();
    path.url.fill('a');
    EXPECT_EQ(bus.stage(path, stage_mode_t::extended).status, status_t::invalid_metadata);
    path = make_path();
    path.checksum_algorithm = em_fwdnld_checksum_algorithm_t::invalid;
    EXPECT_EQ(bus.stage(path, stage_mode_t::extended).status, status_t::invalid_metadata);
    path = make_path();
    path.max_retries = 11;
    EXPECT_EQ(bus.stage(path, stage_mode_t::extended).status, status_t::invalid_metadata);
    EXPECT_TRUE(bus.writes.empty());
}

TEST(FirmwarePlatform, LegacyQuotedUrlBoundary)
{
    fake_bus_t bus;
    const std::string prefix = "https://fw.example.com/";
    const auto valid = prefix + std::string(125U - prefix.size(), 'a');
    EXPECT_EQ(bus.stage(make_path(valid, ""), stage_mode_t::legacy).status, status_t::legacy_metadata_staged);
    bus.writes.clear();
    bus.reads.clear();
    EXPECT_EQ(bus.stage(make_path(valid + "a", ""), stage_mode_t::legacy).status, status_t::legacy_limit);
    EXPECT_TRUE(bus.writes.empty());
    EXPECT_TRUE(bus.reads.empty());
}

TEST(FirmwarePlatform, ExtendedWireBoundariesRequireEnhancedProvider)
{
    fake_bus_t bus(true);
    const std::string prefix = "https://fw.example.com/";
    const std::string filename(128, 'a');
    const auto link = prefix + std::string(1024U - prefix.size() - filename.size() - 1U, 'b') + "/" + filename;
    EXPECT_EQ(link.size(), 1024U);
    EXPECT_EQ(bus.stage(make_path(link, filename), stage_mode_t::extended).status, status_t::metadata_staged);
    EXPECT_EQ(bus.values[url].text + "/" + bus.values[image].text, link);
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, NonIdleOrUnknownStatusNeverWrites)
{
    for (const char *state : {"In Progress", "Completed", "Failed", "Unexpected"}) {
        fake_bus_t bus;
        bus.values[status_name].text = state;
        EXPECT_EQ(bus.stage(make_path(), stage_mode_t::legacy).status, status_t::platform_busy);
        EXPECT_TRUE(bus.writes.empty());
        EXPECT_EQ(bus.allocated, bus.freed);
    }
    fake_bus_t bus;
    bus.values[status_name].text = "";
    EXPECT_EQ(bus.stage(make_path(), stage_mode_t::legacy).status, status_t::preflight_failed);
    EXPECT_TRUE(bus.writes.empty());
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, ReadFailureAndWrongPropertyTypeStopBeforeWrites)
{
    fake_bus_t bus(true);
    bus.fail_get = image;
    EXPECT_EQ(bus.stage(make_path(), stage_mode_t::extended).status, status_t::preflight_failed);
    EXPECT_TRUE(bus.writes.empty());
    bus.fail_get.clear();
    bus.values[activate].type = bus_data_type_uint32;
    const auto result = bus.stage(make_path(), stage_mode_t::extended);
    EXPECT_EQ(result.status, status_t::preflight_failed);
    EXPECT_STREQ(result.property, activate);
    EXPECT_TRUE(bus.writes.empty());
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, WriteFailureStopsNoRetryOrRollback)
{
    fake_bus_t bus;
    bus.fail_set = url;
    const auto result = bus.stage(make_path(), stage_mode_t::legacy);
    EXPECT_EQ(result.status, status_t::write_failed);
    EXPECT_STREQ(result.property, url);
    EXPECT_EQ(result.writes_completed, 1U);
    const std::vector<std::string> expected{protocol, url};
    EXPECT_EQ(bus.writes, expected);
    EXPECT_EQ(bus.values[protocol].text, "https");
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, IgnoredSetterDetectedByReadback)
{
    fake_bus_t bus;
    bus.ignore_set = image;
    const auto result = bus.stage(make_path(), stage_mode_t::legacy);
    EXPECT_EQ(result.status, status_t::readback_failed);
    EXPECT_STREQ(result.property, image);
    EXPECT_EQ(result.writes_completed, 3U);
    EXPECT_EQ(bus.writes.size(), 3U);
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, ReadbackFailureAndTypedMismatch)
{
    {
        fake_bus_t bus;
        bus.fail_readback = image;
        const auto result = bus.stage(make_path(), stage_mode_t::legacy);
        EXPECT_EQ(result.status, status_t::readback_failed);
        EXPECT_STREQ(result.property, image);
        EXPECT_EQ(bus.allocated, bus.freed);
    }
    {
        fake_bus_t bus(true);
        bus.ignore_set = retries;
        const auto result = bus.stage(make_path(), stage_mode_t::extended);
        EXPECT_EQ(result.status, status_t::readback_failed);
        EXPECT_STREQ(result.property, retries);
        EXPECT_EQ(result.writes_completed, 8U);
        EXPECT_EQ(bus.allocated, bus.freed);
    }
}

TEST(FirmwarePlatform, StatusBecomingBusyAbortsRemainingWrites)
{
    fake_bus_t bus;
    bus.busy_after = 1;
    const auto result = bus.stage(make_path(), stage_mode_t::legacy);
    EXPECT_EQ(result.status, status_t::platform_busy);
    EXPECT_EQ(result.writes_completed, 1U);
    EXPECT_EQ(bus.writes.size(), 1U);
    EXPECT_EQ(bus.allocated, bus.freed);
}

TEST(FirmwarePlatform, MissingDescriptorCallbackFailsClosed)
{
    fake_bus_t bus;
    bus.desc.bus_data_free_fn = nullptr;
    EXPECT_EQ(bus.stage(make_path(), stage_mode_t::legacy).status, status_t::platform_unavailable);
    EXPECT_TRUE(bus.reads.empty());
    EXPECT_TRUE(bus.writes.empty());
}
