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

#include "em_fwdnld_platform.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace {
using status_t = em_fwdnld_platform_status_t;
using stage_mode_t = em_fwdnld_platform_mode_t;
using result_t = em_fwdnld_platform_result_t;

constexpr char status_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadStatus";
constexpr char trigger_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadNow";
constexpr char protocol_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadProtocol";
constexpr char url_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadURL";
constexpr char image_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareToDownload";
// Proposed CCSP data-model extensions; they are NOT present in the legacy provider.
constexpr char algorithm_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadChecksumAlgorithm";
constexpr char checksum_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadChecksum";
constexpr char size_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadFileSize";
constexpr char retries_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadMaxRetryCount";
constexpr char activate_name[] = "Device.DeviceInfo.X_RDKCENTRAL-COM_FirmwareDownloadAutoActivate";

// The reviewed BPI HAL rejects strlen >= 128; legacy Platform Manager adds
// two quotation characters around the reconstructed URL. These are legacy
// execution compatibility limits, not the EasyMesh wire limits.
constexpr size_t legacy_url_max = 125;
constexpr size_t legacy_filename_max = 127;

struct property_t {
    const char *name;
    bus_data_type_t type;
    std::string text{};
    uint32_t number = 0;
    bool flag = false;
};

// Returned bus memory is owned by the caller of bus_data_get_fn. Use the
// matching descriptor free routine even if a read or a type check fails.
struct read_value_t {
    explicit read_value_t(wifi_bus_desc_t &d) : desc(d) {}
    ~read_value_t() { desc.bus_data_free_fn(&data); }
    read_value_t(const read_value_t &) = delete;
    read_value_t &operator=(const read_value_t &) = delete;
    wifi_bus_desc_t &desc;
    raw_data_t data{};
};

template <size_t N>
bool bounded_text(const std::array<char, N> &input, std::string_view &output) noexcept
{
    const auto end = std::find(input.begin(), input.end(), '\0');
    if (end == input.end())
        return false;
    output = std::string_view(input.data(), static_cast<size_t>(end - input.begin()));
    return true;
}

bool ascii_alnum(char ch) noexcept
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9');
}

bool safe_segment(std::string_view segment) noexcept
{
    return !segment.empty() && segment != "." && segment != ".." &&
        std::all_of(segment.begin(), segment.end(), [](char ch) {
            return ascii_alnum(ch) || ch == '.' || ch == '-' || ch == '_';
        });
}

bool safe_authority(std::string_view authority) noexcept
{
    // Conservative subset compatible with the reviewed IPv4/DNS BPI HAL.
    // This is NOT a complete URI parser, DNS policy or SSRF protection.
    const auto colon = authority.find(':');
    const auto host = authority.substr(0, colon);
    if (host.empty() || !ascii_alnum(host.front()) || !ascii_alnum(host.back()) ||
            !std::all_of(host.begin(), host.end(), [](char ch) {
                return ascii_alnum(ch) || ch == '.' || ch == '-';
            }))
        return false;
    if (colon == std::string_view::npos)
        return true;
    const auto port = authority.substr(colon + 1);
    if (port.empty() || port.size() > 5)
        return false;
    unsigned int number = 0;
    for (char ch : port) {
        if (ch < '0' || ch > '9')
            return false;
        number = number * 10U + static_cast<unsigned int>(ch - '0');
    }
    return number != 0 && number <= 65535U;
}

// Preserve the exact URL when Platform Manager rejoins base + '/' + image.
// Signed/query URLs, escaped path components, trailing slashes and different
// remote/local filenames need a separately agreed full-URL mode. Never
// silently alter them or send shell metacharacters to the legacy backend.
bool split_legacy_url(std::string_view url, std::string_view &base,
    std::string_view &filename) noexcept
{
    if (!em_fwdnld_valid_download_url(url))
        return false;
    const size_t scheme_length = em_fwdnld_download_url_scheme(url).size();
    const auto first_slash = url.find('/', scheme_length);
    if (first_slash == std::string_view::npos ||
            !safe_authority(url.substr(scheme_length, first_slash - scheme_length)))
        return false;
    size_t start = first_slash + 1;
    for (;;) {
        const auto next = url.find('/', start);
        const auto segment = url.substr(start, next == std::string_view::npos ? next : next - start);
        if (!safe_segment(segment))
            return false;
        if (next == std::string_view::npos) {
            if (!ascii_alnum(segment.front()) || segment.size() > EM_FWDNLD_IMAGE_NAME_MAX_LEN)
                return false;
            filename = segment;
            base = url.substr(0, start - 1);
            return true;
        }
        start = next + 1;
    }
}

bool read_string(const raw_data_t &data, std::string_view &value) noexcept
{
    if (data.data_type != bus_data_type_string)
        return false;
    if (!data.raw_data.bytes) {
        value = {};
        return data.raw_data_len == 0;
    }
    // The existing RBUS wrapper reports the byte length. Tolerate a provider
    // including the terminator, but never scan past the supplied length.
    value = std::string_view(static_cast<const char *>(data.raw_data.bytes), data.raw_data_len);
    if (!value.empty() && value.back() == '\0')
        value.remove_suffix(1);
    return value.find('\0') == std::string_view::npos;
}

bool property_matches(const raw_data_t &data, const property_t &property) noexcept
{
    if (data.data_type != property.type)
        return false;
    switch (property.type) {
    case bus_data_type_string: {
        std::string_view value;
        return read_string(data, value) && value == std::string_view(property.text);
    }
    case bus_data_type_uint32:
        return data.raw_data.u32 == property.number;
    case bus_data_type_boolean:
        return data.raw_data.b == property.flag;
    default:
        return false;
    }
}

raw_data_t encode_property(property_t &property) noexcept
{
    raw_data_t data{};
    data.data_type = property.type;
    switch (property.type) {
    case bus_data_type_string:
        // Existing bus_set_fn consumes the NUL-terminated string synchronously;
        // raw_data_len follows the Agent's existing strlen convention.
        data.raw_data.bytes = property.text.data();
        data.raw_data_len = static_cast<unsigned int>(property.text.size());
        break;
    case bus_data_type_uint32:
        data.raw_data.u32 = property.number;
        data.raw_data_len = static_cast<unsigned int>(sizeof(property.number));
        break;
    case bus_data_type_boolean:
        data.raw_data.b = property.flag;
        data.raw_data_len = static_cast<unsigned int>(sizeof(property.flag));
        break;
    default:
        break;
    }
    return data;
}

// Checking global status is a conservative lab guard, NOT exclusive ownership.
// It cannot make multiple independent property writes transactional.
bool require_idle(wifi_bus_desc_t &desc, bus_handle_t &handle, unsigned int writes, result_t &error)
{
    read_value_t value(desc);
    const auto rc = desc.bus_data_get_fn(&handle, status_name, &value.data);
    std::string_view text;
    if (rc != bus_error_success || !read_string(value.data, text) || text.empty()) {
        error = {status_t::preflight_failed, status_name, rc, writes};
        return false;
    }
    // Terminal download status does not establish that installation/reboot
    // has finished or that an external client has released ownership.
    // Distinguish recovery from an active/unknown state; never reset status.
    if (text != "Not Started") {
        const auto status = text == "Failed" || text == "Completed" ?
            status_t::platform_recovery_required : status_t::platform_busy;
        error = {status, status_name, rc, writes};
        return false;
    }
    return true;
}
} // namespace

em_fwdnld_platform_mode_t em_fwdnld_platform_mode(const char *value) noexcept
{
    if (!value || !*value || std::strcmp(value, "off") == 0)
        return stage_mode_t::disabled;
    if (std::strcmp(value, "legacy") == 0)
        return stage_mode_t::legacy;
    if (std::strcmp(value, "extended") == 0)
        return stage_mode_t::extended;
    return stage_mode_t::invalid;
}

const char *em_fwdnld_platform_status_name(em_fwdnld_platform_status_t status) noexcept
{
    switch (status) {
    case status_t::disabled: return "disabled";
    case status_t::invalid_mode: return "invalid_mode";
    case status_t::invalid_metadata: return "invalid_metadata";
    case status_t::unsupported_url: return "unsupported_url";
    case status_t::filename_mismatch: return "filename_mismatch";
    case status_t::legacy_limit: return "legacy_limit";
    case status_t::platform_unavailable: return "platform_unavailable";
    case status_t::platform_busy: return "platform_busy";
    case status_t::preflight_failed: return "preflight_failed";
    case status_t::write_failed: return "write_failed";
    case status_t::readback_failed: return "readback_failed";
    case status_t::legacy_metadata_staged: return "legacy_metadata_staged";
    case status_t::metadata_staged: return "metadata_staged";
    case status_t::metadata_validated: return "metadata_validated";
    case status_t::platform_recovery_required: return "platform_recovery_required";
    case status_t::trigger_submitted: return "trigger_submitted";
    case status_t::trigger_failed: return "trigger_failed";
    case status_t::internal_error: return "internal_error";
    }
    return "internal_error";
}

namespace {
struct prepared_metadata_t {
    std::string_view protocol, base, filename;
    size_t digest_size = 0;
};

result_t prepare_metadata(const em_fwdnld_path_request_t &path, stage_mode_t mode,
    prepared_metadata_t &prepared) noexcept
{
    if (mode == stage_mode_t::disabled)
        return {status_t::disabled};
    if (mode != stage_mode_t::legacy && mode != stage_mode_t::extended)
        return {status_t::invalid_mode};

    std::string_view id, target, supplied_name, url;
    const auto digest_size = em_fwdnld_checksum_length(path.checksum_algorithm);
    if (path.service.kind != em_fwdnld_service_kind_t::path_request ||
            !bounded_text(path.request_id, id) || !bounded_text(path.service.target_version, target) ||
            !bounded_text(path.image_name, supplied_name) || !bounded_text(path.url, url) ||
            !em_fwdnld_valid_path_fields(id, target, supplied_name, url,
                path.checksum_algorithm, digest_size, path.max_retries))
        return {status_t::invalid_metadata};

    std::string_view base, filename;
    if (!split_legacy_url(url, base, filename))
        return {status_t::unsupported_url, url_name};
    if (!supplied_name.empty() && supplied_name != filename)
        return {status_t::filename_mismatch, image_name};
    if (mode == stage_mode_t::legacy && (url.size() > legacy_url_max || filename.size() > legacy_filename_max))
        return {status_t::legacy_limit, url.size() > legacy_url_max ? url_name : image_name};

    const auto scheme = em_fwdnld_download_url_scheme(url);
    prepared = {scheme.substr(0, scheme.size() - 3), base, filename, digest_size};
    return {status_t::metadata_validated};
}
} // namespace

em_fwdnld_platform_result_t em_fwdnld_platform_validate_metadata(
    const em_fwdnld_path_request_t &path, em_fwdnld_platform_mode_t mode) noexcept
{
    prepared_metadata_t prepared{};
    return prepare_metadata(path, mode, prepared);
}

em_fwdnld_platform_result_t em_fwdnld_platform_stage_metadata(
    wifi_bus_desc_t &desc, bus_handle_t &handle,
    const em_fwdnld_path_request_t &path, em_fwdnld_platform_mode_t mode)
{
    prepared_metadata_t prepared{};
    const auto validation = prepare_metadata(path, mode, prepared);
    if (validation.status != status_t::metadata_validated)
        return validation;
    if (!desc.bus_data_get_fn || !desc.bus_set_fn || !desc.bus_data_free_fn)
        return {status_t::platform_unavailable};
    const auto digest_size = prepared.digest_size;

    // Allocate and validate every value before the first bus write. Only the
    // firmware execution parameters cross this boundary, never the EasyMesh
    // request ID, transaction ID, target version, AL MACs or MIDs.
    std::string algorithm, digest;
    if (mode == stage_mode_t::extended) {
        for (const auto &spec : em_fwdnld_checksum_specs) {
            if (spec.algorithm == path.checksum_algorithm) {
                algorithm = std::string(spec.name);
                break;
            }
        }
        constexpr char hex[] = "0123456789abcdef";
        digest.resize(digest_size * 2);
        for (size_t i = 0; i < digest_size; ++i) {
            digest[2 * i] = hex[path.checksum[i] >> 4];
            digest[2 * i + 1] = hex[path.checksum[i] & 0x0fU];
        }
    }
    std::array<property_t, 8> properties{{
        {protocol_name, bus_data_type_string, std::string(prepared.protocol)},
        {url_name, bus_data_type_string, std::string(prepared.base)},
        {image_name, bus_data_type_string, std::string(prepared.filename)},
        {algorithm_name, bus_data_type_string, std::move(algorithm)},
        {checksum_name, bus_data_type_string, std::move(digest)},
        {size_name, bus_data_type_uint32, {}, path.file_size},
        {retries_name, bus_data_type_uint32, {}, path.max_retries},
        {activate_name, bus_data_type_boolean, {}, 0, path.auto_activate}
    }};
    const size_t count = mode == stage_mode_t::legacy ? 3U : properties.size();

    result_t idle_error{};
    if (!require_idle(desc, handle, 0, idle_error))
        return idle_error;
    // Preflight ALL requested properties. In extended mode a missing field
    // stops the entire operation before writing anything. Never silently
    // fall back to legacy mode or discard integrity/activation metadata.
    for (size_t i = 0; i < count; ++i) {
        const auto &property = properties[i];
        read_value_t current(desc);
        const auto rc = desc.bus_data_get_fn(&handle, property.name, &current.data);
        if (rc != bus_error_success || current.data.data_type != property.type)
            return {status_t::preflight_failed, property.name, rc, 0};
    }

    unsigned int writes = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!require_idle(desc, handle, writes, idle_error))
            return idle_error;
        auto &property = properties[i];
        auto data = encode_property(property);
        const auto rc = desc.bus_set_fn(&handle, property.name, &data);
        if (rc != bus_error_success)
            return {status_t::write_failed, property.name, rc, writes};
        ++writes;
    }
    // Read back the complete set; a successful SET alone is not proof the
    // legacy DML callback actually changed the value. No rollback is attempted:
    // it could overwrite another client's settings. A failure is visible in
    // logs and must be reconciled by the lab operator; no trigger on failure.
    for (size_t i = 0; i < count; ++i) {
        const auto &property = properties[i];
        read_value_t current(desc);
        const auto rc = desc.bus_data_get_fn(&handle, property.name, &current.data);
        if (rc != bus_error_success || !property_matches(current.data, property))
            return {status_t::readback_failed, property.name, rc, writes};
    }
    if (!require_idle(desc, handle, writes, idle_error))
        return idle_error;
    if (mode == stage_mode_t::legacy && path.auto_activate) {
        // Command-style boolean SET, not a persistent configuration value.
        // Do not read it back or retry an ambiguous SET failure. The platform
        // may already have admitted the request. No checksum enforcement is
        // implied by the three legacy metadata writes.
        raw_data_t trigger{};
        trigger.data_type = bus_data_type_boolean;
        trigger.raw_data.b = true;
        trigger.raw_data_len = sizeof(bool);
        const auto rc = desc.bus_set_fn(&handle, trigger_name, &trigger);
        return {rc == bus_error_success ? status_t::trigger_submitted : status_t::trigger_failed,
            trigger_name, rc, writes};
    }
    return {mode == stage_mode_t::legacy ? status_t::legacy_metadata_staged : status_t::metadata_staged,
        nullptr, bus_error_success, writes};
}

// Read-only consumer calls; never execute on the Agent manager thread.
bool em_fwdnld_platform_read_phase(wifi_bus_desc_t &desc, bus_handle_t &handle,
    em_fwdnld_phase_t &phase)
{
    if (!desc.bus_data_get_fn || !desc.bus_data_free_fn)
        return false;
    read_value_t value(desc);
    std::string_view text;
    if (desc.bus_data_get_fn(&handle, status_name, &value.data) != bus_error_success ||
            !read_string(value.data, text))
        return false;
    for (unsigned int i = 0; i < EM_FWDNLD_PHASE_COUNT; ++i) {
        const auto candidate = static_cast<em_fwdnld_phase_t>(i);
        if (text == em_fwdnld_phase_name(candidate)) {
            phase = candidate;
            return true;
        }
    }
    return false;
}
