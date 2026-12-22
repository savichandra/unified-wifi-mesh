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

#ifndef EM_FWDNLD_INPUT_H
#define EM_FWDNLD_INPUT_H

#include "bus.h"
#include "em_fwdnld_device_info.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

// Device-level identities. Neither is a radio identifier or a CMDU message ID.
using em_fwdnld_al_mac_t = std::array<uint8_t, 6>;
using em_fwdnld_transaction_id_t = std::array<uint8_t, 16>;

enum class em_fwdnld_service_status_t : uint8_t {
    success = 0,
    already_current = 1,
    service_busy = 2,
    service_not_ready = 3,
    internal_error = 4
};

enum class em_fwdnld_path_status_t : uint8_t {
    accepted = 0, no_service_context = 1, service_expired = 2,
    service_mismatch = 3, path_conflict = 4, invalid_metadata = 5
};

inline bool em_fwdnld_valid_path_status(em_fwdnld_path_status_t status) noexcept
{
    return static_cast<uint8_t>(status) <=
        static_cast<uint8_t>(em_fwdnld_path_status_t::invalid_metadata);
}

enum class em_fwdnld_service_kind_t : uint8_t {
    not_service, invalid, request, response, path_request, path_response, notification
};

// Wire values mirror the existing BPI lifecycle ABI, not F103/F105 result codes.
enum class em_fwdnld_phase_t : uint8_t {
    idle = 0, downloading, downloaded, decompressing, validating, flashing,
    flashed, rebooting, download_failed, decompress_failed, validation_failed,
    flash_failed, reboot_failed, activation_failed,
    // F106 version 2 post-reboot outcomes. Existing HAL phase IDs are unchanged.
    upgrade_booted = 14, upgrade_confirmed = 15, upgrade_rolled_back = 16,
    unknown = 255
};
constexpr unsigned int EM_FWDNLD_PLATFORM_PHASE_COUNT =
    static_cast<unsigned int>(em_fwdnld_phase_t::activation_failed) + 1U;
constexpr unsigned int EM_FWDNLD_PHASE_COUNT =
    static_cast<unsigned int>(em_fwdnld_phase_t::upgrade_rolled_back) + 1U;
static_assert(EM_FWDNLD_PLATFORM_PHASE_COUNT <= 32, "Firmware phase mask is too small");

inline bool em_fwdnld_platform_phase(em_fwdnld_phase_t phase) noexcept
{
    return static_cast<unsigned int>(phase) < EM_FWDNLD_PLATFORM_PHASE_COUNT;
}

inline bool em_fwdnld_postboot_phase(em_fwdnld_phase_t phase) noexcept
{
    return phase == em_fwdnld_phase_t::upgrade_booted ||
        phase == em_fwdnld_phase_t::upgrade_confirmed ||
        phase == em_fwdnld_phase_t::upgrade_rolled_back;
}
inline bool em_fwdnld_valid_phase(em_fwdnld_phase_t phase) noexcept
{
    return static_cast<unsigned int>(phase) < EM_FWDNLD_PHASE_COUNT;
}
inline const char *em_fwdnld_phase_name(em_fwdnld_phase_t phase) noexcept
{
    constexpr const char *names[] = {
        "Not Started", "In Progress", "Completed", "Decompressing", "Validating",
        "Flashing", "Flashing Completed", "Rebooting", "Failed",
        "Decompression Failed", "Validation Failed", "Flashing Failed",
        "Reboot Failed", "Activation Failed", "Upgrade Successful",
        "Upgrade Confirmed", "Rollback"
    };
    static_assert(sizeof(names) / sizeof(names[0]) == EM_FWDNLD_PHASE_COUNT,
        "Missing firmware phase name");
    return em_fwdnld_valid_phase(phase) ? names[static_cast<unsigned int>(phase)] : "Unknown";
}

// Decoded, owned event data, never serialized as its object representation.
struct em_fwdnld_service_message_t {
    em_fwdnld_service_kind_t kind = em_fwdnld_service_kind_t::not_service;
    // F106 v2 uses source/destination AL identity and current image name, not
    // the lost pre-reboot transaction or service/path MIDs.
    bool post_reboot = false;
    em_fwdnld_al_mac_t source{};
    em_fwdnld_al_mac_t destination{};
    em_fwdnld_transaction_id_t transaction{};
    uint16_t message_id = 0;
    std::array<char, EM_FWDNLD_VERSION_MAX_LEN + 1> target_version{};
    em_fwdnld_service_status_t status = em_fwdnld_service_status_t::internal_error;
    uint16_t service_message_id = 0; // F105/F106
    em_fwdnld_path_status_t path_status = em_fwdnld_path_status_t::service_mismatch;
    uint16_t path_message_id = 0; // F106 only
    em_fwdnld_phase_t phase = em_fwdnld_phase_t::unknown;
};

inline bool em_fwdnld_valid_service_status(em_fwdnld_service_status_t status) noexcept
{
    return static_cast<uint8_t>(status) <=
        static_cast<uint8_t>(em_fwdnld_service_status_t::internal_error);
}

inline bool em_fwdnld_valid_al_mac(const em_fwdnld_al_mac_t &mac) noexcept
{
    if ((mac[0] & 1U) != 0) {
        return false;
    }
    for (const auto octet : mac) {
        if (octet != 0) {
            return true;
        }
    }
    return false;
}

inline bool em_fwdnld_valid_transaction_id(const em_fwdnld_transaction_id_t &id) noexcept
{
    for (const auto octet : id) {
        if (octet != 0) {
            return true;
        }
    }
    return false;
}

// Shared northbound and path-wire limits. String limits exclude the NUL terminator.
constexpr size_t EM_FWDNLD_REQUEST_ID_MAX_LEN = 64;
constexpr size_t EM_FWDNLD_IMAGE_NAME_MAX_LEN = 128;
constexpr size_t EM_FWDNLD_URL_MAX_LEN = 1024;
constexpr size_t EM_FWDNLD_CHECKSUM_ALGORITHM_MAX_LEN = 16;
constexpr size_t EM_FWDNLD_CHECKSUM_MAX_LEN = 64;
constexpr uint32_t EM_FWDNLD_MAX_RETRY_COUNT = 10;

enum class em_fwdnld_checksum_algorithm_t : uint8_t {
    invalid = 0, sha256 = 1, sha384 = 2, sha512 = 3
};

struct em_fwdnld_checksum_spec_t {
    em_fwdnld_checksum_algorithm_t algorithm;
    std::string_view name;
    size_t size;
};

inline constexpr em_fwdnld_checksum_spec_t em_fwdnld_checksum_specs[] = {
    {em_fwdnld_checksum_algorithm_t::sha256, "SHA-256", 32},
    {em_fwdnld_checksum_algorithm_t::sha384, "SHA-384", 48},
    {em_fwdnld_checksum_algorithm_t::sha512, "SHA-512", EM_FWDNLD_CHECKSUM_MAX_LEN},
};

inline em_fwdnld_checksum_algorithm_t em_fwdnld_checksum_algorithm(std::string_view name) noexcept
{
    for (const auto &spec : em_fwdnld_checksum_specs) {
        if (spec.name == name)
            return spec.algorithm;
    }
    return em_fwdnld_checksum_algorithm_t::invalid;
}

inline size_t em_fwdnld_checksum_length(em_fwdnld_checksum_algorithm_t algorithm) noexcept
{
    for (const auto &spec : em_fwdnld_checksum_specs) {
        if (spec.algorithm == algorithm)
            return spec.size;
    }
    return 0;
}

template <size_t N>
inline bool em_fwdnld_bounded_text(const std::array<char, N> &input, std::string_view &output) noexcept
{
    const auto end = std::find(input.begin(), input.end(), '\0');
    if (end == input.end())
        return false;
    output = std::string_view(input.data(), static_cast<size_t>(end - input.begin()));
    return true;
}

inline bool em_fwdnld_valid_text(std::string_view value, size_t max, bool required) noexcept
{
    if (value.size() > max || (required && value.find_first_not_of(' ') == std::string_view::npos))
        return false;
    for (char ch : value) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 32U || c == 127U)
            return false;
    }
    return true;
}

inline bool em_fwdnld_valid_request_id(std::string_view value) noexcept
{
    if (value.empty() || value.size() > EM_FWDNLD_REQUEST_ID_MAX_LEN)
        return false;
    for (char c : value) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return false;
    }
    return true;
}

// Returns the complete scheme prefix; an empty view denotes an unsupported scheme.
inline std::string_view em_fwdnld_download_url_scheme(std::string_view value) noexcept
{
    constexpr std::string_view https = "https://";
    constexpr std::string_view http = "http://";
    if (value.substr(0, https.size()) == https)
        return https;
    if (value.substr(0, http.size()) == http)
        return http;
    return {};
}

// Wire syntax is independent of local transport policy. Plain HTTP is opt-in.
inline bool em_fwdnld_transport_allowed(std::string_view url, const char *allow_http) noexcept
{
    const auto scheme = em_fwdnld_download_url_scheme(url);
    return scheme == "https://" || (scheme == "http://" && allow_http &&
        std::string_view(allow_http) == "1");
}

// Preliminary scheme/authority check, not a complete URI parser or SSRF policy.
inline bool em_fwdnld_valid_download_url(std::string_view value) noexcept
{
    const auto scheme = em_fwdnld_download_url_scheme(value);
    if (scheme.empty() || value.size() > EM_FWDNLD_URL_MAX_LEN)
        return false;
    const auto end = value.find_first_of("/?#", scheme.size());
    const auto authority = value.substr(scheme.size(), end == std::string_view::npos ? end : end - scheme.size());
    if (authority.empty() || authority.find('@') != std::string_view::npos)
        return false;
    for (char ch : value) {
        const auto c = static_cast<unsigned char>(ch);
        if (c <= 32U || c == 127U || c == '\\' || c == '#')
            return false;
    }
    return true;
}

inline bool em_fwdnld_valid_path_fields(std::string_view id, std::string_view target,
    std::string_view name, std::string_view url, em_fwdnld_checksum_algorithm_t algorithm,
    size_t checksum_size, uint32_t retries) noexcept
{
    const auto expected = em_fwdnld_checksum_length(algorithm);
    return em_fwdnld_valid_request_id(id) &&
        em_fwdnld_valid_text(target, EM_FWDNLD_VERSION_MAX_LEN, true) &&
        em_fwdnld_valid_text(name, EM_FWDNLD_IMAGE_NAME_MAX_LEN, false) &&
        em_fwdnld_valid_download_url(url) && expected != 0 && checksum_size == expected &&
        retries <= EM_FWDNLD_MAX_RETRY_COUNT;
}

// Decoded path event: owned, bounded and pointer-free. service.message_id is
// the new CMDU MID; service_message_id identifies the accepted negotiation.
// A zero file_size represents an omitted northbound FileSize.
struct em_fwdnld_path_request_t {
    em_fwdnld_service_message_t service{};
    uint16_t service_message_id = 0;
    std::array<char, EM_FWDNLD_REQUEST_ID_MAX_LEN + 1> request_id{};
    std::array<char, EM_FWDNLD_IMAGE_NAME_MAX_LEN + 1> image_name{};
    std::array<char, EM_FWDNLD_URL_MAX_LEN + 1> url{};
    em_fwdnld_checksum_algorithm_t checksum_algorithm = em_fwdnld_checksum_algorithm_t::invalid;
    std::array<uint8_t, EM_FWDNLD_CHECKSUM_MAX_LEN> checksum{};
    uint32_t file_size = 0;
    uint8_t max_retries = 0;
    bool auto_activate = false;
};

static_assert(std::is_trivially_copyable<em_fwdnld_path_request_t>::value,
    "Firmware path event must be safe to copy into the manager queue");

// Both messages are decoded/validated by the firmware codec before dispatch.
inline bool em_fwdnld_path_matches_service(const em_fwdnld_path_request_t &path,
    const em_fwdnld_service_message_t &request) noexcept
{
    const auto &message = path.service;
    return message.kind == em_fwdnld_service_kind_t::path_request &&
        request.kind == em_fwdnld_service_kind_t::request &&
        message.source == request.source && message.destination == request.destination &&
        message.transaction == request.transaction && path.service_message_id == request.message_id &&
        message.message_id != 0 && message.message_id != request.message_id &&
        message.target_version == request.target_version;
}

inline bool em_fwdnld_same_path(const em_fwdnld_path_request_t &a,
    const em_fwdnld_path_request_t &b) noexcept
{
    return a.service.kind == b.service.kind && a.service.source == b.service.source &&
        a.service.destination == b.service.destination && a.service.transaction == b.service.transaction &&
        a.service.message_id == b.service.message_id && a.service.target_version == b.service.target_version &&
        a.service_message_id == b.service_message_id && a.request_id == b.request_id &&
        a.image_name == b.image_name && a.url == b.url && a.checksum_algorithm == b.checksum_algorithm &&
        a.checksum == b.checksum && a.file_size == b.file_size && a.max_retries == b.max_retries &&
        a.auto_activate == b.auto_activate;
}

struct em_fwdnld_request_t {
    std::string request_id{};
    std::string manufacturer{};
    std::string oui{};
    std::string model{};
    std::string hardware_version{};
    std::string target_version{};
    std::string image_name{};
    std::string url{};
    std::string checksum_algorithm{};
    std::vector<uint8_t> checksum{};
    uint32_t file_size = 0;
    uint32_t max_retries = 3;
    // true: Activate firmware by rebooting after successful installation.
    // false: Defer activation until the configured maintenance window.
    bool auto_activate = false;
};

// On failure, output remains unchanged. Input is borrowed only during parsing.
bus_error_t em_fwdnld_parse_input(const bus_data_prop_t *input, em_fwdnld_request_t &output);

#endif // EM_FWDNLD_INPUT_H
