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

#include "em_fwdnld_input.h"
#include <cstring>
#include <new>
#include <string_view>
#include <utility>

struct em_fwdnld_string_field_t {
    const char *name;
    std::string em_fwdnld_request_t::*member;
    size_t max;
    bool required;
};

static constexpr em_fwdnld_string_field_t strings[] = {
    {"ExtFwDwnldReqId", &em_fwdnld_request_t::request_id, EM_FWDNLD_REQUEST_ID_MAX_LEN, true},
    {"Manufacturer", &em_fwdnld_request_t::manufacturer, 128, false},
    {"ManufacturerOUI", &em_fwdnld_request_t::oui, EM_FWDNLD_OUI_STR_LEN, true},
    {"HardwareModel", &em_fwdnld_request_t::model, 128, true},
    {"HardwareVersion", &em_fwdnld_request_t::hardware_version, EM_FWDNLD_VERSION_MAX_LEN, true},
    {"TargetFirmwareVersion", &em_fwdnld_request_t::target_version, EM_FWDNLD_VERSION_MAX_LEN, true},
    {"FirmwareName", &em_fwdnld_request_t::image_name, EM_FWDNLD_IMAGE_NAME_MAX_LEN, false},
    {"URL", &em_fwdnld_request_t::url, EM_FWDNLD_URL_MAX_LEN, true},
    {"CheckSumAlgorithm", &em_fwdnld_request_t::checksum_algorithm, EM_FWDNLD_CHECKSUM_ALGORITHM_MAX_LEN, true},
};

static constexpr size_t string_count = sizeof(strings) / sizeof(strings[0]);
static constexpr size_t field_count = string_count + 4;

static bool get_string(const raw_data_t &v, size_t max, std::string &out)
{
    const auto n = static_cast<size_t>(v.raw_data_len);
    if (v.data_type != bus_data_type_string || !v.raw_data.bytes || n == 0 || n > max + 1)
        return false;

    const auto *s = static_cast<const char *>(v.raw_data.bytes);

    if (s[n - 1] != '\0' || !em_fwdnld_valid_text(std::string_view(s, n - 1), max, false))
        return false;

    out.assign(s, n - 1);
    return true;
}

static bool get_uint(const raw_data_t &v, uint32_t &out)
{
    if (v.data_type != bus_data_type_uint32 || v.raw_data_len != sizeof(uint32_t))
        return false;

    out = v.raw_data.u32;
    return true;
}

static bool valid_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int hex_nibble(uint8_t c) noexcept
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Native RBUS clients supply binary bytes. CLI clients may supply ASCII hex
// in the byte array. Normalize only at admission; the wire format stays binary.
static bool normalize_checksum(em_fwdnld_request_t &request) noexcept
{
    const auto expected = em_fwdnld_checksum_length(
        em_fwdnld_checksum_algorithm(request.checksum_algorithm));
    auto &digest = request.checksum;
    if (expected == 0)
        return false;
    if (digest.size() == expected)
        return true;
    if (digest.size() != 2 * expected)
        return false;
    for (size_t i = 0; i < expected; ++i) {
        const int hi = hex_nibble(digest[2 * i]);
        const int lo = hex_nibble(digest[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        digest[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    digest.resize(expected);
    return true;
}

bus_error_t em_fwdnld_parse_input(const bus_data_prop_t *input, em_fwdnld_request_t &output)
{
    try {
        em_fwdnld_request_t r;
        bool seen[field_count] = {};
        size_t count = 0;
        for (auto *p = input; p; p = p->next_data) {
            if (++count > field_count + 1)
                return bus_error_invalid_input;

            if (!p->is_data_set) {
                if (p != input || p->name_len != 0) {
                    return bus_error_invalid_input;
                }
                continue;
            }

            const size_t n = p->name_len;
            if (n < 2 || n > sizeof(p->name) || p->name[n - 1] != '\0' || std::memchr(p->name, '\0', n - 1))
                return bus_error_invalid_input;

            const std::string_view name(p->name, n - 1);
            size_t i = 0;

            for (; i < string_count; ++i) {
                if (name == strings[i].name)
                    break;
            }
            if (i < string_count) {
                if (seen[i] || !get_string(p->value, strings[i].max, r.*(strings[i].member)))
                    return bus_error_invalid_input;
            } else if (name == "FileSize") {
                i = string_count;
                if (!get_uint(p->value, r.file_size) || r.file_size == 0)
                    return bus_error_invalid_input;
            } else if (name == "MaxRetryCount") {
                i = string_count + 1;
                if (!get_uint(p->value, r.max_retries) || r.max_retries > EM_FWDNLD_MAX_RETRY_COUNT)
                    return bus_error_invalid_input;
            } else if (name == "AutoActivate") {
                i = string_count + 2;
                if (p->value.data_type != bus_data_type_boolean || p->value.raw_data_len != sizeof(bool))
                    return bus_error_invalid_input;
                r.auto_activate = p->value.raw_data.b;
            } else if (name == "CheckSum") {
                i = string_count + 3;
                const auto nbytes = p->value.raw_data_len;
                if (p->value.data_type != bus_data_type_bytes || !p->value.raw_data.bytes ||
                        nbytes == 0 || nbytes > 2 * EM_FWDNLD_CHECKSUM_MAX_LEN)
                    return bus_error_invalid_input;
                const auto *b = static_cast<const uint8_t *>(p->value.raw_data.bytes);
                r.checksum.assign(b, b + nbytes);
            } else {
                return bus_error_invalid_input;
            }

            if (seen[i])
                return bus_error_invalid_input;

            seen[i] = true;
        }
        for (size_t i = 0; i < string_count; ++i) {
            if (strings[i].required && (!seen[i] || (r.*(strings[i].member)).find_first_not_of(' ') == std::string::npos))
                return bus_error_invalid_input;
        }

        if (!seen[string_count + 2] || !seen[string_count + 3] || r.oui.size() != EM_FWDNLD_OUI_STR_LEN ||
                !normalize_checksum(r) ||
                !em_fwdnld_valid_path_fields(r.request_id, r.target_version, r.image_name, r.url,
                    em_fwdnld_checksum_algorithm(r.checksum_algorithm), r.checksum.size(), r.max_retries)) {
            return bus_error_invalid_input;
        }

        for (char &c : r.oui) {
            if (!valid_hex(c)) {
                return bus_error_invalid_input;
            }
            if (c >= 'a' && c <= 'f') {
                c = static_cast<char>(c - 'a' + 'A');
            }
        }
        output = std::move(r);
        return bus_error_success;

    } catch (const std::bad_alloc &) {
        return bus_error_out_of_resources;
    }
}
