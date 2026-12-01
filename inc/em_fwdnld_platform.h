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

#ifndef EM_FWDNLD_PLATFORM_H
#define EM_FWDNLD_PLATFORM_H

#include "em_fwdnld_input.h"

// legacy stages metadata and triggers the existing install/reboot workflow
// only when AutoActivate is true. extended remains staging-only.
enum class em_fwdnld_platform_mode_t { disabled, legacy, extended, invalid };

enum class em_fwdnld_platform_status_t {
    disabled, invalid_mode, invalid_metadata, unsupported_url,
    filename_mismatch, legacy_limit, platform_unavailable, platform_busy,
    preflight_failed, write_failed, readback_failed,
    legacy_metadata_staged, metadata_staged, internal_error, metadata_validated,
    platform_recovery_required, trigger_submitted, trigger_failed
};

struct em_fwdnld_platform_result_t {
    em_fwdnld_platform_status_t status = em_fwdnld_platform_status_t::internal_error;
    const char *property = nullptr; // Static property name, never a property value.
    bus_error_t bus_rc = bus_error_success;
    unsigned int writes_completed = 0;
};

em_fwdnld_platform_mode_t em_fwdnld_platform_mode(const char *value) noexcept;
const char *em_fwdnld_platform_status_name(em_fwdnld_platform_status_t status) noexcept;

// Pure, allocation-free validation of the configured backend representation.
// A successful result is metadata_validated; no RBUS admission is implied.
em_fwdnld_platform_result_t em_fwdnld_platform_validate_metadata(
    const em_fwdnld_path_request_t &path, em_fwdnld_platform_mode_t mode) noexcept;

// The caller owns an open consumer bus handle and serializes calls. No bus
// initialization or provider registration is done here. The old CCSP data
// model expects a directory URL and a separate filename. Reject unrepresentable
// URLs. Extended mode requires the five proposed properties. legacy
// submits FirmwareDownloadNow once after verified staging if AutoActivate is true; the caller must
// prevent further operations after any trigger attempt until recovery/reboot.
em_fwdnld_platform_result_t em_fwdnld_platform_stage_metadata(
    wifi_bus_desc_t &desc, bus_handle_t &handle,
    const em_fwdnld_path_request_t &path, em_fwdnld_platform_mode_t mode);

// Read-only existing Platform Manager status. The output remains unchanged
// on an unknown status, malformed data or RBUS error.
bool em_fwdnld_platform_read_phase(wifi_bus_desc_t &desc, bus_handle_t &handle,
    em_fwdnld_phase_t &phase);

#endif // EM_FWDNLD_PLATFORM_H
