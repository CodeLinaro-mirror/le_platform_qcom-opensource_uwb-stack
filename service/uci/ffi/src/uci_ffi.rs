// Copyright 2022, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Changes from Qualcomm Technologies, Inc. are provided under the following license:
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// SPDX-License-Identifier: BSD-3-Clause-Clear

//! UWB UCI FFI Implementation
//!
//! Provides extern "C" functions callable from C++ to drive UWB ranging
//! via uwb_core's UciManagerSync, using the AIDL-based uci_hal_android.

use std::collections::HashMap;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_long, c_uchar, c_void};
use std::ptr;
use std::sync::RwLock;

use log::error;
use tokio::runtime::Runtime;

// =============================================================================
// C-Compatible Device Info Response
// =============================================================================

/// C-compatible device info response returned by nativeDoInitialize.
/// This struct has a defined layout that C code can safely read.
#[repr(C)]
pub struct CDeviceInfoResponse {
    /// UCI status code.
    pub status: u16,
    /// UCI version.
    pub uci_version: u16,
    /// MAC version.
    pub mac_version: u16,
    /// PHY version.
    pub phy_version: u16,
    /// UCI test version.
    pub uci_test_version: u16,
    /// Length of vendor specific info.
    pub vendor_spec_info_len: u16,
    /// Vendor specific info bytes.
    pub vendor_spec_info: [u8; 256],
}

use uci_hal_android::uci_hal_android::UciHalAndroid;
use uwb_core::error::{Error, Result};
use uwb_core::params::{AppConfigTlv, CountryCode, GetDeviceInfoResponse, RawAppConfigTlv,
                        SetAppConfigResponse};
use uwb_core::uci::pcapng_uci_logger_factory::PcapngUciLoggerFactoryBuilder;
use uwb_core::uci::uci_logger::UciLoggerMode;
use uwb_core::uci::uci_logger_factory::UciLoggerFactory;
use uwb_core::uci::uci_manager_sync::UciManagerSync;
use uwb_core::uci::UciManagerImpl;
use uwb_uci_packets::{AppConfigTlvType, SessionType};

use crate::notification_manager_android::NotificationManagerAndroidBuilder;

// =============================================================================
// Constants
// =============================================================================

const UCI_LOG_PATH: &str = "/data/misc/apexdata/com.android.uwb/log";
const UCI_LOG_PREFIX: &str = "uwb_uci";

// =============================================================================
// Global State
// =============================================================================

static DISPATCHER: RwLock<Option<Dispatcher>> = RwLock::new(None);

// =============================================================================
// Dispatcher
// =============================================================================

pub(crate) struct Dispatcher {
    pub manager_map: HashMap<String, UciManagerSync<UciManagerImpl>>,
    _runtime: Runtime,
}

impl Dispatcher {
    fn new<T: AsRef<str>>(chip_ids: &[T]) -> Result<Dispatcher> {
        let runtime = Runtime::new().map_err(|_| Error::ForeignFunctionInterface)?;
        let mut manager_map = HashMap::<String, UciManagerSync<UciManagerImpl>>::new();
        let mut log_file_factory = PcapngUciLoggerFactoryBuilder::new()
            .log_path(UCI_LOG_PATH.into())
            .filename_prefix(UCI_LOG_PREFIX.to_owned())
            .runtime_handle(runtime.handle().to_owned())
            .build()
            .ok_or(Error::Unknown)?;

        for chip_id in chip_ids {
            let logger = log_file_factory
                .build_logger(chip_id.as_ref())
                .ok_or(Error::Unknown)?;
            let manager = UciManagerSync::new(
                UciHalAndroid::new(chip_id.as_ref()),
                NotificationManagerAndroidBuilder::new(chip_id.as_ref().to_owned()),
                logger,
                UciLoggerMode::Filtered,
                runtime.handle().to_owned(),
            )?;
            manager_map.insert(chip_id.as_ref().to_string(), manager);
        }
        Ok(Self {
            manager_map,
            _runtime: runtime,
        })
    }

    pub fn new_dispatcher<T: AsRef<str>>(chip_ids: &[T]) -> Result<()> {
        if DISPATCHER.try_read().map_err(|_| Error::Unknown)?.is_some() {
            error!("UCI FFI: Dispatcher already exists.");
            return Err(Error::BadParameters);
        }
        let dispatcher = Dispatcher::new(chip_ids)?;
        DISPATCHER
            .write()
            .map_err(|_| Error::Unknown)?
            .replace(dispatcher);
        Ok(())
    }

    pub fn get_dispatcher_ptr() -> Result<*const Dispatcher> {
        let read_lock = DISPATCHER.read().map_err(|_| Error::Unknown)?;
        match &*read_lock {
            Some(dispatcher_ref) => Ok(dispatcher_ref),
            None => Err(Error::BadParameters),
        }
    }

    pub fn destroy_dispatcher() -> Result<()> {
        if DISPATCHER.try_read().map_err(|_| Error::Unknown)?.is_none() {
            error!("UCI FFI: Dispatcher does not exist.");
            return Err(Error::BadParameters);
        }
        let _ = DISPATCHER.write().map_err(|_| Error::Unknown)?.take();
        Ok(())
    }

    pub fn get_uci_manager(chip_id: &str) -> Result<&'static UciManagerSync<UciManagerImpl>> {
        let dispatcher = DISPATCHER.read().map_err(|_| Error::Unknown)?;
        match &*dispatcher {
            Some(d) => {
                // SAFETY: The dispatcher is held in a static RwLock and outlives all callers.
                let manager = unsafe {
                    std::mem::transmute::<&UciManagerSync<_>, &'static UciManagerSync<_>>(
                        d.manager_map.get(chip_id).ok_or(Error::BadParameters)?,
                    )
                };
                Ok(manager)
            }
            None => Err(Error::BadParameters),
        }
    }
}

// =============================================================================
// Helper Functions
// =============================================================================

fn parse_app_config_tlv_vec(
    no_of_params: i32,
    mut byte_array: &[u8],
) -> Result<Vec<AppConfigTlv>> {
    let mut parsed_tlvs_len = 0;
    let received_tlvs_len = byte_array.len();
    let mut tlvs = Vec::<AppConfigTlv>::new();

    for _i in 0..no_of_params {
        const TLV_HEADER_SIZE: usize = 2;

        if byte_array.len() < TLV_HEADER_SIZE {
            error!("Not enough bytes for TLV header. Remaining: {}", byte_array.len());
            return Err(Error::BadParameters);
        }

        let cfg_id_byte = byte_array[0];
        let length = byte_array[1] as usize;

        if byte_array.len() < TLV_HEADER_SIZE + length {
            error!(
                "Not enough bytes for TLV value. Need: {}, Have: {}",
                TLV_HEADER_SIZE + length,
                byte_array.len()
            );
            return Err(Error::BadParameters);
        }

        let cfg_id =
            AppConfigTlvType::try_from(cfg_id_byte).map_err(|_| Error::BadParameters)?;
        let value = byte_array[TLV_HEADER_SIZE..TLV_HEADER_SIZE + length].to_vec();
        let raw_tlv = RawAppConfigTlv { cfg_id, v: value };
        tlvs.push(AppConfigTlv::from(raw_tlv));

        byte_array = &byte_array[TLV_HEADER_SIZE + length..];
        parsed_tlvs_len += TLV_HEADER_SIZE + length;
    }

    if parsed_tlvs_len != received_tlvs_len {
        error!(
            "Not all bytes were parsed. Parsed: {}, Total: {}",
            parsed_tlvs_len, received_tlvs_len
        );
        return Err(Error::BadParameters);
    }

    Ok(tlvs)
}

// =============================================================================
// FFI Functions
// =============================================================================

/// Initialize native library.
#[no_mangle]
pub extern "C" fn nativeInit() -> c_uchar {
    // Initialize Android logging
    logger::init(
        logger::Config::default()
            .with_tag_on_device("uwb_ffi")
            .with_max_level(log::LevelFilter::Trace)
            .with_filter("trace"),
    );
    1
}

/// Create the dispatcher.
#[no_mangle]
pub extern "C" fn nativeDispatcherNew(
    chip_ids: *const *const c_char,
    chip_count: c_int,
) -> c_long {
    match native_dispatcher_new(chip_ids, chip_count) {
        Ok(ptr) => ptr as c_long,
        Err(e) => {
            error!("nativeDispatcherNew failed: {:?}", e);
            0
        }
    }
}

fn native_dispatcher_new(
    chip_ids: *const *const c_char,
    chip_count: c_int,
) -> Result<*const Dispatcher> {
    if chip_ids.is_null() || chip_count <= 0 {
        return Err(Error::BadParameters);
    }

    let mut chip_id_vec = Vec::new();
    for i in 0..chip_count as usize {
        // SAFETY: chip_ids is a valid array of pointers with chip_count elements.
        let chip_id_ptr = unsafe { *chip_ids.add(i) };
        if chip_id_ptr.is_null() {
            continue;
        }
        // SAFETY: chip_id_ptr is a valid null-terminated C string from the caller.
        let c_str = unsafe { CStr::from_ptr(chip_id_ptr) };
        chip_id_vec.push(c_str.to_str().map_err(|_| Error::BadParameters)?.to_string());
    }

    Dispatcher::new_dispatcher(&chip_id_vec)?;
    Dispatcher::get_dispatcher_ptr()
}

/// Destroy the dispatcher.
#[no_mangle]
pub extern "C" fn nativeDispatcherDestroy() {
    let _ = Dispatcher::destroy_dispatcher();
}

/// Open the HAL for a chip. Returns a pointer to CDeviceInfoResponse or null on failure.
#[no_mangle]
pub extern "C" fn nativeDoInitialize(chip_id_str: *const c_char) -> *mut CDeviceInfoResponse {
    if chip_id_str.is_null() {
        error!("nativeDoInitialize: chip_id_str is NULL");
        return ptr::null_mut();
    }

    match native_do_initialize(chip_id_str) {
        Ok(rsp) => {
            let mut c_rsp = CDeviceInfoResponse {
                status: u16::from(rsp.status),
                uci_version: rsp.uci_version,
                mac_version: rsp.mac_version,
                phy_version: rsp.phy_version,
                uci_test_version: rsp.uci_test_version,
                vendor_spec_info_len: rsp.vendor_spec_info.len() as u16,
                vendor_spec_info: [0u8; 256],
            };
            let copy_len = std::cmp::min(rsp.vendor_spec_info.len(), 256);
            c_rsp.vendor_spec_info[..copy_len]
                .copy_from_slice(&rsp.vendor_spec_info[..copy_len]);
            Box::into_raw(Box::new(c_rsp))
        }
        Err(e) => {
            error!("nativeDoInitialize failed: {:?}", e);
            ptr::null_mut()
        }
    }
}

fn native_do_initialize(chip_id_str: *const c_char) -> Result<GetDeviceInfoResponse> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;
    uci_manager.open_hal()
}

/// Close the HAL for a chip.
#[no_mangle]
pub extern "C" fn nativeDoDeinitialize(chip_id_str: *const c_char) -> c_uchar {
    match native_do_deinitialize(chip_id_str) {
        Ok(_) => 1,
        Err(e) => {
            error!("nativeDoDeinitialize failed: {:?}", e);
            0
        }
    }
}

fn native_do_deinitialize(chip_id_str: *const c_char) -> Result<()> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;
    uci_manager.close_hal(true)
}

/// Initialize a UWB session.
#[no_mangle]
pub extern "C" fn nativeSessionInit(
    session_id: c_int,
    session_type: c_uchar,
    chip_id_str: *const c_char,
) -> c_uchar {
    match native_session_init(session_id, session_type, chip_id_str) {
        Ok(_) => 1,
        Err(e) => {
            error!("nativeSessionInit failed: {:?}", e);
            0
        }
    }
}

fn native_session_init(
    session_id: c_int,
    session_type: c_uchar,
    chip_id_str: *const c_char,
) -> Result<()> {
    let session_type = SessionType::try_from(session_type).map_err(|_| Error::BadParameters)?;
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;
    uci_manager.session_init(session_id as u32, session_type)
}

/// Set app configurations. Returns pointer to SetAppConfigResponse or null on failure.
#[no_mangle]
pub extern "C" fn nativeSetAppConfigurations(
    session_id: c_int,
    no_of_params: c_int,
    _app_config_param_len: c_int,
    app_config_params: *const c_uchar,
    app_config_params_len: c_int,
    chip_id_str: *const c_char,
) -> *mut c_void {
    match native_set_app_configurations(
        session_id,
        no_of_params,
        app_config_params,
        app_config_params_len,
        chip_id_str,
    ) {
        Ok(config_response) => {
            let boxed_response = Box::new(config_response);
            Box::into_raw(boxed_response) as *mut c_void
        }
        Err(e) => {
            error!("nativeSetAppConfigurations failed: {:?}", e);
            ptr::null_mut()
        }
    }
}

fn native_set_app_configurations(
    session_id: c_int,
    no_of_params: c_int,
    app_config_params: *const c_uchar,
    app_config_params_len: c_int,
    chip_id_str: *const c_char,
) -> Result<SetAppConfigResponse> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;

    if app_config_params.is_null() || app_config_params_len <= 0 {
        return Err(Error::BadParameters);
    }

    // SAFETY: app_config_params is a valid buffer of app_config_params_len bytes from the caller.
    let config_byte_array = unsafe {
        std::slice::from_raw_parts(app_config_params, app_config_params_len as usize)
    }
    .to_vec();

    let tlvs = parse_app_config_tlv_vec(no_of_params, &config_byte_array)?;
    uci_manager.session_set_app_config(session_id as u32, tlvs)
}

/// Deinitialize a UWB session.
#[no_mangle]
pub extern "C" fn nativeSessionDeInit(
    session_id: c_int,
    chip_id_str: *const c_char,
) -> c_uchar {
    match native_session_deinit(session_id, chip_id_str) {
        Ok(_) => 1,
        Err(e) => {
            error!("nativeSessionDeInit failed: {:?}", e);
            0
        }
    }
}

fn native_session_deinit(session_id: c_int, chip_id_str: *const c_char) -> Result<()> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;
    uci_manager.session_deinit(session_id as u32)
}

/// Start ranging.
#[no_mangle]
pub extern "C" fn nativeRangingStart(
    session_id: c_int,
    chip_id_str: *const c_char,
) -> c_uchar {
    match native_ranging_start(session_id, chip_id_str) {
        Ok(_) => 1,
        Err(e) => {
            error!("nativeRangingStart failed: {:?}", e);
            0
        }
    }
}

fn native_ranging_start(session_id: c_int, chip_id_str: *const c_char) -> Result<()> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;
    uci_manager.range_start(session_id as u32)
}

/// Stop ranging.
#[no_mangle]
pub extern "C" fn nativeRangingStop(
    session_id: c_int,
    chip_id_str: *const c_char,
) -> c_uchar {
    match native_ranging_stop(session_id, chip_id_str) {
        Ok(_) => 1,
        Err(e) => {
            error!("nativeRangingStop failed: {:?}", e);
            0
        }
    }
}

fn native_ranging_stop(session_id: c_int, chip_id_str: *const c_char) -> Result<()> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;
    uci_manager.range_stop(session_id as u32)
}

/// Set country code.
#[no_mangle]
pub extern "C" fn nativeSetCountryCode(
    country_code: *const c_uchar,
    country_code_len: c_int,
    chip_id_str: *const c_char,
) -> c_uchar {
    match native_set_country_code(country_code, country_code_len, chip_id_str) {
        Ok(_) => 1,
        Err(e) => {
            error!("nativeSetCountryCode failed: {:?}", e);
            0
        }
    }
}

fn native_set_country_code(
    country_code: *const c_uchar,
    country_code_len: c_int,
    chip_id_str: *const c_char,
) -> Result<()> {
    // SAFETY: chip_id_str is a valid null-terminated C string from the caller.
    let c_str = unsafe { CStr::from_ptr(chip_id_str) };
    let chip_id = c_str.to_str().map_err(|_| Error::BadParameters)?;
    let uci_manager = Dispatcher::get_uci_manager(chip_id)?;

    if country_code.is_null() || country_code_len != 2 {
        return Err(Error::BadParameters);
    }

    // SAFETY: country_code is a valid buffer of country_code_len bytes from the caller.
    let country_code_bytes =
        unsafe { std::slice::from_raw_parts(country_code, country_code_len as usize) };

    let country_code_obj =
        CountryCode::new(&[country_code_bytes[0], country_code_bytes[1]])
            .ok_or(Error::BadParameters)?;

    uci_manager.android_set_country_code(country_code_obj)
}
