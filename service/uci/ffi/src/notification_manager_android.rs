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

//! Notification Manager for C++ FFI (adapted from uwb-stack's Linux version).
//!
//! Implements the uwb_core NotificationManager trait and forwards notifications
//! to registered C function pointers.

use std::ffi::{CString, c_char};
use std::sync::Mutex;

use log::debug;

use uwb_core::error::{Error as UwbError, Result as UwbResult};
use uwb_core::uci::uci_manager_sync::{NotificationManager, NotificationManagerBuilder};
use uwb_core::uci::{
    CoreNotification, DataRcvNotification, RadarDataRcvNotification, RangingMeasurements,
    RfTestNotification, SessionNotification,
};
use uwb_uci_packets::{
    ExtendedAddressTwoWayRangingMeasurement, ShortAddressTwoWayRangingMeasurement, StatusCode,
};

// =============================================================================
// Helper Structures
// =============================================================================

#[derive(Debug, PartialEq)]
enum MacAddress {
    Short(u16),
    Extended(u64),
}

struct TwoWayRangingMeasurement {
    mac_address: MacAddress,
    status: StatusCode,
    nlos: u8,
    distance: u16,
    aoa_azimuth: u16,
    aoa_azimuth_fom: u8,
    aoa_elevation: u16,
    aoa_elevation_fom: u8,
    aoa_destination_azimuth: u16,
    aoa_destination_azimuth_fom: u8,
    aoa_destination_elevation: u16,
    aoa_destination_elevation_fom: u8,
    slot_index: u8,
    rssi: u8,
}

impl From<ShortAddressTwoWayRangingMeasurement> for TwoWayRangingMeasurement {
    fn from(m: ShortAddressTwoWayRangingMeasurement) -> Self {
        TwoWayRangingMeasurement {
            mac_address: MacAddress::Short(m.mac_address),
            status: m.status,
            nlos: m.nlos,
            distance: m.distance,
            aoa_azimuth: m.aoa_azimuth,
            aoa_azimuth_fom: m.aoa_azimuth_fom,
            aoa_elevation: m.aoa_elevation,
            aoa_elevation_fom: m.aoa_elevation_fom,
            aoa_destination_azimuth: m.aoa_destination_azimuth,
            aoa_destination_azimuth_fom: m.aoa_destination_azimuth_fom,
            aoa_destination_elevation: m.aoa_destination_elevation,
            aoa_destination_elevation_fom: m.aoa_destination_elevation_fom,
            slot_index: m.slot_index,
            rssi: m.rssi,
        }
    }
}

impl From<ExtendedAddressTwoWayRangingMeasurement> for TwoWayRangingMeasurement {
    fn from(m: ExtendedAddressTwoWayRangingMeasurement) -> Self {
        TwoWayRangingMeasurement {
            mac_address: MacAddress::Extended(m.mac_address),
            status: m.status,
            nlos: m.nlos,
            distance: m.distance,
            aoa_azimuth: m.aoa_azimuth,
            aoa_azimuth_fom: m.aoa_azimuth_fom,
            aoa_elevation: m.aoa_elevation,
            aoa_elevation_fom: m.aoa_elevation_fom,
            aoa_destination_azimuth: m.aoa_destination_azimuth,
            aoa_destination_azimuth_fom: m.aoa_destination_azimuth_fom,
            aoa_destination_elevation: m.aoa_destination_elevation,
            aoa_destination_elevation_fom: m.aoa_destination_elevation_fom,
            slot_index: m.slot_index,
            rssi: m.rssi,
        }
    }
}

// =============================================================================
// C-Compatible Ranging Data Structure
// =============================================================================

/// C-compatible Two-Way Ranging Measurement structure.
/// This must match the C++ side exactly.
#[repr(C)]
pub struct CTwoWayRangingMeasurement {
    pub mac_address: u16,
    pub status: u8,
    pub nlos: u8,
    pub distance: u16,
    pub aoa_azimuth: i16,
    pub aoa_azimuth_fom: u8,
    pub aoa_elevation: i16,
    pub aoa_elevation_fom: u8,
    pub aoa_destination_azimuth: i16,
    pub aoa_destination_azimuth_fom: u8,
    pub aoa_destination_elevation: i16,
    pub aoa_destination_elevation_fom: u8,
    pub slot_index: u8,
    pub rssi: u8,
}

fn convert_to_c_measurement(m: &TwoWayRangingMeasurement) -> CTwoWayRangingMeasurement {
    let mac_address = match m.mac_address {
        MacAddress::Short(addr) => addr,
        MacAddress::Extended(_) => {
            debug!("Warning: Extended MAC address not supported in C struct, using 0");
            0
        }
    };

    CTwoWayRangingMeasurement {
        mac_address,
        status: u8::from(m.status),
        nlos: m.nlos,
        distance: m.distance,
        aoa_azimuth: m.aoa_azimuth as i16,
        aoa_azimuth_fom: m.aoa_azimuth_fom,
        aoa_elevation: m.aoa_elevation as i16,
        aoa_elevation_fom: m.aoa_elevation_fom,
        aoa_destination_azimuth: m.aoa_destination_azimuth as i16,
        aoa_destination_azimuth_fom: m.aoa_destination_azimuth_fom,
        aoa_destination_elevation: m.aoa_destination_elevation as i16,
        aoa_destination_elevation_fom: m.aoa_destination_elevation_fom,
        slot_index: m.slot_index,
        rssi: m.rssi,
    }
}

// =============================================================================
// C Callback Types and Storage
// =============================================================================

type DeviceStatusCallback = extern "C" fn(u8, *const c_char);
type CoreErrorCallback = extern "C" fn(u8, *const c_char);
type SessionStatusCallback = extern "C" fn(u32, u32, u8, u8);
type RangingDataCallback = extern "C" fn(
    u32,                             // session_id
    u32,                             // sequence_number
    u32,                             // ranging_interval_ms
    u8,                              // measurement_count
    *const CTwoWayRangingMeasurement, // measurements array
);

static DEVICE_STATUS_CALLBACK: Mutex<Option<DeviceStatusCallback>> = Mutex::new(None);
static CORE_ERROR_CALLBACK: Mutex<Option<CoreErrorCallback>> = Mutex::new(None);
static SESSION_STATUS_CALLBACK: Mutex<Option<SessionStatusCallback>> = Mutex::new(None);
static RANGING_DATA_CALLBACK: Mutex<Option<RangingDataCallback>> = Mutex::new(None);

// =============================================================================
// Callback Registration Functions (called from C++)
// =============================================================================

#[no_mangle]
pub extern "C" fn nativeRegisterDeviceStatusCallback(callback: DeviceStatusCallback) {
    debug!("Registering device status callback");
    *DEVICE_STATUS_CALLBACK.lock().unwrap() = Some(callback);
}

#[no_mangle]
pub extern "C" fn nativeRegisterCoreGenericErrorCallback(callback: CoreErrorCallback) {
    debug!("Registering core error callback");
    *CORE_ERROR_CALLBACK.lock().unwrap() = Some(callback);
}

#[no_mangle]
pub extern "C" fn nativeRegisterSessionStatusCallback(callback: SessionStatusCallback) {
    debug!("Registering session status callback");
    *SESSION_STATUS_CALLBACK.lock().unwrap() = Some(callback);
}

#[no_mangle]
pub extern "C" fn nativeRegisterRangingDataCallback(callback: RangingDataCallback) {
    debug!("Registering ranging data callback");
    *RANGING_DATA_CALLBACK.lock().unwrap() = Some(callback);
}

// =============================================================================
// Notification Manager
// =============================================================================

pub struct NotificationManagerAndroid {
    pub chip_id: String,
}

impl NotificationManagerAndroid {
    pub fn new(chip_id: String) -> Self {
        Self { chip_id }
    }
}

impl NotificationManager for NotificationManagerAndroid {
    fn on_core_notification(&mut self, core_notification: CoreNotification) -> UwbResult<()> {
        debug!("Core notification callback for chip: {}", self.chip_id);

        let chip_id_cstring =
            CString::new(self.chip_id.clone()).map_err(|_| UwbError::ForeignFunctionInterface)?;

        match core_notification {
            CoreNotification::DeviceStatus(device_state) => {
                debug!("Device status notification: state={:?}", device_state);
                if let Some(cb) = *DEVICE_STATUS_CALLBACK.lock().unwrap() {
                    cb(device_state as u8, chip_id_cstring.as_ptr());
                }
            }
            CoreNotification::GenericError(generic_error) => {
                debug!("Core generic error notification: error={:?}", generic_error);
                if let Some(cb) = *CORE_ERROR_CALLBACK.lock().unwrap() {
                    cb(u8::from(generic_error), chip_id_cstring.as_ptr());
                }
            }
        }

        Ok(())
    }

    fn on_session_notification(
        &mut self,
        session_notification: SessionNotification,
    ) -> UwbResult<()> {
        debug!("Session notification callback for chip: {}", self.chip_id);

        match session_notification {
            SessionNotification::Status {
                session_id,
                session_token,
                session_state,
                reason_code,
            } => {
                debug!(
                    "Session status: id={}, token={}, state={:?}, reason={}",
                    session_id, session_token, session_state, reason_code
                );
                if let Some(cb) = *SESSION_STATUS_CALLBACK.lock().unwrap() {
                    cb(session_id, session_token, session_state as u8, reason_code);
                }
            }
            SessionNotification::SessionInfo(range_data) => {
                debug!("Ranging data notification received");

                let process_measurements = |measurements: Vec<TwoWayRangingMeasurement>| {
                    let c_measurements: Vec<CTwoWayRangingMeasurement> =
                        measurements.iter().map(convert_to_c_measurement).collect();

                    if let Some(cb) = *RANGING_DATA_CALLBACK.lock().unwrap() {
                        cb(
                            range_data.session_token,
                            range_data.sequence_number,
                            range_data.current_ranging_interval_ms,
                            c_measurements.len() as u8,
                            c_measurements.as_ptr(),
                        );
                    }
                };

                match &range_data.ranging_measurements {
                    RangingMeasurements::ShortAddressTwoWay(measurements) => {
                        let converted: Vec<TwoWayRangingMeasurement> =
                            measurements.iter().cloned().map(Into::into).collect();
                        process_measurements(converted);
                    }
                    RangingMeasurements::ExtendedAddressTwoWay(measurements) => {
                        let converted: Vec<TwoWayRangingMeasurement> =
                            measurements.iter().cloned().map(Into::into).collect();
                        process_measurements(converted);
                    }
                    _ => {
                        debug!("Unsupported ranging measurement type");
                    }
                }
            }
            _ => {
                debug!("Unhandled session notification type");
            }
        }

        Ok(())
    }

    fn on_vendor_notification(
        &mut self,
        vendor_notification: uwb_core::params::RawUciMessage,
    ) -> UwbResult<()> {
        debug!(
            "Vendor notification for chip: {} (gid={}, oid={})",
            self.chip_id, vendor_notification.gid, vendor_notification.oid
        );
        Ok(())
    }

    fn on_data_rcv_notification(
        &mut self,
        _data_rcv_notf: DataRcvNotification,
    ) -> UwbResult<()> {
        debug!("Data receive notification (not implemented)");
        Ok(())
    }

    fn on_radar_data_rcv_notification(
        &mut self,
        _radar_data_rcv_notification: RadarDataRcvNotification,
    ) -> UwbResult<()> {
        debug!("Radar data receive notification (not implemented)");
        Ok(())
    }

    fn on_rf_test_notification(
        &mut self,
        _rf_test_notification: RfTestNotification,
    ) -> UwbResult<()> {
        debug!("RF test notification (not implemented)");
        Ok(())
    }
}

// =============================================================================
// NotificationManager Builder
// =============================================================================

pub struct NotificationManagerAndroidBuilder {
    chip_id: String,
}

impl NotificationManagerAndroidBuilder {
    pub fn new(chip_id: String) -> Self {
        Self { chip_id }
    }
}

impl NotificationManagerBuilder for NotificationManagerAndroidBuilder {
    type NotificationManager = NotificationManagerAndroid;

    fn build(self) -> Option<Self::NotificationManager> {
        Some(NotificationManagerAndroid::new(self.chip_id))
    }
}
