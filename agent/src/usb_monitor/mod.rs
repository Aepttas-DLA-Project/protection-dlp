use std::ptr::null_mut;
use tracing::{info, warn};
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
// In windows-rs 0.52, ALL window-class / device-change message items are in WindowsAndMessaging.
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassExW,
    TranslateMessage, CW_USEDEFAULT, MSG, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WM_DEVICECHANGE,
    DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE,
    DEV_BROADCAST_HDR, DBT_DEVTYP_DEVICEINTERFACE,
    DEV_BROADCAST_VOLUME, DBT_DEVTYP_VOLUME,
    RegisterDeviceNotificationW, DEV_BROADCAST_DEVICEINTERFACE_W, DEVICE_NOTIFY_WINDOW_HANDLE,
};
// CM API for querying device properties directly from a device interface path.
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_Interface_PropertyW, CR_SUCCESS,
};
// DEVPROPKEY descriptors for the properties we query.
use windows::Win32::Devices::Properties::{
    DEVPROPKEY, DEVPROPTYPE,
    DEVPKEY_Device_FriendlyName,
    DEVPKEY_Device_Manufacturer,
};
use crate::events::models::{EndpointEvent, EventType, Severity};
use crate::utils::AppError;
use std::sync::{mpsc::Sender, Mutex};
use lazy_static::lazy_static;

lazy_static! {
    static ref GLOBAL_EVENT_TX: Mutex<Option<Sender<EndpointEvent>>> = Mutex::new(None);
}

pub struct UsbMonitor {
    enabled: bool,
}

/// GUID for generic USB device interface: {A5DCBF10-6530-11D2-901F-00C04FB951ED}
const GUID_DEVINTERFACE_USB_DEVICE: GUID = GUID {
    data1: 0xA5DCBF10,
    data2: 0x6530,
    data3: 0x11D2,
    data4: [0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED],
};

impl UsbMonitor {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn start(&self, tx: Sender<EndpointEvent>) -> Result<(), AppError> {
        if !self.enabled {
            info!("USB Monitor is disabled.");
            return Ok(());
        }

        // Store the sender globally so the static wnd_proc callback can reach it.
        if let Ok(mut global_tx) = GLOBAL_EVENT_TX.lock() {
            *global_tx = Some(tx);
        }

        info!("Starting USB Monitor...");

        unsafe {
            let h_instance = GetModuleHandleW(None)
                .map_err(|e| AppError::ServiceError(format!("GetModuleHandleW failed: {:?}", e)))?;

            let class_name: Vec<u16> = "AepttasUsbMonitorClass\0".encode_utf16().collect();

            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(wnd_proc),
                hInstance: h_instance.into(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };

            if RegisterClassExW(&wc) == 0 {
                return Err(AppError::ServiceError(
                    "Failed to register USB monitor window class".to_string(),
                ));
            }

            // Create a hidden message-only window to receive WM_DEVICECHANGE.
            // HWND wraps `isize` in windows-rs 0.52 — use HWND(0) for null.
            let hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(null_mut()),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                HWND(0),
                None,
                h_instance,
                None,
            );

            if hwnd.0 == 0 {
                return Err(AppError::ServiceError(
                    "Failed to create hidden USB monitor window".to_string(),
                ));
            }

            // Register for USB device interface arrival/removal notifications.
            let mut filter = DEV_BROADCAST_DEVICEINTERFACE_W {
                dbcc_size: std::mem::size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as u32,
                dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE.0, // field is u32, constant is typed
                dbcc_reserved: 0,
                dbcc_classguid: GUID_DEVINTERFACE_USB_DEVICE,
                dbcc_name: [0; 1],
            };

            let _h_dev_notify = RegisterDeviceNotificationW(
                hwnd,
                &mut filter as *mut _ as *mut std::ffi::c_void,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
            .map_err(|e| AppError::ServiceError(format!("RegisterDeviceNotificationW failed: {:?}", e)))?;

            info!("USB Monitor registered for WM_DEVICECHANGE. Entering message loop.");

            // Blocking Windows message loop. GetMessageW returns FALSE only on WM_QUIT.
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, HWND(0), 0, 0).as_bool() {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        Ok(())
    }
}

/// Window procedure — receives WM_DEVICECHANGE messages from Windows.
unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_DEVICECHANGE {
        let event_code = wparam.0 as u32;

        if event_code == DBT_DEVICEARRIVAL || event_code == DBT_DEVICEREMOVECOMPLETE {
            if lparam.0 != 0 {
                let hdr = &*(lparam.0 as *const DEV_BROADCAST_HDR);

                // ── USB device interface arrived / removed ───────────────────────
                if hdr.dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE {
                    // Cast to the full device-interface structure to read device path.
                    let dbi = &*(lparam.0 as *const DEV_BROADCAST_DEVICEINTERFACE_W);

                    // dbcc_name is a flexible wide-string field. Read it from its pointer.
                    let device_path_wide = dbi.dbcc_name.as_ptr();
                    let device_path = read_wide_str(device_path_wide);

                    let is_arrival = event_code == DBT_DEVICEARRIVAL;
                    let et = if is_arrival {
                        EventType::UsbConnected
                    } else {
                        EventType::UsbDisconnected
                    };

                    let mut endpoint_event = EndpointEvent::new(et, Severity::Info);

                    // On arrival, enrich with real device metadata from the OS.
                    // On removal, the device is already gone — metadata is unavailable.
                    if is_arrival && !device_path.is_empty() {
                        let meta = query_usb_device_metadata(&device_path, device_path_wide);
                        endpoint_event.metadata = Some(meta);
                        info!(
                            "USB device connected: path={}",
                            device_path
                        );
                    }

                    if let Ok(guard) = GLOBAL_EVENT_TX.lock() {
                        if let Some(tx) = guard.as_ref() {
                            let _ = tx.send(endpoint_event);
                        }
                    }
                }

                // ── Storage volume mounted / unmounted ──────────────────────────
                if hdr.dbch_devicetype == DBT_DEVTYP_VOLUME {
                    let vol = &*(lparam.0 as *const DEV_BROADCAST_VOLUME);
                    if let Some(drive_letter) = drive_letter_from_mask(vol.dbcv_unitmask) {
                        let et = if event_code == DBT_DEVICEARRIVAL {
                            EventType::UsbStorageMounted
                        } else {
                            EventType::UsbStorageUnmounted
                        };

                        let mut endpoint_event = EndpointEvent::new(et, Severity::Info);
                        endpoint_event.drive_letter = Some(format!("{}:\\", drive_letter));

                        if let Ok(guard) = GLOBAL_EVENT_TX.lock() {
                            if let Some(tx) = guard.as_ref() {
                                let _ = tx.send(endpoint_event);
                            }
                        }
                    }
                }
            }
        }
        return LRESULT(1); // Non-zero = we handled WM_DEVICECHANGE
    }

    DefWindowProcW(hwnd, msg, wparam, lparam)
}

// ── USB Device Metadata Enrichment ──────────────────────────────────────────

/// Query real device metadata for a connected USB device.
///
/// `device_path`      — the UTF-8 form of the device interface path  
///                      e.g. `\\?\USB#VID_04E8&PID_6860#SERIAL#{...}`  
/// `device_path_wide` — pointer to the same path as a null-terminated wide string  
///                      (passed to CM APIs which need PCWSTR)
///
/// Returns a `serde_json::Value` with whatever the OS can tell us.
/// All fields are best-effort — nothing is fabricated.
unsafe fn query_usb_device_metadata(
    device_path: &str,
    device_path_wide: *const u16,
) -> serde_json::Value {
    // 1. Parse VID / PID / serial from the device path string.
    //    Format: \\?\USB#VID_XXXX&PID_XXXX#SERIAL#...
    let (vid, pid, serial) = parse_vid_pid_serial(device_path);

    // 2. Query the friendly name directly from the device interface path.
    //    CM_Get_Device_Interface_PropertyW talks to cfgmgr32.dll and works for
    //    phones (MTP / ADB) as well as mass-storage drives.
    let friendly_name = query_device_interface_string_property(
        device_path_wide,
        &DEVPKEY_Device_FriendlyName,
    );

    // 3. Query manufacturer name.
    let manufacturer = query_device_interface_string_property(
        device_path_wide,
        &DEVPKEY_Device_Manufacturer,
    );

    // 4. Attempt a human-readable vendor name from the VID if the OS didn't give one.
    let vendor_name = manufacturer
        .clone()
        .or_else(|| vid.as_deref().and_then(known_vendor_name));

    serde_json::json!({
        "vid":           vid,
        "pid":           pid,
        "serial":        serial,
        "friendly_name": friendly_name,
        "manufacturer":  vendor_name,
        "device_path":   device_path,
    })
}

/// Call `CM_Get_Device_Interface_PropertyW` and interpret the result as a UTF-16 string.
/// Returns `None` on any error — the OS may not have this property for all devices.
unsafe fn query_device_interface_string_property(
    device_path_wide: *const u16,
    property_key: &DEVPROPKEY,
) -> Option<String> {
    // First call: query the required buffer size.
    let mut prop_type: DEVPROPTYPE = DEVPROPTYPE(0);
    let mut required_size: u32 = 0;

    let _ret = CM_Get_Device_Interface_PropertyW(
        PCWSTR(device_path_wide),
        property_key as *const DEVPROPKEY,
        &mut prop_type,
        None, // null buffer → just get the size
        &mut required_size,
        0,
    );

    // ERROR_INSUFFICIENT_BUFFER (0x1A) means the call worked but we need a bigger buffer.
    // CR_SUCCESS with size 0 means empty property — also skip.
    if required_size == 0 {
        return None;
    }

    // Second call: actually retrieve the string bytes.
    let mut buffer: Vec<u8> = vec![0u8; required_size as usize];
    let ret2 = CM_Get_Device_Interface_PropertyW(
        PCWSTR(device_path_wide),
        property_key as *const DEVPROPKEY,
        &mut prop_type,
        Some(buffer.as_mut_ptr()),
        &mut required_size,
        0,
    );

    if ret2 != CR_SUCCESS {
        return None;
    }

    // The property is a UTF-16 string (DEVPROP_TYPE_STRING).
    // Cast the byte buffer to a u16 slice and decode.
    if buffer.len() < 2 || buffer.len() % 2 != 0 {
        return None;
    }

    let u16_len = buffer.len() / 2;
    let u16_slice = std::slice::from_raw_parts(buffer.as_ptr() as *const u16, u16_len);

    // Strip trailing null characters.
    let end = u16_slice.iter().position(|&c| c == 0).unwrap_or(u16_len);
    let result = String::from_utf16_lossy(&u16_slice[..end]);

    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

/// Parse VID, PID, and serial number from a Windows device interface path.
///
/// Input:  `\\?\USB#VID_04E8&PID_6860#S3AMW30B123456#{a5dcbf10-...}`  
/// Output: `(Some("04E8"), Some("6860"), Some("S3AMW30B123456"))`
fn parse_vid_pid_serial(path: &str) -> (Option<String>, Option<String>, Option<String>) {
    // Normalise: strip leading `\\?\` and split on `#`.
    let stripped = path.trim_start_matches(r"\\?\").trim_start_matches(r"\\?\\");
    let parts: Vec<&str> = stripped.splitn(4, '#').collect();
    // parts[0] = "USB" | "HID" | etc.
    // parts[1] = "VID_XXXX&PID_XXXX" (and possibly &MI_XX for composite devices)
    // parts[2] = serial / instance ID
    // parts[3] = GUID

    let (vid, pid) = parts.get(1).map_or((None, None), |ids| {
        let mut vid = None;
        let mut pid = None;
        for token in ids.split('&') {
            let t = token.to_uppercase();
            if t.starts_with("VID_") {
                vid = Some(t[4..].to_string());
            } else if t.starts_with("PID_") {
                pid = Some(t[4..].to_string());
            }
        }
        (vid, pid)
    });

    let serial = parts
        .get(2)
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());

    (vid, pid, serial)
}

/// Read a null-terminated UTF-16 string from a raw pointer.
/// Returns an empty string if the pointer is null.
unsafe fn read_wide_str(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

/// Convert a volume-arrival bitmask to a drive letter.
/// Bit 0 = A:, bit 1 = B:, bit 2 = C:, …
fn drive_letter_from_mask(mut mask: u32) -> Option<char> {
    for i in 0u8..26 {
        if (mask & 1) != 0 {
            return Some((b'A' + i) as char);
        }
        mask >>= 1;
    }
    None
}

/// Best-effort VID → vendor name lookup for the most common USB vendors.
/// Only used as a fallback when the OS doesn't supply a manufacturer string.
fn known_vendor_name(vid: &str) -> Option<String> {
    let name = match vid.to_uppercase().as_str() {
        "04E8" => "Samsung",
        "18D1" => "Google (Android)",
        "2717" => "Xiaomi",
        "12D1" => "Huawei",
        "19D2" => "ZTE",
        "0BBD" => "Oppo",
        "22D9" => "Oppo/OnePlus",
        "05AC" => "Apple",
        "0403" => "FTDI",
        "0781" => "SanDisk",
        "0951" => "Kingston",
        "058F" => "Alcor (USB hub)",
        "8087" => "Intel (USB controller)",
        "046D" => "Logitech",
        "045E" => "Microsoft",
        "0BDA" => "Realtek",
        _ => return None,
    };
    Some(name.to_string())
}
