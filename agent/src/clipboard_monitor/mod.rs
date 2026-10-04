use crate::events::models::{EndpointEvent, EventType, Severity, Action};
use crate::utils::AppError;
use crate::policy::PolicyEngine;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use windows::{
    core::*,
    Win32::Foundation::*,
    Win32::System::DataExchange::*,
    Win32::System::LibraryLoader::GetModuleHandleW,
    Win32::System::Memory::GlobalLock,
    Win32::System::Memory::GlobalUnlock,
    Win32::UI::WindowsAndMessaging::*,
};
use serde_json::json;
use tracing::{error, info, debug, warn};

static mut EVENT_TX: Option<Sender<EndpointEvent>> = None;
static mut POLICY_ENGINE: Option<Arc<PolicyEngine>> = None;

pub struct ClipboardMonitor;

impl ClipboardMonitor {
    pub fn new(policy_engine: Option<Arc<PolicyEngine>>) -> Self {
        unsafe {
            POLICY_ENGINE = policy_engine;
        }
        Self
    }

    pub fn start(&self, tx: Sender<EndpointEvent>) -> std::result::Result<(), AppError> {
        info!("Starting Clipboard Monitor thread.");

        unsafe {
            EVENT_TX = Some(tx);
        }

        std::thread::spawn(|| {
            if let Err(e) = Self::run_message_loop() {
                error!("Clipboard monitor message loop failed: {:?}", e);
            }
        });

        Ok(())
    }

    fn run_message_loop() -> std::result::Result<(), windows::core::Error> {
        unsafe {
            let instance = GetModuleHandleW(None)?;
            let class_name = w!("AepttasShieldClipboardClass");

            let wc = WNDCLASSW {
                lpfnWndProc: Some(clipboard_wnd_proc),
                hInstance: instance.into(),
                lpszClassName: class_name,
                ..Default::default()
            };

            if RegisterClassW(&wc) == 0 {
                return Err(windows::core::Error::from_win32());
            }

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                class_name,
                w!("AepttasShieldClipboardWindow"),
                WINDOW_STYLE::default(),
                0, 0, 0, 0,
                HWND_MESSAGE, // Message-only window
                None,
                instance,
                None,
            );

            if hwnd.0 == 0 {
                return Err(windows::core::Error::from_win32());
            }

            // Register this window to receive WM_CLIPBOARDUPDATE
            if let Err(e) = AddClipboardFormatListener(hwnd) {
                error!("Failed to AddClipboardFormatListener: {:?}", e);
                return Err(e);
            }
            
            debug!("Clipboard monitor window registered successfully.");

            // Message loop
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).into() {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let _ = RemoveClipboardFormatListener(hwnd);
            let _ = DestroyWindow(hwnd);
        }
        
        Ok(())
    }
}

unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            handle_clipboard_update(hwnd);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn handle_clipboard_update(hwnd: HWND) {
    // Attempt to open the clipboard
    if OpenClipboard(hwnd).is_err() {
        return;
    }

    // Read unicode text if available
    let handle = GetClipboardData(13u32);
    let Ok(handle_val) = handle else {
        let _ = CloseClipboard();
        return;
    };

    if handle_val.0 == 0 {
        let _ = CloseClipboard();
        return;
    }

    let ptr = GlobalLock(HGLOBAL(handle_val.0 as _));
    
    if !ptr.is_null() {
        // Find length of wide string
        let mut len = 0;
        let slice = ptr as *const u16;
        while *slice.offset(len) != 0 {
            len += 1;
        }

        let slice_ref = std::slice::from_raw_parts(slice, len as usize);
        let text = String::from_utf16_lossy(slice_ref);
        
        let mut event = EndpointEvent::new(EventType::ClipboardCopied, Severity::Medium);
        
        let mut blocked = false;
        if let Some(engine) = &POLICY_ENGINE {
            match engine.evaluate(&mut event, &text) {
                Ok(true) => {
                    warn!("Clipboard contents blocked by offline policy engine!");
                    if EmptyClipboard().is_ok() {
                        debug!("Successfully emptied clipboard to prevent data leak.");
                    }
                    event.severity = Severity::Critical;
                    blocked = true;
                }
                Ok(false) => {},
                Err(e) => error!("Policy evaluation failed: {:?}", e),
            }
        }

        // For privacy and payload size, limit preview to 50 chars
        let char_count = text.chars().count();
        let preview = if blocked {
            "[REDACTED BY DLP POLICY]".to_string()
        } else if char_count > 50 {
            let truncated: String = text.chars().take(50).collect();
            format!("{}...", truncated)
        } else {
            text
        };

        if let Some(tx) = &EVENT_TX {
            event.metadata = Some(json!({
                "preview": preview,
                "length": char_count
            }));

            if let Err(e) = tx.send(event) {
                error!("Failed to send clipboard event to correlation engine: {:?}", e);
            }
        }
        
        let _ = GlobalUnlock(HGLOBAL(handle_val.0 as _));
    }

    let _ = CloseClipboard();
}
