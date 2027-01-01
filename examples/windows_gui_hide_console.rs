#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "windows")]
fn main() {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::SystemServices::SS_LEFT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BM_GETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
        DispatchMessageW, GetMessageW, MSG, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW, TranslateMessage, WM_APP,
        WM_COMMAND, WM_DESTROY, WNDCLASSW, WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    };

    const RUN_BUTTON_ID: isize = 1001;
    const STATUS_TEXT_ID: isize = 1002;
    const HIDE_CONSOLE_CHECKBOX_ID: isize = 1003;
    const BST_CHECKED: isize = 1;
    const WM_COMMAND_COMPLETED: u32 = WM_APP + 1;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn window_proc(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetDlgItem, SetWindowTextW};

        match message {
            WM_COMMAND if (wparam as isize & 0xffff) == RUN_BUTTON_ID => {
                let status_window = unsafe { GetDlgItem(window, STATUS_TEXT_ID as i32) };
                let running = wide("Running command...");
                unsafe { SetWindowTextW(status_window, running.as_ptr()) };

                let checkbox = unsafe { GetDlgItem(window, HIDE_CONSOLE_CHECKBOX_ID as i32) };
                let hide_console = unsafe { SendMessageW(checkbox, BM_GETCHECK, 0, 0) } == BST_CHECKED;
                let window_id = window as isize;
                std::thread::spawn(move || {
                    let result = tproxy_config::_run_command(
                        "powershell",
                        &[
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            "Start-Sleep -Seconds 2; Write-Output 'hide-console-test'",
                        ],
                        hide_console,
                    );
                    let status = match result {
                        Ok(stdout) => String::from_utf8_lossy(&stdout).trim().to_string(),
                        Err(error) => format!("Error: {error}"),
                    };
                    let status = Box::new(status);
                    let status_ptr = Box::into_raw(status) as isize;

                    unsafe { PostMessageW(window_id as HWND, WM_COMMAND_COMPLETED, 0, status_ptr as LPARAM) };
                });
                0
            }
            WM_COMMAND_COMPLETED => {
                if lparam != 0 {
                    let status_ptr = lparam as *mut String;
                    let status = unsafe { Box::from_raw(status_ptr) };
                    let status_wide = wide(&status);

                    let status_window = unsafe { GetDlgItem(window, STATUS_TEXT_ID as i32) };
                    unsafe { SetWindowTextW(status_window, status_wide.as_ptr()) };
                }
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
        }
    }

    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("TproxyHideConsoleExample");
        let window_name = wide("Hide Console Test");
        let button_text = wide("Run hide-console test");
        let checkbox_text = wide("Hide console window");
        let status_text = wide("Click the button to run cmd.");

        let class = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance as HINSTANCE,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: (16 + 1) as _,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };

        if RegisterClassW(&class) == 0 {
            return;
        }

        let window = CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_name.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            520,
            260,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance as HINSTANCE,
            std::ptr::null::<c_void>() as *mut c_void,
        );

        if window.is_null() {
            return;
        }

        CreateWindowExW(
            0,
            wide("STATIC").as_ptr(),
            status_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            40,
            145,
            420,
            40,
            window,
            STATUS_TEXT_ID as *mut _,
            instance as HINSTANCE,
            std::ptr::null::<c_void>() as *mut c_void,
        );

        CreateWindowExW(
            0,
            wide("BUTTON").as_ptr(),
            button_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | (BS_PUSHBUTTON as u32),
            160,
            85,
            200,
            40,
            window,
            RUN_BUTTON_ID as *mut _,
            instance as HINSTANCE,
            std::ptr::null::<c_void>() as *mut c_void,
        );

        let checkbox = CreateWindowExW(
            0,
            wide("BUTTON").as_ptr(),
            checkbox_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | (BS_AUTOCHECKBOX as u32),
            160,
            40,
            200,
            24,
            window,
            HIDE_CONSOLE_CHECKBOX_ID as *mut _,
            instance as HINSTANCE,
            std::ptr::null::<c_void>() as *mut c_void,
        );

        SendMessageW(
            checkbox,
            windows_sys::Win32::UI::WindowsAndMessaging::BM_SETCHECK,
            BST_CHECKED as usize,
            0,
        );

        let mut message = std::mem::zeroed::<MSG>();
        while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn main() {}
