use clash_lib::{Config, Options, TokioRuntime, shutdown, start_scaffold};
use std::{
    ffi::{CStr, CString},
    os::raw::{c_char, c_int},
};

unsafe fn c_str_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr).to_str().unwrap_or_default().to_string() }
}

fn runtime_from_threads(threads: c_int) -> TokioRuntime {
    if threads <= 0 {
        TokioRuntime::MultiThread
    } else {
        TokioRuntime::with_threads(threads as usize)
    }
}

unsafe fn start_with_runtime(
    config: *const c_char,
    log: *const c_char,
    cwd: *const c_char,
    rt: TokioRuntime,
) -> *mut c_char {
    unsafe {
        let config_str = c_str_to_string(config);
        let log_str = c_str_to_string(log);
        let cwd_str = c_str_to_string(cwd);

        let options = Options {
            config: Config::Str(config_str),
            cwd: Some(cwd_str),
            rt: Some(rt),
            log_file: Some(log_str),
            config_path: None,
        };

        match start_scaffold(options) {
            Ok(_) => CString::new("").unwrap().into_raw(),
            Err(e) => CString::new(format!("Error: {e}")).unwrap().into_raw(),
        }
    }
}

/// # Safety
/// This function is unsafe because it dereferences raw pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clash_start(
    config: *const c_char,
    log: *const c_char,
    cwd: *const c_char,
    multithread: c_int,
) -> *mut c_char {
    let rt = if multithread != 0 {
        TokioRuntime::MultiThread
    } else {
        TokioRuntime::SingleThread
    };
    unsafe { start_with_runtime(config, log, cwd, rt) }
}

/// Start clash with an explicit worker thread count.
///
/// - `threads <= 0`: multi-threaded runtime with Tokio's default worker count
/// - `threads == 1`: single-threaded (`current_thread`) runtime
/// - `threads >= 2`: multi-threaded runtime with `threads` worker threads
///
/// # Safety
/// This function is unsafe because it dereferences raw pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clash_start_with_threads(
    config: *const c_char,
    log: *const c_char,
    cwd: *const c_char,
    threads: c_int,
) -> *mut c_char {
    unsafe { start_with_runtime(config, log, cwd, runtime_from_threads(threads)) }
}

#[unsafe(no_mangle)]
pub extern "C" fn clash_shutdown() -> c_int {
    if shutdown() {
        1 // Success
    } else {
        0 // Failure
    }
}

/// # Safety
/// This function is unsafe because it dereferences raw pointers.
#[unsafe(no_mangle)]
#[allow(unused_must_use)]
pub unsafe extern "C" fn clash_free_string(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    unsafe {
        CString::from_raw(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_from_threads_mapping() {
        assert_eq!(runtime_from_threads(-1), TokioRuntime::MultiThread);
        assert_eq!(runtime_from_threads(0), TokioRuntime::MultiThread);
        assert_eq!(runtime_from_threads(1), TokioRuntime::SingleThread);
        assert_eq!(
            runtime_from_threads(2),
            TokioRuntime::MultiThreadWithWorkers(2)
        );
        assert_eq!(
            runtime_from_threads(4),
            TokioRuntime::MultiThreadWithWorkers(4)
        );
    }
}
