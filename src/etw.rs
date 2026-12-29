use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use rs_net_radar::parse_etw_packet;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, WIN32_ERROR,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2,
    OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{GUID, PCWSTR, PWSTR, w};

const SESSION_NAME: PCWSTR = w!("net-radar-etw");
const SESSION_NAME_STR: &str = "net-radar-etw";
const KERNEL_NETWORK_GUID: GUID = GUID::from_u128(0x7dd4_2a49_5329_4832_8dfd_43d9_7915_3a88);
const KEYWORD_IPV4: u64 = 0x10;
const KEYWORD_IPV6: u64 = 0x20;
const TRACE_LEVEL_INFORMATION: u8 = 4;
const INVALID_TRACE_HANDLE: u64 = u64::MAX;

type CounterMap = HashMap<u32, (u64, u64)>;

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: Owns the handle returned by OpenProcessToken.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: Queries the current process access token with minimal TOKEN_QUERY rights.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let _guard = HandleGuard(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `elevation` is properly sized for TokenElevation.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

fn alloc_properties_buf() -> (Vec<u64>, u32) {
    let name_bytes = (SESSION_NAME_STR.encode_utf16().count() + 1) * 2 + 128;
    let total_bytes = size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes;
    let words = total_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_size = (words * size_of::<u64>()) as u32;
    let props = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `buf` is zero-initialized, 8-byte aligned, and large enough for EVENT_TRACE_PROPERTIES + session name.
    unsafe {
        (*props).Wnode.BufferSize = buf_size;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1; // QPC clock
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*props).LogFileNameOffset = 0;
    }
    (buf, buf_size)
}

fn stop_session_by_name() {
    let (mut buf, _) = alloc_properties_buf();
    let props = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: Stopping any stale session named "net-radar-etw" using a properly sized buffer.
    let _ = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            SESSION_NAME,
            props,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW passes a valid EVENT_RECORD pointer for the duration of this callback.
    let rec = unsafe { &*record };
    if rec.EventHeader.ProviderId != KERNEL_NETWORK_GUID {
        return;
    }
    if rec.UserData.is_null() || rec.UserDataLength < 8 || rec.UserContext.is_null() {
        return;
    }
    // SAFETY: `UserData` is non-null and valid for `UserDataLength` bytes.
    let payload = unsafe {
        std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize)
    };
    let Some((pid, size, is_send)) = parse_etw_packet(rec.EventHeader.EventDescriptor.Id, payload)
    else {
        return;
    };
    // SAFETY: `UserContext` points to `Arc<Mutex<CounterMap>>` kept alive until after `ProcessTrace` thread joins.
    let counters = unsafe { &*(rec.UserContext.cast::<Mutex<CounterMap>>()) };
    if let Ok(mut map) = counters.lock() {
        let entry = map.entry(pid).or_insert((0, 0));
        if is_send {
            entry.0 = entry.0.saturating_add(size);
        } else {
            entry.1 = entry.1.saturating_add(size);
        }
    }
}

pub struct EtwSession {
    control_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    counters: Arc<Mutex<CounterMap>>,
    context_ptr: *mut Mutex<CounterMap>,
    _logger_name: Box<[u16]>,
    worker: Option<JoinHandle<()>>,
}

impl EtwSession {
    pub fn start() -> Result<Self, String> {
        if !is_elevated() {
            return Err("run as admin for per-process bandwidth".into());
        }

        // Clean any stale session before starting.
        stop_session_by_name();

        let (mut props_buf, _) = alloc_properties_buf();
        let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        let mut control_handle = CONTROLTRACE_HANDLE::default();

        // SAFETY: `props_ptr` points to aligned, sized EVENT_TRACE_PROPERTIES with trailing space for session name.
        let mut rc = unsafe { StartTraceW(&mut control_handle, SESSION_NAME, props_ptr) };
        if rc == ERROR_ALREADY_EXISTS {
            stop_session_by_name();
            let (retry_buf, _) = alloc_properties_buf();
            props_buf = retry_buf;
            let retry_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
            // SAFETY: Same preconditions as above on retry after stopping stale session.
            rc = unsafe { StartTraceW(&mut control_handle, SESSION_NAME, retry_ptr) };
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("ETW StartTraceW failed (Win32 {})", rc.0));
        }

        // SAFETY: Valid active session handle returned by StartTraceW.
        let enable_rc = unsafe {
            EnableTraceEx2(
                control_handle,
                &KERNEL_NETWORK_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION,
                KEYWORD_IPV4 | KEYWORD_IPV6,
                0,
                0,
                None,
            )
        };
        if enable_rc != ERROR_SUCCESS {
            stop_session_by_name();
            return Err(format!("ETW EnableTraceEx2 failed (Win32 {})", enable_rc.0));
        }

        let counters = Arc::new(Mutex::new(HashMap::new()));
        let context_ptr = Arc::into_raw(Arc::clone(&counters)) as *mut Mutex<CounterMap>;

        let mut logger_name: Box<[u16]> = SESSION_NAME_STR
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
            .into_boxed_slice();

        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_name.as_mut_ptr()),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(event_record_callback),
            },
            Context: context_ptr.cast::<c_void>(),
            ..Default::default()
        };

        // SAFETY: `logger_name` and `context_ptr` remain valid until after the ProcessTrace thread joins in Drop.
        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == INVALID_TRACE_HANDLE {
            // SAFETY: Reclaiming the Arc ref since ProcessTrace never started.
            unsafe {
                drop(Arc::from_raw(context_ptr));
            }
            stop_session_by_name();
            return Err("ETW OpenTraceW failed".into());
        }

        let handle_val = trace_handle.Value;
        let worker = thread::spawn(move || {
            let handles = [PROCESSTRACE_HANDLE { Value: handle_val }];
            // SAFETY: Runs ProcessTrace until the session is stopped/closed in Drop.
            let _ = unsafe { ProcessTrace(&handles, None, None) };
        });

        Ok(Self {
            control_handle,
            trace_handle,
            counters,
            context_ptr,
            _logger_name: logger_name,
            worker: Some(worker),
        })
    }

    pub fn snapshot(&self) -> CounterMap {
        self.counters
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default()
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        let (mut buf, _) = alloc_properties_buf();
        let props = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        // SAFETY: Stopping the real-time session unblocks ProcessTrace.
        let _ = unsafe {
            ControlTraceW(
                self.control_handle,
                SESSION_NAME,
                props,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if self.trace_handle.Value != INVALID_TRACE_HANDLE {
            // SAFETY: Closes handle obtained from OpenTraceW.
            let _: WIN32_ERROR = unsafe { CloseTrace(self.trace_handle) };
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // SAFETY: Worker thread has exited, so ETW callback can no longer dereference `context_ptr`.
        unsafe {
            drop(Arc::from_raw(self.context_ptr));
        }
    }
}
