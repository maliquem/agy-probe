#![allow(non_camel_case_types, non_snake_case)]

//! Pure-Rust COM WASAPI per-PID audio session muter.
//!
//! Uses ABI-verified COM vtables against Windows SDK `mmdeviceapi.h`, `audiopolicy.h`,
//! and `audioclient.h` so `agy-probe` can silence target processes (DirectSound, XAudio2,
//! WASAPI, FMOD, WinMM, etc.) completely without external crates or system-wide mute.

use std::ffi::c_void;
use std::ptr::{self, NonNull};

use crate::win32_ffi::{
    BOOL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize, DWORD, GUID,
    HRESULT, RPC_E_CHANGED_MODE, S_FALSE, S_OK, TRUE, ULONG,
};

// ============================================================================
// Verified Windows SDK WASAPI GUIDs & Constants
// Cross-verified against llvm-mingw `mmdeviceapi.h`, `audiopolicy.h`, `audioclient.h`.
// ============================================================================

/// `CLSID_MMDeviceEnumerator`: `{BCDE0395-E52F-467C-8E3D-C4579291692E}`
pub const CLSID_MMDEVICE_ENUMERATOR: GUID =
    GUID::from_u128(0xBCDE0395_E52F_467C_8E3D_C4579291692E);

/// `IID_IMMDeviceEnumerator`: `{A95664D2-9614-4F35-A746-DE8DB63617E6}`
pub const IID_IMMDEVICE_ENUMERATOR: GUID =
    GUID::from_u128(0xA95664D2_9614_4F35_A746_DE8DB63617E6);

/// `IID_IMMDevice`: `{D666063F-1587-4E43-81F1-B948E807363F}`
pub const IID_IMMDEVICE: GUID = GUID::from_u128(0xD666063F_1587_4E43_81F1_B948E807363F);

/// `IID_IAudioSessionManager2`: `{77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F}`
pub const IID_IAUDIO_SESSION_MANAGER2: GUID =
    GUID::from_u128(0x77AA99A0_1BD6_484F_8BC7_2C654C9A9B6F);

/// `IID_IAudioSessionEnumerator`: `{E2F5BB11-0570-40CA-ACDD-3AA01277DEE8}`
pub const IID_IAUDIO_SESSION_ENUMERATOR: GUID =
    GUID::from_u128(0xE2F5BB11_0570_40CA_ACDD_3AA01277DEE8);

/// `IID_IAudioSessionControl2`: `{BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D}`
pub const IID_IAUDIO_SESSION_CONTROL2: GUID =
    GUID::from_u128(0xBFB7FF88_7239_4FC9_8FA2_07C950BE9C6D);

/// `IID_ISimpleAudioVolume`: `{87CE5498-68D6-44E5-9215-6DA47EF883D8}`
pub const IID_ISIMPLE_AUDIO_VOLUME: GUID =
    GUID::from_u128(0x87CE5498_68D6_44E5_9215_6DA47EF883D8);

/// `CLSCTX_ALL` = `CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER | CLSCTX_LOCAL_SERVER | CLSCTX_REMOTE_SERVER`
const CLSCTX_ALL: DWORD = 0x17;

/// `EDataFlow::eRender`
const E_RENDER: u32 = 0;

/// `ERole::eConsole`
const E_CONSOLE: u32 = 0;

/// `ERole::eMultimedia`
const E_MULTIMEDIA: u32 = 1;

// ============================================================================
// COM Interface Vtable Layouts (ABI-exact against mmdeviceapi.h / audiopolicy.h / audioclient.h)
// ============================================================================

#[repr(C)]
#[allow(dead_code)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT, // 0
    add_ref: unsafe extern "system" fn(*mut c_void) -> ULONG,                             // 1
    release: unsafe extern "system" fn(*mut c_void) -> ULONG,                             // 2
}

#[repr(C)]
struct IUnknown {
    vtbl: *const IUnknownVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IMMDeviceEnumeratorVtbl {
    base: IUnknownVtbl,                                         // 0..2
    _enum_audio_endpoints: usize,                               // 3
    get_default_audio_endpoint: unsafe extern "system" fn(
        *mut c_void,
        u32, // EDataFlow
        u32, // ERole
        *mut *mut IMMDevice,
    ) -> HRESULT,                                               // 4
    _get_device: usize,                                         // 5
    _register_endpoint_notification_callback: usize,            // 6
    _unregister_endpoint_notification_callback: usize,          // 7
}

#[repr(C)]
struct IMMDeviceEnumerator {
    vtbl: *const IMMDeviceEnumeratorVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IMMDeviceVtbl {
    base: IUnknownVtbl, // 0..2
    activate: unsafe extern "system" fn(
        *mut c_void,
        *const GUID,
        DWORD,
        *mut c_void, // PROPVARIANT*
        *mut *mut c_void,
    ) -> HRESULT, // 3
    _open_property_store: usize, // 4
    _get_id: usize,              // 5
    _get_state: usize,           // 6
}

#[repr(C)]
struct IMMDevice {
    vtbl: *const IMMDeviceVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IAudioSessionManager2Vtbl {
    base: IUnknownVtbl, // 0..2
    // IAudioSessionManager
    _get_audio_session_control: usize, // 3
    _get_simple_audio_volume: usize,   // 4
    // IAudioSessionManager2
    get_session_enumerator: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut IAudioSessionEnumerator,
    ) -> HRESULT, // 5
    _register_session_notification: usize,   // 6
    _unregister_session_notification: usize, // 7
    _register_duck_notification: usize,      // 8
    _unregister_duck_notification: usize,    // 9
}

#[repr(C)]
struct IAudioSessionManager2 {
    vtbl: *const IAudioSessionManager2Vtbl,
}

#[repr(C)]
struct IAudioSessionEnumeratorVtbl {
    base: IUnknownVtbl,                                                                    // 0..2
    get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,               // 3
    get_session:
        unsafe extern "system" fn(*mut c_void, i32, *mut *mut IAudioSessionControl) -> HRESULT, // 4
}

#[repr(C)]
struct IAudioSessionEnumerator {
    vtbl: *const IAudioSessionEnumeratorVtbl,
}

#[repr(C)]
struct IAudioSessionControl {
    vtbl: *const IUnknownVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IAudioSessionControl2Vtbl {
    base: IUnknownVtbl, // 0..2
    // IAudioSessionControl (slots 3..11)
    _get_state: usize,                           // 3
    _get_display_name: usize,                    // 4
    _set_display_name: usize,                    // 5
    _get_icon_path: usize,                       // 6
    _set_icon_path: usize,                       // 7
    _get_grouping_param: usize,                  // 8
    _set_grouping_param: usize,                  // 9
    _register_audio_session_notification: usize, // 10
    _unregister_audio_session_notification: usize, // 11
    // IAudioSessionControl2 (slots 12..16)
    _get_session_identifier: usize,          // 12
    _get_session_instance_identifier: usize, // 13
    get_process_id: unsafe extern "system" fn(*mut c_void, *mut DWORD) -> HRESULT, // 14
    _is_system_sounds_session: usize,        // 15
    _set_ducking_preference: usize,          // 16
}

#[repr(C)]
struct IAudioSessionControl2 {
    vtbl: *const IAudioSessionControl2Vtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct ISimpleAudioVolumeVtbl {
    base: IUnknownVtbl,                                                              // 0..2
    _set_master_volume: usize,                                                       // 3
    _get_master_volume: usize,                                                       // 4
    set_mute: unsafe extern "system" fn(*mut c_void, BOOL, *const GUID) -> HRESULT,  // 5
    get_mute: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,          // 6
}

#[repr(C)]
struct ISimpleAudioVolume {
    vtbl: *const ISimpleAudioVolumeVtbl,
}

// ============================================================================
// RAII Guards: ComGuard, ComPtr<T>
// ============================================================================

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn try_init_mta() -> Option<Self> {
        // SAFETY: Standard per-thread COM MTA initialization; pvReserved must be NULL.
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Some(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread already initialized with STA; COM is usable and must NOT be uninitialized by us.
            Some(Self {
                should_uninit: false,
            })
        } else {
            None
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired 1:1 with a successful CoInitializeEx returning S_OK or S_FALSE on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Marker trait for `#[repr(C)]` COM interfaces whose first field is a vtable pointer starting with `IUnknownVtbl`.
///
/// # Safety
/// Implementors must be `#[repr(C)]` structs whose first field is a pointer to a COM vtable
/// starting with `IUnknownVtbl` (`QueryInterface`, `AddRef`, `Release`).
unsafe trait ComInterface {}
unsafe impl ComInterface for IMMDeviceEnumerator {}
unsafe impl ComInterface for IMMDevice {}
unsafe impl ComInterface for IAudioSessionManager2 {}
unsafe impl ComInterface for IAudioSessionEnumerator {}
unsafe impl ComInterface for IAudioSessionControl {}
unsafe impl ComInterface for IAudioSessionControl2 {}
unsafe impl ComInterface for ISimpleAudioVolume {}

/// RAII owning pointer to a COM interface. Automatically calls `IUnknown::Release` on drop.
struct ComPtr<T: ComInterface> {
    ptr: NonNull<T>,
}

impl<T: ComInterface> ComPtr<T> {
    fn from_raw(raw: *mut T) -> Option<Self> {
        NonNull::new(raw).map(|ptr| Self { ptr })
    }

    fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    fn as_void(&self) -> *mut c_void {
        self.ptr.as_ptr() as *mut c_void
    }

    fn query_interface<U: ComInterface>(&self, iid: &GUID) -> Option<ComPtr<U>> {
        let mut out: *mut c_void = ptr::null_mut();
        // SAFETY: Every ComInterface begins with a valid vtable pointer starting with IUnknownVtbl.
        let hr = unsafe {
            let unk = self.ptr.as_ptr() as *mut IUnknown;
            ((*(*unk).vtbl).query_interface)(unk as *mut c_void, iid, &mut out)
        };
        if hr < 0 {
            return None;
        }
        ComPtr::from_raw(out as *mut U)
    }
}

impl<T: ComInterface> Drop for ComPtr<T> {
    fn drop(&mut self) {
        // SAFETY: ComPtr owns one COM reference count to release exactly once.
        unsafe {
            let unk = self.ptr.as_ptr() as *mut IUnknown;
            ((*(*unk).vtbl).release)(unk as *mut c_void);
        }
    }
}

// ============================================================================
// Public WASAPI per-PID Muting Entrypoint
// ============================================================================

fn mute_role_sessions(enumerator: &ComPtr<IMMDeviceEnumerator>, role: u32, target_pids: &[u32]) -> usize {
    let mut dev_raw: *mut IMMDevice = ptr::null_mut();
    // SAFETY: enumerator is a valid IMMDeviceEnumerator; out pointer is valid stack storage.
    let hr = unsafe {
        ((*(*enumerator.as_ptr()).vtbl).get_default_audio_endpoint)(
            enumerator.as_void(),
            E_RENDER,
            role,
            &mut dev_raw,
        )
    };
    if hr < 0 {
        return 0;
    }
    let Some(device) = ComPtr::from_raw(dev_raw) else {
        return 0;
    };

    let mut mgr_void: *mut c_void = ptr::null_mut();
    // SAFETY: device is a valid IMMDevice; activating IAudioSessionManager2 with NULL activation params.
    let hr = unsafe {
        ((*(*device.as_ptr()).vtbl).activate)(
            device.as_void(),
            &IID_IAUDIO_SESSION_MANAGER2,
            CLSCTX_ALL,
            ptr::null_mut(),
            &mut mgr_void,
        )
    };
    if hr < 0 {
        return 0;
    }
    let Some(mgr) = ComPtr::<IAudioSessionManager2>::from_raw(mgr_void as *mut IAudioSessionManager2) else {
        return 0;
    };

    let mut sess_enum_raw: *mut IAudioSessionEnumerator = ptr::null_mut();
    // SAFETY: mgr is a valid IAudioSessionManager2.
    let hr = unsafe {
        ((*(*mgr.as_ptr()).vtbl).get_session_enumerator)(mgr.as_void(), &mut sess_enum_raw)
    };
    if hr < 0 {
        return 0;
    }
    let Some(sess_enum) = ComPtr::from_raw(sess_enum_raw) else {
        return 0;
    };

    let mut count: i32 = 0;
    // SAFETY: sess_enum is a valid IAudioSessionEnumerator.
    let hr = unsafe { ((*(*sess_enum.as_ptr()).vtbl).get_count)(sess_enum.as_void(), &mut count) };
    if hr < 0 || count <= 0 {
        return 0;
    }

    let mut muted = 0usize;
    for idx in 0..count {
        let mut ctrl_raw: *mut IAudioSessionControl = ptr::null_mut();
        // SAFETY: idx is strictly within 0..count reported by GetCount.
        let hr = unsafe {
            ((*(*sess_enum.as_ptr()).vtbl).get_session)(sess_enum.as_void(), idx, &mut ctrl_raw)
        };
        if hr < 0 {
            continue;
        }
        let Some(ctrl) = ComPtr::from_raw(ctrl_raw) else {
            continue;
        };

        let Some(ctrl2) = ctrl.query_interface::<IAudioSessionControl2>(&IID_IAUDIO_SESSION_CONTROL2)
        else {
            continue;
        };

        let mut sess_pid: DWORD = 0;
        // SAFETY: ctrl2 is a valid IAudioSessionControl2.
        let hr = unsafe {
            ((*(*ctrl2.as_ptr()).vtbl).get_process_id)(ctrl2.as_void(), &mut sess_pid)
        };
        if hr < 0 || sess_pid == 0 || !target_pids.contains(&sess_pid) {
            continue;
        }

        let Some(vol) = ctrl.query_interface::<ISimpleAudioVolume>(&IID_ISIMPLE_AUDIO_VOLUME) else {
            continue;
        };

        let mut already_muted: BOOL = 0;
        // SAFETY: vol is a valid ISimpleAudioVolume.
        let hr_get =
            unsafe { ((*(*vol.as_ptr()).vtbl).get_mute)(vol.as_void(), &mut already_muted) };
        if hr_get >= 0 && already_muted != 0 {
            continue;
        }

        // SAFETY: vol is a valid ISimpleAudioVolume; EventContext may be NULL per WASAPI spec.
        let hr_set =
            unsafe { ((*(*vol.as_ptr()).vtbl).set_mute)(vol.as_void(), TRUE, ptr::null()) };
        if hr_set >= 0 {
            muted += 1;
        }
    }

    muted
}

/// Enumerates active render audio sessions on the default audio endpoint (`eRender`,
/// `eConsole` & `eMultimedia`) and mutes every unmuted session matching any PID in `target_pids`.
///
/// Returns the number of sessions muted. Never errors or panics on headless systems
/// without audio endpoints or disabled audio services.
pub fn mute_pids_audio_sessions(target_pids: &[u32]) -> usize {
    let valid_pids: Vec<u32> = target_pids.iter().copied().filter(|&p| p != 0).collect();
    if valid_pids.is_empty() {
        return 0;
    }

    let Some(_com_guard) = ComGuard::try_init_mta() else {
        return 0;
    };

    let mut enum_void: *mut c_void = ptr::null_mut();
    // SAFETY: COM initialized on this thread; instantiating documented MMDeviceEnumerator coclass.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MMDEVICE_ENUMERATOR,
            ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMMDEVICE_ENUMERATOR,
            &mut enum_void,
        )
    };
    if hr < 0 {
        return 0;
    }
    let Some(enumerator) =
        ComPtr::<IMMDeviceEnumerator>::from_raw(enum_void as *mut IMMDeviceEnumerator)
    else {
        return 0;
    };

    let mut total_muted = 0usize;
    total_muted += mute_role_sessions(&enumerator, E_CONSOLE, &valid_pids);
    total_muted += mute_role_sessions(&enumerator, E_MULTIMEDIA, &valid_pids);
    total_muted
}

/// Enumerates active render audio sessions on the default audio endpoint (`eRender`,
/// `eConsole` & `eMultimedia`) and mutes every session matching `target_pid` via
/// `ISimpleAudioVolume::SetMute(TRUE, NULL)`.
///
/// Returns the number of sessions newly muted. Never errors or panics on headless systems
/// without audio endpoints or when `target_pid == 0`.
pub fn mute_pid_audio_sessions(target_pid: u32) -> usize {
    if target_pid == 0 {
        return 0;
    }
    mute_pids_audio_sessions(&[target_pid])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn wasapi_vtable_slot_offsets_match_windows_sdk() {
        let ptr_sz = size_of::<usize>();

        // IUnknownVtbl (slots 0..2)
        assert_eq!(offset_of!(IUnknownVtbl, query_interface), 0);
        assert_eq!(offset_of!(IUnknownVtbl, add_ref), ptr_sz);
        assert_eq!(offset_of!(IUnknownVtbl, release), 2 * ptr_sz);

        // IMMDeviceEnumeratorVtbl (mmdeviceapi.h)
        assert_eq!(
            offset_of!(IMMDeviceEnumeratorVtbl, _enum_audio_endpoints),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IMMDeviceEnumeratorVtbl, get_default_audio_endpoint),
            4 * ptr_sz
        );
        assert_eq!(offset_of!(IMMDeviceEnumeratorVtbl, _get_device), 5 * ptr_sz);
        assert_eq!(
            offset_of!(IMMDeviceEnumeratorVtbl, _register_endpoint_notification_callback),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(IMMDeviceEnumeratorVtbl, _unregister_endpoint_notification_callback),
            7 * ptr_sz
        );

        // IMMDeviceVtbl (mmdeviceapi.h)
        assert_eq!(offset_of!(IMMDeviceVtbl, activate), 3 * ptr_sz);
        assert_eq!(offset_of!(IMMDeviceVtbl, _open_property_store), 4 * ptr_sz);
        assert_eq!(offset_of!(IMMDeviceVtbl, _get_id), 5 * ptr_sz);
        assert_eq!(offset_of!(IMMDeviceVtbl, _get_state), 6 * ptr_sz);

        // IAudioSessionManager2Vtbl (audiopolicy.h)
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, _get_audio_session_control),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, _get_simple_audio_volume),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, get_session_enumerator),
            5 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, _register_session_notification),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, _unregister_session_notification),
            7 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, _register_duck_notification),
            8 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionManager2Vtbl, _unregister_duck_notification),
            9 * ptr_sz
        );

        // IAudioSessionEnumeratorVtbl (audiopolicy.h)
        assert_eq!(
            offset_of!(IAudioSessionEnumeratorVtbl, get_count),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionEnumeratorVtbl, get_session),
            4 * ptr_sz
        );

        // IAudioSessionControl2Vtbl (audiopolicy.h)
        assert_eq!(offset_of!(IAudioSessionControl2Vtbl, _get_state), 3 * ptr_sz);
        assert_eq!(
            offset_of!(IAudioSessionControl2Vtbl, _get_session_identifier),
            12 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionControl2Vtbl, _get_session_instance_identifier),
            13 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionControl2Vtbl, get_process_id),
            14 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionControl2Vtbl, _is_system_sounds_session),
            15 * ptr_sz
        );
        assert_eq!(
            offset_of!(IAudioSessionControl2Vtbl, _set_ducking_preference),
            16 * ptr_sz
        );

        // ISimpleAudioVolumeVtbl (audioclient.h)
        assert_eq!(
            offset_of!(ISimpleAudioVolumeVtbl, _set_master_volume),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(ISimpleAudioVolumeVtbl, _get_master_volume),
            4 * ptr_sz
        );
        assert_eq!(offset_of!(ISimpleAudioVolumeVtbl, set_mute), 5 * ptr_sz);
        assert_eq!(offset_of!(ISimpleAudioVolumeVtbl, get_mute), 6 * ptr_sz);
    }

    #[test]
    fn wasapi_guids_match_windows_sdk() {
        assert_eq!(CLSID_MMDEVICE_ENUMERATOR.data1, 0xBCDE_0395);
        assert_eq!(CLSID_MMDEVICE_ENUMERATOR.data2, 0xE52F);
        assert_eq!(CLSID_MMDEVICE_ENUMERATOR.data3, 0x467C);
        assert_eq!(
            CLSID_MMDEVICE_ENUMERATOR.data4,
            [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E]
        );

        assert_eq!(IID_IMMDEVICE_ENUMERATOR.data1, 0xA956_64D2);
        assert_eq!(IID_IMMDEVICE_ENUMERATOR.data2, 0x9614);
        assert_eq!(IID_IMMDEVICE_ENUMERATOR.data3, 0x4F35);
        assert_eq!(
            IID_IMMDEVICE_ENUMERATOR.data4,
            [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6]
        );

        assert_eq!(IID_IMMDEVICE.data1, 0xD666_063F);
        assert_eq!(IID_IMMDEVICE.data2, 0x1587);
        assert_eq!(IID_IMMDEVICE.data3, 0x4E43);
        assert_eq!(
            IID_IMMDEVICE.data4,
            [0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F]
        );

        assert_eq!(IID_IAUDIO_SESSION_MANAGER2.data1, 0x77AA_99A0);
        assert_eq!(IID_IAUDIO_SESSION_MANAGER2.data2, 0x1BD6);
        assert_eq!(IID_IAUDIO_SESSION_MANAGER2.data3, 0x484F);
        assert_eq!(
            IID_IAUDIO_SESSION_MANAGER2.data4,
            [0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F]
        );

        assert_eq!(IID_IAUDIO_SESSION_ENUMERATOR.data1, 0xE2F5_BB11);
        assert_eq!(IID_IAUDIO_SESSION_ENUMERATOR.data2, 0x0570);
        assert_eq!(IID_IAUDIO_SESSION_ENUMERATOR.data3, 0x40CA);
        assert_eq!(
            IID_IAUDIO_SESSION_ENUMERATOR.data4,
            [0xAC, 0xDD, 0x3A, 0xA0, 0x12, 0x77, 0xDE, 0xE8]
        );

        assert_eq!(IID_IAUDIO_SESSION_CONTROL2.data1, 0xBFB7_FF88);
        assert_eq!(IID_IAUDIO_SESSION_CONTROL2.data2, 0x7239);
        assert_eq!(IID_IAUDIO_SESSION_CONTROL2.data3, 0x4FC9);
        assert_eq!(
            IID_IAUDIO_SESSION_CONTROL2.data4,
            [0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D]
        );

        assert_eq!(IID_ISIMPLE_AUDIO_VOLUME.data1, 0x87CE_5498);
        assert_eq!(IID_ISIMPLE_AUDIO_VOLUME.data2, 0x68D6);
        assert_eq!(IID_ISIMPLE_AUDIO_VOLUME.data3, 0x44E5);
        assert_eq!(
            IID_ISIMPLE_AUDIO_VOLUME.data4,
            [0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8]
        );
    }

    #[test]
    fn mute_pid_audio_sessions_is_safe_for_zero_self_and_missing_pid() {
        assert_eq!(mute_pid_audio_sessions(0), 0);
        // Should cleanly traverse WASAPI (or return 0 if headless) without panicking or leaking COM refs.
        let _ = mute_pid_audio_sessions(std::process::id());
        assert_eq!(mute_pid_audio_sessions(u32::MAX - 1), 0);
    }
}
