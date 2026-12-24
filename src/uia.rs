#![allow(non_camel_case_types, non_snake_case)]

use std::collections::VecDeque;
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::win32_ffi::*;
use crate::window::{self, CaptureInfo, WindowInfo};
use crate::{ProbeError, Result};

// ============================================================================
// Verified Windows SDK UIAutomationClient.h GUIDs, Pattern IDs & Control Types
// Cross-verified against llvm-mingw `include/uiautomationclient.h` and
// Microsoft Win32 Metadata (`windows-0.62.2` `Win32::UI::Accessibility`).
// ============================================================================

/// `CLSID_CUIAutomation8`: `{E22AD333-B25F-460C-83D0-0581107395C9}`
pub const CLSID_CUIAUTOMATION8: GUID =
    GUID::from_u128(0xE22AD333_B25F_460C_83D0_0581107395C9);
/// `CLSID_CUIAutomation`: `{FF48DBA4-60EF-4201-AA87-54103EEF594E}`
pub const CLSID_CUIAUTOMATION: GUID =
    GUID::from_u128(0xFF48DBA4_60EF_4201_AA87_54103EEF594E);
/// `IID_IUIAutomation`: `{30CBE57D-D9D0-452A-AB13-7AC5AC4825EE}`
pub const IID_IUIAUTOMATION: GUID =
    GUID::from_u128(0x30CBE57D_D9D0_452A_AB13_7AC5AC4825EE);

/// `IID_IUIAutomationInvokePattern`: `{FB377FBE-8EA6-46D5-9C73-6499642D3059}`
pub const IID_IUIAUTOMATION_INVOKE_PATTERN: GUID =
    GUID::from_u128(0xFB377FBE_8EA6_46D5_9C73_6499642D3059);
/// `IID_IUIAutomationValuePattern`: `{A94CD8B1-0844-4CD6-9D2D-640537AB39E9}`
pub const IID_IUIAUTOMATION_VALUE_PATTERN: GUID =
    GUID::from_u128(0xA94CD8B1_0844_4CD6_9D2D_640537AB39E9);
/// `IID_IUIAutomationTogglePattern`: `{94CF8058-9B8D-4AB9-8BFD-4CD0A33C8C70}`
pub const IID_IUIAUTOMATION_TOGGLE_PATTERN: GUID =
    GUID::from_u128(0x94CF8058_9B8D_4AB9_8BFD_4CD0A33C8C70);
/// `IID_IUIAutomationSelectionItemPattern`: `{A8EFA66A-0FDA-421A-9194-38021F3578EA}`
pub const IID_IUIAUTOMATION_SELECTION_ITEM_PATTERN: GUID =
    GUID::from_u128(0xA8EFA66A_0FDA_421A_9194_38021F3578EA);
/// `IID_IUIAutomationExpandCollapsePattern`: `{619BE086-1F4E-4EE4-BAFA-210128738730}`
pub const IID_IUIAUTOMATION_EXPAND_COLLAPSE_PATTERN: GUID =
    GUID::from_u128(0x619BE086_1F4E_4EE4_BAFA_210128738730);
/// `IID_IUIAutomationLegacyIAccessiblePattern`: `{828055AD-355B-4435-86D5-3B51C14A9B1B}`
pub const IID_IUIAUTOMATION_LEGACY_IACCESSIBLE_PATTERN: GUID =
    GUID::from_u128(0x828055AD_355B_4435_86D5_3B51C14A9B1B);

// Pattern IDs
pub const UIA_INVOKE_PATTERN_ID: i32 = 10000;
pub const UIA_VALUE_PATTERN_ID: i32 = 10002;
pub const UIA_EXPAND_COLLAPSE_PATTERN_ID: i32 = 10005;
pub const UIA_SELECTION_ITEM_PATTERN_ID: i32 = 10010;
pub const UIA_TOGGLE_PATTERN_ID: i32 = 10015;
pub const UIA_LEGACY_IACCESSIBLE_PATTERN_ID: i32 = 10018;

// ControlType IDs
pub const UIA_BUTTON_CONTROL_TYPE_ID: i32 = 50000;
pub const UIA_CALENDAR_CONTROL_TYPE_ID: i32 = 50001;
pub const UIA_CHECKBOX_CONTROL_TYPE_ID: i32 = 50002;
pub const UIA_COMBOBOX_CONTROL_TYPE_ID: i32 = 50003;
pub const UIA_EDIT_CONTROL_TYPE_ID: i32 = 50004;
pub const UIA_HYPERLINK_CONTROL_TYPE_ID: i32 = 50005;
pub const UIA_IMAGE_CONTROL_TYPE_ID: i32 = 50006;
pub const UIA_LISTITEM_CONTROL_TYPE_ID: i32 = 50007;
pub const UIA_LIST_CONTROL_TYPE_ID: i32 = 50008;
pub const UIA_MENU_CONTROL_TYPE_ID: i32 = 50009;
pub const UIA_MENUBAR_CONTROL_TYPE_ID: i32 = 50010;
pub const UIA_MENUITEM_CONTROL_TYPE_ID: i32 = 50011;
pub const UIA_PROGRESSBAR_CONTROL_TYPE_ID: i32 = 50012;
pub const UIA_RADIOBUTTON_CONTROL_TYPE_ID: i32 = 50013;
pub const UIA_SCROLLBAR_CONTROL_TYPE_ID: i32 = 50014;
pub const UIA_SLIDER_CONTROL_TYPE_ID: i32 = 50015;
pub const UIA_SPINNER_CONTROL_TYPE_ID: i32 = 50016;
pub const UIA_STATUSBAR_CONTROL_TYPE_ID: i32 = 50017;
pub const UIA_TAB_CONTROL_TYPE_ID: i32 = 50018;
pub const UIA_TABITEM_CONTROL_TYPE_ID: i32 = 50019;
pub const UIA_TEXT_CONTROL_TYPE_ID: i32 = 50020;
pub const UIA_TOOLBAR_CONTROL_TYPE_ID: i32 = 50021;
pub const UIA_TOOLTIP_CONTROL_TYPE_ID: i32 = 50022;
pub const UIA_TREE_CONTROL_TYPE_ID: i32 = 50023;
pub const UIA_TREEITEM_CONTROL_TYPE_ID: i32 = 50024;
pub const UIA_CUSTOM_CONTROL_TYPE_ID: i32 = 50025;
pub const UIA_GROUP_CONTROL_TYPE_ID: i32 = 50026;
pub const UIA_THUMB_CONTROL_TYPE_ID: i32 = 50027;
pub const UIA_DATAGRID_CONTROL_TYPE_ID: i32 = 50028;
pub const UIA_DATAITEM_CONTROL_TYPE_ID: i32 = 50029;
pub const UIA_DOCUMENT_CONTROL_TYPE_ID: i32 = 50030;
pub const UIA_SPLITBUTTON_CONTROL_TYPE_ID: i32 = 50031;
pub const UIA_WINDOW_CONTROL_TYPE_ID: i32 = 50032;
pub const UIA_PANE_CONTROL_TYPE_ID: i32 = 50033;
pub const UIA_HEADER_CONTROL_TYPE_ID: i32 = 50034;
pub const UIA_HEADERITEM_CONTROL_TYPE_ID: i32 = 50035;
pub const UIA_TABLE_CONTROL_TYPE_ID: i32 = 50036;
pub const UIA_TITLEBAR_CONTROL_TYPE_ID: i32 = 50037;
pub const UIA_SEPARATOR_CONTROL_TYPE_ID: i32 = 50038;
pub const UIA_SEMANTICZOOM_CONTROL_TYPE_ID: i32 = 50039;
pub const UIA_APPBAR_CONTROL_TYPE_ID: i32 = 50040;

// ============================================================================
// COM Interface Vtable Layouts (ABI-exact against UIAutomationClient.h)
// ============================================================================

#[repr(C)]
#[allow(dead_code)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> ULONG,
    release: unsafe extern "system" fn(*mut c_void) -> ULONG,
}

#[repr(C)]
struct IUnknown {
    vtbl: *const IUnknownVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationVtbl {
    base: IUnknownVtbl,                                                                        // 0..2
    _compare_elements: usize,                                                                  // 3
    _compare_runtime_ids: usize,                                                               // 4
    get_root_element:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationElement) -> HRESULT,     // 5
    element_from_handle:
        unsafe extern "system" fn(*mut c_void, HWND, *mut *mut IUIAutomationElement) -> HRESULT, // 6
    _element_from_point: usize,                                                                // 7
    _get_focused_element: usize,                                                               // 8
    _get_root_element_build_cache: usize,                                                      // 9
    _element_from_handle_build_cache: usize,                                                   // 10
    _element_from_point_build_cache: usize,                                                    // 11
    _get_focused_element_build_cache: usize,                                                   // 12
    _create_tree_walker: usize,                                                                // 13
    get_control_view_walker:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationTreeWalker) -> HRESULT,  // 14
    _get_content_view_walker: usize,                                                           // 15
    get_raw_view_walker:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationTreeWalker) -> HRESULT,  // 16
}

#[repr(C)]
struct IUIAutomation {
    vtbl: *const IUIAutomationVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationTreeWalkerVtbl {
    base: IUnknownVtbl, // 0..2
    get_parent_element: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationElement,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 3
    get_first_child_element: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationElement,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 4
    _get_last_child_element: usize, // 5
    get_next_sibling_element: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationElement,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 6
}

#[repr(C)]
struct IUIAutomationTreeWalker {
    vtbl: *const IUIAutomationTreeWalkerVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationElementVtbl {
    base: IUnknownVtbl,                 // 0..2
    _set_focus: usize,                  // 3 (NEVER called — strictly focusless!)
    _get_runtime_id: usize,             // 4
    _find_first: usize,                 // 5
    _find_all: usize,                   // 6
    _find_first_build_cache: usize,     // 7
    _find_all_build_cache: usize,       // 8
    _build_updated_cache: usize,        // 9
    _get_current_property_value: usize, // 10
    _get_current_property_value_ex: usize, // 11
    _get_cached_property_value: usize,  // 12
    _get_cached_property_value_ex: usize, // 13
    get_current_pattern_as: unsafe extern "system" fn(
        *mut c_void,
        i32,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT, // 14
    _get_cached_pattern_as: usize,      // 15
    _get_current_pattern: usize,        // 16
    _get_cached_pattern: usize,         // 17
    _get_cached_parent: usize,          // 18
    _get_cached_children: usize,        // 19
    get_current_process_id: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 20
    get_current_control_type: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 21
    _get_current_localized_control_type: usize, // 22
    get_current_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 23
    _get_current_accelerator_key: usize, // 24
    _get_current_access_key: usize,     // 25
    _get_current_has_keyboard_focus: usize, // 26
    _get_current_is_keyboard_focusable: usize, // 27
    get_current_is_enabled: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 28
    get_current_automation_id: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 29
    get_current_class_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 30
    _get_current_help_text: usize,      // 31
    _get_current_culture: usize,        // 32
    _get_current_is_control_element: usize, // 33
    _get_current_is_content_element: usize, // 34
    _get_current_is_password: usize,    // 35
    get_current_native_window_handle:
        unsafe extern "system" fn(*mut c_void, *mut HWND) -> HRESULT, // 36
    _get_current_item_type: usize,      // 37
    get_current_is_offscreen: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 38
    _get_current_orientation: usize,    // 39
    _get_current_framework_id: usize,   // 40
    _get_current_is_required_for_form: usize, // 41
    _get_current_item_status: usize,    // 42
    get_current_bounding_rectangle:
        unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT, // 43
}

#[repr(C)]
struct IUIAutomationElement {
    vtbl: *const IUIAutomationElementVtbl,
}

#[repr(C)]
struct IUIAutomationInvokePatternVtbl {
    base: IUnknownVtbl,                                         // 0..2
    invoke: unsafe extern "system" fn(*mut c_void) -> HRESULT,  // 3
}

#[repr(C)]
struct IUIAutomationInvokePattern {
    vtbl: *const IUIAutomationInvokePatternVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationValuePatternVtbl {
    base: IUnknownVtbl,                                                           // 0..2
    set_value: unsafe extern "system" fn(*mut c_void, BSTR) -> HRESULT,           // 3
    get_current_value: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 4
    get_current_is_read_only: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 5
}

#[repr(C)]
struct IUIAutomationValuePattern {
    vtbl: *const IUIAutomationValuePatternVtbl,
}

#[repr(C)]
struct IUIAutomationTogglePatternVtbl {
    base: IUnknownVtbl,                                                           // 0..2
    toggle: unsafe extern "system" fn(*mut c_void) -> HRESULT,                    // 3
    get_current_toggle_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 4
}

#[repr(C)]
struct IUIAutomationTogglePattern {
    vtbl: *const IUIAutomationTogglePatternVtbl,
}

#[repr(C)]
struct IUIAutomationSelectionItemPatternVtbl {
    base: IUnknownVtbl,                                                       // 0..2
    select: unsafe extern "system" fn(*mut c_void) -> HRESULT,                // 3
    _add_to_selection: usize,                                                 // 4
    _remove_from_selection: usize,                                            // 5
    get_current_is_selected: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 6
}

#[repr(C)]
struct IUIAutomationSelectionItemPattern {
    vtbl: *const IUIAutomationSelectionItemPatternVtbl,
}

#[repr(C)]
struct IUIAutomationExpandCollapsePatternVtbl {
    base: IUnknownVtbl,                                                       // 0..2
    expand: unsafe extern "system" fn(*mut c_void) -> HRESULT,                // 3
    collapse: unsafe extern "system" fn(*mut c_void) -> HRESULT,              // 4
    get_current_expand_collapse_state:
        unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,          // 5
}

#[repr(C)]
struct IUIAutomationExpandCollapsePattern {
    vtbl: *const IUIAutomationExpandCollapsePatternVtbl,
}

#[repr(C)]
struct IUIAutomationLegacyIAccessiblePatternVtbl {
    base: IUnknownVtbl,                                                            // 0..2
    _select: usize,                                                                // 3
    do_default_action: unsafe extern "system" fn(*mut c_void) -> HRESULT,          // 4
    set_value: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT,      // 5 (LPCWSTR)
    _get_current_child_id: usize,                                                  // 6
    _get_current_name: usize,                                                      // 7
    get_current_value: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 8
}

#[repr(C)]
struct IUIAutomationLegacyIAccessiblePattern {
    vtbl: *const IUIAutomationLegacyIAccessiblePatternVtbl,
}

// ============================================================================
// RAII Guards: ComGuard, ComPtr<T>, BstrGuard
// ============================================================================

/// Thread-scoped COM initialization guard (`COINIT_MULTITHREADED`).
/// Calls `CoUninitialize` on drop strictly when `CoInitializeEx` returned `S_OK` or `S_FALSE`.
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init_mta() -> Result<Self> {
        // SAFETY: Standard per-thread COM MTA initialization; null pvReserved per Win32 spec.
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread already initialized with STA (e.g. GUI thread); COM is usable and must NOT be uninitialized by us.
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(ProbeError::Win32 {
                api: "CoInitializeEx",
                code: hr as u32,
            })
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
unsafe trait ComInterface {}
unsafe impl ComInterface for IUIAutomation {}
unsafe impl ComInterface for IUIAutomationTreeWalker {}
unsafe impl ComInterface for IUIAutomationElement {}
unsafe impl ComInterface for IUIAutomationInvokePattern {}
unsafe impl ComInterface for IUIAutomationValuePattern {}
unsafe impl ComInterface for IUIAutomationTogglePattern {}
unsafe impl ComInterface for IUIAutomationSelectionItemPattern {}
unsafe impl ComInterface for IUIAutomationExpandCollapsePattern {}
unsafe impl ComInterface for IUIAutomationLegacyIAccessiblePattern {}

/// RAII owning pointer to a COM interface. Automatically calls `IUnknown::Release` on drop.
/// Intentionally `!Send` and `!Sync` so COM pointers never cross thread/apartment boundaries.
struct ComPtr<T: ComInterface> {
    ptr: NonNull<T>,
}

impl<T: ComInterface> ComPtr<T> {
    /// Takes ownership of an already AddRef'd COM pointer (e.g., an out-parameter from a COM call).
    fn from_raw(raw: *mut T) -> Option<Self> {
        NonNull::new(raw).map(|ptr| Self { ptr })
    }

    fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    fn as_void(&self) -> *mut c_void {
        self.ptr.as_ptr() as *mut c_void
    }
}

impl<T: ComInterface> Drop for ComPtr<T> {
    fn drop(&mut self) {
        // SAFETY: Every ComInterface starts with a valid vtable pointer whose base is IUnknownVtbl,
        // and ComPtr owns one COM reference count to release exactly once.
        unsafe {
            let unk = self.ptr.as_ptr() as *mut IUnknown;
            let vtbl = (*unk).vtbl;
            ((*vtbl).release)(unk as *mut c_void);
        }
    }
}

/// RAII wrapper around a Win32 OLE `BSTR` (`SysAllocStringLen` / `SysFreeString`).
struct BstrGuard(BSTR);

impl BstrGuard {
    fn from_str(s: &str) -> Result<Self> {
        let wide: Vec<u16> = s.encode_utf16().collect();
        let empty_sentinel = [0u16; 1];
        let src = if wide.is_empty() {
            empty_sentinel.as_ptr()
        } else {
            wide.as_ptr()
        };
        let len = u32::try_from(wide.len())
            .map_err(|_| ProbeError::InvalidArg("BSTR string exceeds u32::MAX UTF-16 units".into()))?;
        // SAFETY: src points to at least `len` valid UTF-16 code units (or a valid 0 sentinel when len==0).
        let bstr = unsafe { SysAllocStringLen(src, len) };
        if bstr.is_null() {
            return Err(ProbeError::Win32 {
                api: "SysAllocStringLen",
                code: 0x8007_000E, // E_OUTOFMEMORY
            });
        }
        Ok(Self(bstr))
    }

    fn from_raw(raw: BSTR) -> Self {
        Self(raw)
    }

    fn as_raw(&self) -> BSTR {
        self.0
    }

    fn to_string_lossy(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        // SAFETY: self.0 is a valid non-null BSTR owned by this guard; SysStringLen returns its exact UTF-16 code-unit length.
        unsafe {
            let len = SysStringLen(self.0) as usize;
            if len == 0 {
                return String::new();
            }
            let slice = std::slice::from_raw_parts(self.0 as *const u16, len);
            String::from_utf16_lossy(slice)
        }
    }
}

impl Drop for BstrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Paired with SysAllocStringLen or COM-owned BSTR output parameter.
            unsafe {
                SysFreeString(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

// ============================================================================
// High-Level COM Wrapper Methods
// ============================================================================

struct UiaClient {
    // Drop-order invariant: Rust drops struct fields in declaration order, so `auto` MUST be
    // declared before `_com` to guarantee `IUnknown::Release()` runs before `CoUninitialize()`.
    auto: ComPtr<IUIAutomation>,
    _com: ComGuard,
}

impl UiaClient {
    fn new() -> Result<Self> {
        let com = ComGuard::init_mta()?;
        let mut raw: *mut c_void = ptr::null_mut();
        // Try CLSID_CUIAutomation8 first (Windows 8+/11 modern broker), fallback to CLSID_CUIAutomation.
        // SAFETY: COM is initialized on this thread; CLSID/IID pointers are valid static GUIDs; raw is a valid out-pointer.
        let mut hr = unsafe {
            CoCreateInstance(
                &CLSID_CUIAUTOMATION8,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IUIAUTOMATION,
                &mut raw,
            )
        };
        if hr < 0 || raw.is_null() {
            raw = ptr::null_mut();
            // SAFETY: Fallback coclass with same IID_IUIAutomation.
            hr = unsafe {
                CoCreateInstance(
                    &CLSID_CUIAUTOMATION,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_IUIAUTOMATION,
                    &mut raw,
                )
            };
        }
        if hr < 0 || raw.is_null() {
            return Err(ProbeError::Win32 {
                api: "CoCreateInstance(IUIAutomation)",
                code: hr as u32,
            });
        }
        let auto = ComPtr::from_raw(raw as *mut IUIAutomation).ok_or(ProbeError::Win32 {
            api: "CoCreateInstance(IUIAutomation)",
            code: 0x8000_4003,
        })?;
        Ok(Self { auto, _com: com })
    }

    fn element_from_handle(&self, hwnd: HWND) -> Result<ComPtr<IUIAutomationElement>> {
        let mut out: *mut IUIAutomationElement = ptr::null_mut();
        // SAFETY: auto is a live IUIAutomation COM object; vtable slot 6 matches ElementFromHandle.
        let hr = unsafe {
            let vtbl = (*self.auto.as_ptr()).vtbl;
            ((*vtbl).element_from_handle)(self.auto.as_void(), hwnd, &mut out)
        };
        if hr < 0 || out.is_null() {
            return Err(ProbeError::Win32 {
                api: "IUIAutomation::ElementFromHandle",
                code: hr as u32,
            });
        }
        ComPtr::from_raw(out).ok_or_else(|| {
            ProbeError::NotFound(format!("UIA element not found for HWND 0x{:x}", hwnd as usize))
        })
    }

    fn tree_walker(&self, raw_view: bool) -> Result<ComPtr<IUIAutomationTreeWalker>> {
        let mut out: *mut IUIAutomationTreeWalker = ptr::null_mut();
        // SAFETY: auto is a live IUIAutomation COM object; slots 14/16 match ControlViewWalker/RawViewWalker.
        let hr = unsafe {
            let vtbl = (*self.auto.as_ptr()).vtbl;
            if raw_view {
                ((*vtbl).get_raw_view_walker)(self.auto.as_void(), &mut out)
            } else {
                ((*vtbl).get_control_view_walker)(self.auto.as_void(), &mut out)
            }
        };
        if hr < 0 || out.is_null() {
            return Err(ProbeError::Win32 {
                api: if raw_view {
                    "IUIAutomation::get_RawViewWalker"
                } else {
                    "IUIAutomation::get_ControlViewWalker"
                },
                code: hr as u32,
            });
        }
        ComPtr::from_raw(out).ok_or(ProbeError::Win32 {
            api: "IUIAutomation::get_TreeWalker",
            code: 0x8000_4003,
        })
    }
}

fn walker_first_child(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
) -> Option<ComPtr<IUIAutomationElement>> {
    let mut out: *mut IUIAutomationElement = ptr::null_mut();
    // SAFETY: walker and elem are live COM interfaces; slot 4 matches GetFirstChildElement.
    let hr = unsafe {
        let vtbl = (*walker.as_ptr()).vtbl;
        ((*vtbl).get_first_child_element)(walker.as_void(), elem.as_ptr(), &mut out)
    };
    if hr < 0 || out.is_null() {
        None
    } else {
        ComPtr::from_raw(out)
    }
}

fn walker_next_sibling(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
) -> Option<ComPtr<IUIAutomationElement>> {
    let mut out: *mut IUIAutomationElement = ptr::null_mut();
    // SAFETY: walker and elem are live COM interfaces; slot 6 matches GetNextSiblingElement.
    let hr = unsafe {
        let vtbl = (*walker.as_ptr()).vtbl;
        ((*vtbl).get_next_sibling_element)(walker.as_void(), elem.as_ptr(), &mut out)
    };
    if hr < 0 || out.is_null() {
        None
    } else {
        ComPtr::from_raw(out)
    }
}

fn elem_control_type(elem: &ComPtr<IUIAutomationElement>) -> i32 {
    let mut ct: i32 = 0;
    // SAFETY: elem is live; slot 21 matches get_CurrentControlType.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_control_type)(elem.as_void(), &mut ct)
    };
    if hr >= 0 { ct } else { 0 }
}

fn elem_name(elem: &ComPtr<IUIAutomationElement>) -> String {
    let mut bstr: BSTR = ptr::null_mut();
    // SAFETY: elem is live; slot 23 matches get_CurrentName and allocates an owned BSTR on success.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_name)(elem.as_void(), &mut bstr)
    };
    let guard = BstrGuard::from_raw(bstr);
    if hr >= 0 {
        guard.to_string_lossy()
    } else {
        String::new()
    }
}

fn elem_automation_id(elem: &ComPtr<IUIAutomationElement>) -> String {
    let mut bstr: BSTR = ptr::null_mut();
    // SAFETY: elem is live; slot 29 matches get_CurrentAutomationId.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_automation_id)(elem.as_void(), &mut bstr)
    };
    let guard = BstrGuard::from_raw(bstr);
    if hr >= 0 {
        guard.to_string_lossy()
    } else {
        String::new()
    }
}

fn elem_class_name(elem: &ComPtr<IUIAutomationElement>) -> String {
    let mut bstr: BSTR = ptr::null_mut();
    // SAFETY: elem is live; slot 30 matches get_CurrentClassName.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_class_name)(elem.as_void(), &mut bstr)
    };
    let guard = BstrGuard::from_raw(bstr);
    if hr >= 0 {
        guard.to_string_lossy()
    } else {
        String::new()
    }
}

fn elem_is_enabled(elem: &ComPtr<IUIAutomationElement>) -> bool {
    let mut val: BOOL = 0;
    // SAFETY: elem is live; slot 28 matches get_CurrentIsEnabled.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_is_enabled)(elem.as_void(), &mut val)
    };
    hr >= 0 && val != 0
}

fn elem_is_offscreen(elem: &ComPtr<IUIAutomationElement>) -> bool {
    let mut val: BOOL = 0;
    // SAFETY: elem is live; slot 38 matches get_CurrentIsOffscreen.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_is_offscreen)(elem.as_void(), &mut val)
    };
    hr >= 0 && val != 0
}

fn elem_native_hwnd(elem: &ComPtr<IUIAutomationElement>) -> HWND {
    let mut hwnd: HWND = ptr::null_mut();
    // SAFETY: elem is live; slot 36 matches get_CurrentNativeWindowHandle.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_native_window_handle)(elem.as_void(), &mut hwnd)
    };
    if hr >= 0 { hwnd } else { ptr::null_mut() }
}

fn elem_bounding_rect(elem: &ComPtr<IUIAutomationElement>) -> [i32; 4] {
    let mut rc = RECT::default();
    // SAFETY: elem is live; slot 43 matches get_CurrentBoundingRectangle.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_bounding_rectangle)(elem.as_void(), &mut rc)
    };
    if hr >= 0 {
        [
            rc.left,
            rc.top,
            rc.right.saturating_sub(rc.left),
            rc.bottom.saturating_sub(rc.top),
        ]
    } else {
        [0, 0, 0, 0]
    }
}

fn elem_get_pattern<P: ComInterface>(
    elem: &ComPtr<IUIAutomationElement>,
    pattern_id: i32,
    iid: &GUID,
) -> Option<ComPtr<P>> {
    let mut out: *mut c_void = ptr::null_mut();
    // SAFETY: elem is live; slot 14 matches GetCurrentPatternAs, returning an AddRef'd interface matching `iid` on success.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_current_pattern_as)(elem.as_void(), pattern_id, iid, &mut out)
    };
    if hr < 0 || out.is_null() {
        None
    } else {
        ComPtr::from_raw(out as *mut P)
    }
}

fn pattern_is_read_only(vp: &ComPtr<IUIAutomationValuePattern>) -> bool {
    let mut ro: BOOL = 0;
    // SAFETY: vp is a live IUIAutomationValuePattern; slot 5 matches get_CurrentIsReadOnly.
    let hr = unsafe {
        let vtbl = (*vp.as_ptr()).vtbl;
        ((*vtbl).get_current_is_read_only)(vp.as_void(), &mut ro)
    };
    hr >= 0 && ro != 0
}

fn pattern_get_value(elem: &ComPtr<IUIAutomationElement>, max_chars: usize) -> Option<String> {
    if let Some(vp) = elem_get_pattern::<IUIAutomationValuePattern>(
        elem,
        UIA_VALUE_PATTERN_ID,
        &IID_IUIAUTOMATION_VALUE_PATTERN,
    ) {
        let mut bstr: BSTR = ptr::null_mut();
        // SAFETY: vp is a live IUIAutomationValuePattern; slot 4 matches get_CurrentValue.
        let hr = unsafe {
            let vtbl = (*vp.as_ptr()).vtbl;
            ((*vtbl).get_current_value)(vp.as_void(), &mut bstr)
        };
        let guard = BstrGuard::from_raw(bstr);
        if hr >= 0 {
            return Some(truncate_chars(&guard.to_string_lossy(), max_chars));
        }
    }
    None
}

fn pattern_get_legacy_value(elem: &ComPtr<IUIAutomationElement>, max_chars: usize) -> Option<String> {
    let lp = elem_get_pattern::<IUIAutomationLegacyIAccessiblePattern>(
        elem,
        UIA_LEGACY_IACCESSIBLE_PATTERN_ID,
        &IID_IUIAUTOMATION_LEGACY_IACCESSIBLE_PATTERN,
    )?;
    let mut bstr: BSTR = ptr::null_mut();
    // SAFETY: lp is a live IUIAutomationLegacyIAccessiblePattern; slot 8 matches get_CurrentValue.
    let hr = unsafe {
        let vtbl = (*lp.as_ptr()).vtbl;
        ((*vtbl).get_current_value)(lp.as_void(), &mut bstr)
    };
    let guard = BstrGuard::from_raw(bstr);
    if hr >= 0 {
        Some(truncate_chars(&guard.to_string_lossy(), max_chars))
    } else {
        None
    }
}

fn pattern_get_toggle_state(elem: &ComPtr<IUIAutomationElement>) -> Option<String> {
    let tp = elem_get_pattern::<IUIAutomationTogglePattern>(
        elem,
        UIA_TOGGLE_PATTERN_ID,
        &IID_IUIAUTOMATION_TOGGLE_PATTERN,
    )?;
    let mut state: i32 = -1;
    // SAFETY: tp is a live IUIAutomationTogglePattern; slot 4 matches get_CurrentToggleState.
    let hr = unsafe {
        let vtbl = (*tp.as_ptr()).vtbl;
        ((*vtbl).get_current_toggle_state)(tp.as_void(), &mut state)
    };
    if hr >= 0 {
        Some(toggle_state_name(state).to_string())
    } else {
        None
    }
}

fn pattern_get_expand_collapse_state(elem: &ComPtr<IUIAutomationElement>) -> Option<String> {
    let ep = elem_get_pattern::<IUIAutomationExpandCollapsePattern>(
        elem,
        UIA_EXPAND_COLLAPSE_PATTERN_ID,
        &IID_IUIAUTOMATION_EXPAND_COLLAPSE_PATTERN,
    )?;
    let mut state: i32 = -1;
    // SAFETY: ep is live; slot 5 matches get_CurrentExpandCollapseState.
    let hr = unsafe {
        let vtbl = (*ep.as_ptr()).vtbl;
        ((*vtbl).get_current_expand_collapse_state)(ep.as_void(), &mut state)
    };
    if hr >= 0 {
        Some(expand_collapse_state_name(state).to_string())
    } else {
        None
    }
}

fn pattern_get_is_selected(elem: &ComPtr<IUIAutomationElement>) -> Option<bool> {
    let sp = elem_get_pattern::<IUIAutomationSelectionItemPattern>(
        elem,
        UIA_SELECTION_ITEM_PATTERN_ID,
        &IID_IUIAUTOMATION_SELECTION_ITEM_PATTERN,
    )?;
    let mut selected: BOOL = 0;
    // SAFETY: sp is live; slot 6 matches get_CurrentIsSelected.
    let hr = unsafe {
        let vtbl = (*sp.as_ptr()).vtbl;
        ((*vtbl).get_current_is_selected)(sp.as_void(), &mut selected)
    };
    if hr >= 0 {
        Some(selected != 0)
    } else {
        None
    }
}

// ============================================================================
// ControlType Role Mapping & Helper Predicates
// ============================================================================

pub fn control_type_to_role(ct: i32) -> &'static str {
    match ct {
        UIA_BUTTON_CONTROL_TYPE_ID => "button",
        UIA_CALENDAR_CONTROL_TYPE_ID => "calendar",
        UIA_CHECKBOX_CONTROL_TYPE_ID => "checkbox",
        UIA_COMBOBOX_CONTROL_TYPE_ID => "combobox",
        UIA_EDIT_CONTROL_TYPE_ID => "edit",
        UIA_HYPERLINK_CONTROL_TYPE_ID => "hyperlink",
        UIA_IMAGE_CONTROL_TYPE_ID => "image",
        UIA_LISTITEM_CONTROL_TYPE_ID => "listitem",
        UIA_LIST_CONTROL_TYPE_ID => "list",
        UIA_MENU_CONTROL_TYPE_ID => "menu",
        UIA_MENUBAR_CONTROL_TYPE_ID => "menubar",
        UIA_MENUITEM_CONTROL_TYPE_ID => "menuitem",
        UIA_PROGRESSBAR_CONTROL_TYPE_ID => "progressbar",
        UIA_RADIOBUTTON_CONTROL_TYPE_ID => "radiobutton",
        UIA_SCROLLBAR_CONTROL_TYPE_ID => "scrollbar",
        UIA_SLIDER_CONTROL_TYPE_ID => "slider",
        UIA_SPINNER_CONTROL_TYPE_ID => "spinner",
        UIA_STATUSBAR_CONTROL_TYPE_ID => "statusbar",
        UIA_TAB_CONTROL_TYPE_ID => "tab",
        UIA_TABITEM_CONTROL_TYPE_ID => "tabitem",
        UIA_TEXT_CONTROL_TYPE_ID => "text",
        UIA_TOOLBAR_CONTROL_TYPE_ID => "toolbar",
        UIA_TOOLTIP_CONTROL_TYPE_ID => "tooltip",
        UIA_TREE_CONTROL_TYPE_ID => "tree",
        UIA_TREEITEM_CONTROL_TYPE_ID => "treeitem",
        UIA_CUSTOM_CONTROL_TYPE_ID => "custom",
        UIA_GROUP_CONTROL_TYPE_ID => "group",
        UIA_THUMB_CONTROL_TYPE_ID => "thumb",
        UIA_DATAGRID_CONTROL_TYPE_ID => "datagrid",
        UIA_DATAITEM_CONTROL_TYPE_ID => "dataitem",
        UIA_DOCUMENT_CONTROL_TYPE_ID => "document",
        UIA_SPLITBUTTON_CONTROL_TYPE_ID => "splitbutton",
        UIA_WINDOW_CONTROL_TYPE_ID => "window",
        UIA_PANE_CONTROL_TYPE_ID => "pane",
        UIA_HEADER_CONTROL_TYPE_ID => "header",
        UIA_HEADERITEM_CONTROL_TYPE_ID => "headeritem",
        UIA_TABLE_CONTROL_TYPE_ID => "table",
        UIA_TITLEBAR_CONTROL_TYPE_ID => "titlebar",
        UIA_SEPARATOR_CONTROL_TYPE_ID => "separator",
        UIA_SEMANTICZOOM_CONTROL_TYPE_ID => "semanticzoom",
        UIA_APPBAR_CONTROL_TYPE_ID => "appbar",
        _ => "unknown",
    }
}

fn is_interactive_control_type(ct: i32) -> bool {
    matches!(
        ct,
        UIA_BUTTON_CONTROL_TYPE_ID
            | UIA_CHECKBOX_CONTROL_TYPE_ID
            | UIA_COMBOBOX_CONTROL_TYPE_ID
            | UIA_EDIT_CONTROL_TYPE_ID
            | UIA_HYPERLINK_CONTROL_TYPE_ID
            | UIA_LISTITEM_CONTROL_TYPE_ID
            | UIA_MENUITEM_CONTROL_TYPE_ID
            | UIA_RADIOBUTTON_CONTROL_TYPE_ID
            | UIA_SLIDER_CONTROL_TYPE_ID
            | UIA_SPINNER_CONTROL_TYPE_ID
            | UIA_TABITEM_CONTROL_TYPE_ID
            | UIA_TREEITEM_CONTROL_TYPE_ID
            | UIA_SPLITBUTTON_CONTROL_TYPE_ID
            | UIA_DATAITEM_CONTROL_TYPE_ID
            | UIA_DOCUMENT_CONTROL_TYPE_ID
    )
}

/// Only probe ValuePattern during bulk tree walk on control types that plausibly carry values,
/// avoiding wasted cross-process UIA IPC calls on static labels/panes/chrome.
fn should_probe_value_in_tree(ct: i32) -> bool {
    matches!(
        ct,
        UIA_EDIT_CONTROL_TYPE_ID
            | UIA_COMBOBOX_CONTROL_TYPE_ID
            | UIA_DOCUMENT_CONTROL_TYPE_ID
            | UIA_SLIDER_CONTROL_TYPE_ID
            | UIA_SPINNER_CONTROL_TYPE_ID
            | UIA_PROGRESSBAR_CONTROL_TYPE_ID
            | UIA_CUSTOM_CONTROL_TYPE_ID
    )
}

/// Only probe TogglePattern during bulk tree walk on toggleable control types.
fn should_probe_toggle_in_tree(ct: i32) -> bool {
    matches!(
        ct,
        UIA_CHECKBOX_CONTROL_TYPE_ID
            | UIA_RADIOBUTTON_CONTROL_TYPE_ID
            | UIA_BUTTON_CONTROL_TYPE_ID
            | UIA_MENUITEM_CONTROL_TYPE_ID
            | UIA_SPLITBUTTON_CONTROL_TYPE_ID
            | UIA_CUSTOM_CONTROL_TYPE_ID
    )
}

fn toggle_state_name(state: i32) -> &'static str {
    match state {
        0 => "off",
        1 => "on",
        2 => "indeterminate",
        _ => "unknown",
    }
}

fn expand_collapse_state_name(state: i32) -> &'static str {
    match state {
        0 => "collapsed",
        1 => "expanded",
        2 => "partially_expanded",
        3 => "leaf",
        _ => "unknown",
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

// ============================================================================
// In-Memory Snapshot Ring Buffer (Zero Disk Footprint — Max 16 Snapshots)
// ============================================================================

const MAX_SNAPSHOTS: usize = 16;

#[derive(Debug, Clone)]
struct SnapshotNode {
    node_id: u32,
    root_hwnd_usize: usize,
    child_hwnd_usize: usize,
    automation_id: String,
    name: String,
    control_type: i32,
    class_name: String,
    tree_path: Vec<usize>,
    rect: [i32; 4],
}

#[derive(Debug, Clone)]
struct SnapshotRecord {
    snap_id: u64,
    raw_view: bool,
    nodes: Vec<SnapshotNode>,
}

#[derive(Debug, Default)]
struct SnapshotRing {
    next_snap_id: u64,
    snapshots: VecDeque<SnapshotRecord>,
}

impl SnapshotRing {
    fn insert(&mut self, raw_view: bool, nodes: Vec<SnapshotNode>) -> u64 {
        self.next_snap_id = self.next_snap_id.saturating_add(1);
        let snap_id = self.next_snap_id;
        if self.snapshots.len() >= MAX_SNAPSHOTS {
            self.snapshots.pop_front();
        }
        self.snapshots.push_back(SnapshotRecord {
            snap_id,
            raw_view,
            nodes,
        });
        snap_id
    }

    fn lookup(&self, snap_id: u64, node_id: u32) -> Option<(bool, SnapshotNode)> {
        let rec = self.snapshots.iter().find(|s| s.snap_id == snap_id)?;
        let node = rec.nodes.iter().find(|n| n.node_id == node_id)?.clone();
        Some((rec.raw_view, node))
    }
}

static SNAPSHOT_RING: OnceLock<Mutex<SnapshotRing>> = OnceLock::new();

fn snapshot_ring() -> &'static Mutex<SnapshotRing> {
    SNAPSHOT_RING.get_or_init(|| Mutex::new(SnapshotRing::default()))
}

/// Parses a snapshot node reference of the form `"@s<snap_id>:e<node_id>"` (or `"s<snap_id>:e<node_id>"`).
pub fn parse_element_ref(raw: &str) -> Result<(u64, u32)> {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let Some((s_part, e_part)) = body.split_once(':') else {
        return Err(ProbeError::InvalidArg(format!(
            "invalid element_ref '{raw}': expected '@s<snap>:e<id>'"
        )));
    };
    let Some(s_num) = s_part.strip_prefix('s') else {
        return Err(ProbeError::InvalidArg(format!(
            "invalid element_ref '{raw}': missing 's' prefix"
        )));
    };
    let Some(e_num) = e_part.strip_prefix('e') else {
        return Err(ProbeError::InvalidArg(format!(
            "invalid element_ref '{raw}': missing 'e' prefix"
        )));
    };
    let snap_id: u64 = s_num
        .parse()
        .map_err(|_| ProbeError::InvalidArg(format!("invalid snap id in '{raw}'")))?;
    let node_id: u32 = e_num
        .parse()
        .map_err(|_| ProbeError::InvalidArg(format!("invalid node id in '{raw}'")))?;
    if snap_id == 0 || node_id == 0 {
        return Err(ProbeError::InvalidArg(format!(
            "invalid element_ref '{raw}': IDs must be >= 1"
        )));
    }
    Ok((snap_id, node_id))
}

// ============================================================================
// Safety Policy Guardrail (`POLICY_DENIED`)
// ============================================================================

const RESTRICTED_TERMINAL_CLASSES: &[&str] = &[
    "cascadia_hosting_window_class",
    "consolewindowclass",
    "mintty",
    "virtualconsoleclass",
    "alacritty",
    "org.wezfurlong.wezterm",
];

const RESTRICTED_TERMINAL_EXES: &[&str] = &[
    "windowsterminal.exe",
    "wt.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "mintty.exe",
    "alacritty.exe",
    "wezterm-gui.exe",
    "wezterm.exe",
    "hyper.exe",
    "tabby.exe",
];

const RESTRICTED_CHROMIUM_EXES: &[&str] = &[
    "code.exe",
    "code - insiders.exe",
    "antigravity.exe",
    "cursor.exe",
    "windsurf.exe",
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "firefox.exe",
    "zen.exe",
];

const RESTRICTED_CHROMIUM_TITLE_TOKENS: &[&str] = &[
    "visual studio code",
    "antigravity",
    "cursor",
    "windsurf",
    "google chrome",
    "microsoft edge",
    "brave",
    "opera",
    "vivaldi",
    "mozilla firefox",
];

/// Validates whether `action` is permitted against a root window with the given class, title, and exe name.
/// Read-only actions (`get_value`, `inspect`) are always allowed.
/// Mutating actions against terminals/shells and IDE/browser windows return `POLICY_DENIED`
/// unless `allow_restricted_target` is explicitly `true`.
pub fn check_target_policy(
    class_name: &str,
    title: &str,
    exe_name: Option<&str>,
    action: &str,
    allow_restricted_target: bool,
) -> Result<()> {
    let act = action.trim().to_ascii_lowercase();
    if matches!(act.as_str(), "get_value" | "inspect") || allow_restricted_target {
        return Ok(());
    }

    let cls_l = class_name.trim().to_ascii_lowercase();
    let title_l = title.trim().to_ascii_lowercase();
    let exe_l = exe_name
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut reason: Option<&'static str> = None;

    if RESTRICTED_TERMINAL_CLASSES.iter().any(|c| cls_l == *c)
        || RESTRICTED_TERMINAL_EXES.iter().any(|e| exe_l == *e)
    {
        reason = Some("terminal/shell window");
    } else if cls_l == "mozillawindowclass" {
        reason = Some("browser window (MozillaWindowClass)");
    } else if cls_l == "chrome_widgetwin_1" || cls_l == "chrome_widgetwin_0" {
        if RESTRICTED_CHROMIUM_EXES.iter().any(|e| exe_l == *e)
            || RESTRICTED_CHROMIUM_TITLE_TOKENS
                .iter()
                .any(|t| title_l.contains(t))
        {
            reason = Some("IDE/browser Chromium host window");
        }
    } else if RESTRICTED_CHROMIUM_EXES.iter().any(|e| exe_l == *e) {
        reason = Some("restricted IDE/browser process");
    }

    if let Some(why) = reason {
        return Err(ProbeError::InvalidArg(format!(
            "POLICY_DENIED: refusing mutating action '{act}' on {why} (class='{class_name}', exe='{}', title='{}'); pass allow_restricted_target=true to override",
            exe_name.unwrap_or(""),
            truncate_chars(title, 64)
        )));
    }
    Ok(())
}

// ============================================================================
// Public Data Models: `probe_ui_tree` & `probe_ui_act`
// ============================================================================

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UiTreeOptions {
    #[serde(default)]
    pub hwnd: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub title_contains: Option<String>,
    #[serde(default)]
    pub class_contains: Option<String>,
    #[serde(default)]
    pub root_ref: Option<String>,
    #[serde(default)]
    pub include_hidden: Option<bool>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_nodes: Option<usize>,
    #[serde(default)]
    pub skeleton: bool,
    #[serde(default)]
    pub raw_view: bool,
    #[serde(default)]
    pub interactive_only: bool,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub name_contains: Option<String>,
    #[serde(default)]
    pub exact_name: bool,
    #[serde(default)]
    pub fallback_capture_png: Option<PathBuf>,
    #[serde(default)]
    pub auto_vision_fallback: bool,
    #[serde(default)]
    pub check_agy_vision: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiNode {
    #[serde(rename = "ref")]
    pub node_ref: String,
    pub depth: usize,
    pub role: String,
    pub control_type_id: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub automation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub class_name: String,
    pub rect: [i32; 4],
    pub enabled: bool,
    pub offscreen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_hwnd_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiTreeReport {
    pub untrusted_screen_data: bool,
    pub snapshot_id: u64,
    pub root_hwnd_hex: String,
    pub pid: u32,
    pub title: String,
    pub class_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_name: Option<String>,
    pub view: &'static str,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub node_count: usize,
    pub client_uia_children: usize,
    pub total_visited: usize,
    pub truncated: bool,
    pub gpu_rendered_hint: bool,
    pub nodes: Vec<UiNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_capture: Option<CaptureInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_capture_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agy_vision: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UiActOptions {
    pub action: String,
    #[serde(default)]
    pub element_ref: Option<String>,
    #[serde(default)]
    pub hwnd: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub title_contains: Option<String>,
    #[serde(default)]
    pub class_contains: Option<String>,
    #[serde(default)]
    pub include_hidden: Option<bool>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub automation_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub exact_name: bool,
    #[serde(default)]
    pub index: usize,
    #[serde(default)]
    pub raw_view: bool,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub vk_code: Option<u16>,
    #[serde(default)]
    pub allow_restricted_target: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiActReport {
    pub untrusted_screen_data: bool,
    pub action: String,
    pub ok: bool,
    pub mechanism: String,
    pub root_hwnd_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_ref: Option<String>,
    pub role: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub automation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub class_name: String,
    pub enabled: bool,
    pub offscreen: bool,
    pub rect: [i32; 4],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_hwnd_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expand_collapse_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_selected: Option<bool>,
}

// ============================================================================
// Target Window & Element Resolution Helpers
// ============================================================================

fn resolve_target_window(
    hwnd: Option<&str>,
    pid: Option<u32>,
    title_contains: Option<&str>,
    class_contains: Option<&str>,
    include_hidden: Option<bool>,
) -> Result<(HWND, WindowInfo)> {
    if hwnd.is_none() && pid.is_none() && title_contains.is_none() && class_contains.is_none() {
        return Err(ProbeError::InvalidArg(
            "target requires at least one of hwnd, pid, title_contains, class_contains (or root_ref/element_ref)".into(),
        ));
    }
    let matched =
        window::find_matching_windows(hwnd, pid, title_contains, class_contains, include_hidden)?;
    let chosen = matched
        .iter()
        .find(|(_, info)| info.rect[2] > 0 && info.rect[3] > 0)
        .or_else(|| matched.first())
        .cloned()
        .ok_or_else(|| ProbeError::NotFound("no matching window found".into()))?;
    Ok(chosen)
}

fn element_matches_snapshot(elem: &ComPtr<IUIAutomationElement>, snap: &SnapshotNode) -> bool {
    let ct = elem_control_type(elem);
    if ct != snap.control_type {
        return false;
    }
    if !snap.automation_id.is_empty() {
        return elem_automation_id(elem) == snap.automation_id;
    }
    if snap.child_hwnd_usize != 0 && (elem_native_hwnd(elem) as usize) == snap.child_hwnd_usize {
        return true;
    }
    if !snap.name.is_empty() {
        return elem_name(elem) == snap.name;
    }
    elem_class_name(elem) == snap.class_name && elem_bounding_rect(elem) == snap.rect
}

fn walk_tree_path(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    root: &ComPtr<IUIAutomationElement>,
    path: &[usize],
) -> Option<ComPtr<IUIAutomationElement>> {
    if path.is_empty() {
        return None;
    }
    let mut current: Option<ComPtr<IUIAutomationElement>> = None;
    for &child_idx in path {
        let parent_ref = current.as_ref().unwrap_or(root);
        let mut child = walker_first_child(walker, parent_ref)?;
        for _ in 0..child_idx {
            child = walker_next_sibling(walker, &child)?;
        }
        current = Some(child);
    }
    current
}

fn find_matching_snapshot_dfs(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
    snap: &SnapshotNode,
    depth: usize,
    max_depth: usize,
    visited: &mut usize,
    max_visit: usize,
) -> Option<ComPtr<IUIAutomationElement>> {
    if *visited >= max_visit || depth > max_depth {
        return None;
    }
    let mut child_opt = walker_first_child(walker, elem);
    while let Some(child) = child_opt {
        *visited += 1;
        if element_matches_snapshot(&child, snap) {
            return Some(child);
        }
        if depth < max_depth && *visited < max_visit {
            if let Some(found) = find_matching_snapshot_dfs(
                walker,
                &child,
                snap,
                depth + 1,
                max_depth,
                visited,
                max_visit,
            ) {
                return Some(found);
            }
        }
        if *visited >= max_visit {
            break;
        }
        child_opt = walker_next_sibling(walker, &child);
    }
    None
}

fn relocate_snapshot_node(
    client: &UiaClient,
    raw_view: bool,
    snap: &SnapshotNode,
) -> Result<(HWND, WindowInfo, ComPtr<IUIAutomationElement>)> {
    let root_hwnd_usize = snap.root_hwnd_usize;
    let root_hwnd = root_hwnd_usize as HWND;
    // SAFETY: IsWindow safely validates whether an HWND is still live.
    if root_hwnd.is_null() || unsafe { IsWindow(root_hwnd) } == 0 {
        return Err(ProbeError::NotFound(format!(
            "window 0x{root_hwnd_usize:x} for snapshot ref is no longer valid"
        )));
    }
    let win_info = window::read_window_info(root_hwnd);
    let root_elem = client.element_from_handle(root_hwnd)?;

    if snap.tree_path.is_empty() {
        return Ok((root_hwnd, win_info, root_elem));
    }

    let walker = client.tree_walker(raw_view)?;

    // Fast path 1: walk exact tree_path from root_elem and confirm identity.
    if let Some(candidate) = walk_tree_path(&walker, &root_elem, &snap.tree_path) {
        if element_matches_snapshot(&candidate, snap) {
            return Ok((root_hwnd, win_info, candidate));
        }
    }

    // Fast path 2: if element had its own Win32 child HWND, verify it is still live AND still
    // belongs to `root_hwnd` (preventing recycled HWND hijack) before querying directly.
    if snap.child_hwnd_usize != 0 {
        let child_hwnd = snap.child_hwnd_usize as HWND;
        // SAFETY: IsWindow and GetAncestor safely validate HWND liveness and root ownership.
        let belongs_to_root = unsafe {
            IsWindow(child_hwnd) != 0
                && (child_hwnd == root_hwnd || GetAncestor(child_hwnd, GA_ROOT) == root_hwnd)
        };
        if belongs_to_root {
            if let Ok(candidate) = client.element_from_handle(child_hwnd) {
                if element_matches_snapshot(&candidate, snap) {
                    return Ok((root_hwnd, win_info, candidate));
                }
            }
        }
    }

    // Fallback: bounded DFS under root_elem matching (control_type, automation_id, name).
    let mut visited = 0usize;
    let search_depth = snap.tree_path.len().saturating_add(3).clamp(6, 16);
    if let Some(found) = find_matching_snapshot_dfs(
        &walker,
        &root_elem,
        snap,
        1,
        search_depth,
        &mut visited,
        1500,
    ) {
        return Ok((root_hwnd, win_info, found));
    }

    Err(ProbeError::NotFound(format!(
        "element from snapshot (role='{}', name='{}', automation_id='{}') could not be relocated in window {}",
        control_type_to_role(snap.control_type),
        snap.name,
        snap.automation_id,
        win_info.hwnd_hex
    )))
}

// ============================================================================
// `probe_ui_tree`: Bounded UIA Tree Walk + Ring Buffer + GPU Fallback
// ============================================================================

struct TreeWalkContext<'a> {
    walker: &'a ComPtr<IUIAutomationTreeWalker>,
    root_hwnd_usize: usize,
    max_depth: usize,
    max_nodes: usize,
    max_visit: usize,
    interactive_only: bool,
    role_filter_lower: Option<String>,
    name_filter_lower: Option<String>,
    exact_name: bool,
    total_visited: usize,
    client_uia_children: usize,
    truncated: bool,
    out_nodes: Vec<UiNode>,
    snap_nodes: Vec<SnapshotNode>,
}

impl<'a> TreeWalkContext<'a> {
    fn matches_cheap_filters(&self, ct: i32, role: &str) -> bool {
        if self.interactive_only && !is_interactive_control_type(ct) {
            return false;
        }
        if let Some(ref rf) = self.role_filter_lower {
            if !role.eq_ignore_ascii_case(rf) {
                return false;
            }
        }
        true
    }

    fn matches_name_filter(&self, name: &str) -> bool {
        if let Some(ref nf) = self.name_filter_lower {
            if self.exact_name {
                return name.eq_ignore_ascii_case(nf);
            }
            return name.to_ascii_lowercase().contains(nf);
        }
        true
    }

    fn walk(
        &mut self,
        elem: &ComPtr<IUIAutomationElement>,
        depth: usize,
        path: &mut Vec<usize>,
        in_titlebar_chrome: bool,
    ) {
        if self.total_visited >= self.max_visit || self.out_nodes.len() >= self.max_nodes {
            self.truncated = true;
            return;
        }
        self.total_visited += 1;

        let ct = elem_control_type(elem);
        let role = control_type_to_role(ct);
        let is_titlebar = in_titlebar_chrome || (depth > 0 && ct == UIA_TITLEBAR_CONTROL_TYPE_ID);
        if depth > 0 && !is_titlebar {
            self.client_uia_children += 1;
        }

        // Evaluate cheap local filters (interactive_only, role) BEFORE paying cross-process COM IPC for elem_name().
        let has_any_filter = self.interactive_only
            || self.role_filter_lower.is_some()
            || self.name_filter_lower.is_some();
        let maybe_include = if depth == 0 && !has_any_filter {
            true
        } else {
            self.matches_cheap_filters(ct, role)
        };

        let mut include = false;
        let mut name = String::new();
        if maybe_include {
            name = elem_name(elem);
            include = if depth == 0 && !has_any_filter {
                true
            } else {
                self.matches_name_filter(&name)
            };
        }

        if include {
            let automation_id = elem_automation_id(elem);
            let class_name = elem_class_name(elem);
            let rect = elem_bounding_rect(elem);
            let enabled = elem_is_enabled(elem);
            let offscreen = elem_is_offscreen(elem);
            let native_hwnd = elem_native_hwnd(elem);
            let child_hwnd_usize = native_hwnd as usize;
            let native_hwnd_hex = if child_hwnd_usize != 0 {
                Some(format!("0x{child_hwnd_usize:x}"))
            } else {
                None
            };
            let value = if should_probe_value_in_tree(ct) {
                pattern_get_value(elem, 160)
            } else {
                None
            };
            let toggle_state = if should_probe_toggle_in_tree(ct) {
                pattern_get_toggle_state(elem)
            } else {
                None
            };

            let node_id = (self.snap_nodes.len() as u32) + 1;
            self.snap_nodes.push(SnapshotNode {
                node_id,
                root_hwnd_usize: self.root_hwnd_usize,
                child_hwnd_usize,
                automation_id: automation_id.clone(),
                name: name.clone(),
                control_type: ct,
                class_name: class_name.clone(),
                tree_path: path.clone(),
                rect,
            });
            self.out_nodes.push(UiNode {
                node_ref: String::new(), // populated with @s<snap_id>:e<node_id> after ring insert
                depth,
                role: role.to_string(),
                control_type_id: ct,
                name,
                automation_id,
                class_name,
                rect,
                enabled,
                offscreen,
                native_hwnd_hex,
                value,
                toggle_state,
            });
        }

        if depth >= self.max_depth {
            return;
        }
        if self.out_nodes.len() >= self.max_nodes || self.total_visited >= self.max_visit {
            self.truncated = true;
            return;
        }

        let mut child_opt = walker_first_child(self.walker, elem);
        let mut child_idx = 0usize;
        while let Some(child) = child_opt {
            if self.out_nodes.len() >= self.max_nodes || self.total_visited >= self.max_visit {
                self.truncated = true;
                break;
            }
            path.push(child_idx);
            self.walk(&child, depth + 1, path, is_titlebar);
            path.pop();
            child_idx += 1;
            child_opt = walker_next_sibling(self.walker, &child);
        }
    }
}

/// Inspects a live Win32 window's UI Automation tree without stealing focus, storing node refs
/// exclusively in an in-memory ring buffer (zero plaintext snapshot files written to disk).
pub fn inspect_ui_tree(opts: &UiTreeOptions) -> Result<UiTreeReport> {
    let client = UiaClient::new()?;

    let default_depth = if opts.skeleton { 2 } else { 5 };
    let max_depth = opts.max_depth.unwrap_or(default_depth).clamp(1, 16);
    let max_nodes = opts.max_nodes.unwrap_or(150).clamp(1, 1000);
    let max_visit = (max_nodes.saturating_mul(8)).clamp(500, 8000);

    let (root_hwnd, win_info, start_elem, base_path, effective_raw_view, is_subtree) =
        if let Some(ref root_ref_str) = opts.root_ref {
            let (snap_id, node_id) = parse_element_ref(root_ref_str)?;
            let (snap_raw_view, snap_node) = {
                let ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
                ring.lookup(snap_id, node_id).ok_or_else(|| {
                    ProbeError::NotFound(format!(
                        "snapshot ref '{root_ref_str}' not found (expired or invalid)"
                    ))
                })?
            };
            if opts.raw_view && !snap_raw_view && !snap_node.tree_path.is_empty() {
                return Err(ProbeError::InvalidArg(format!(
                    "cannot switch to raw_view=true on ControlView subtree root_ref '{root_ref_str}'; capture a raw_view=true root snapshot first"
                )));
            }
            let (hwnd, info, elem) = relocate_snapshot_node(&client, snap_raw_view, &snap_node)?;
            let walk_raw_view = opts.raw_view || snap_raw_view;
            (hwnd, info, elem, snap_node.tree_path, walk_raw_view, true)
        } else {
            let (hwnd, info) = resolve_target_window(
                opts.hwnd.as_deref(),
                opts.pid,
                opts.title_contains.as_deref(),
                opts.class_contains.as_deref(),
                opts.include_hidden,
            )?;
            let elem = client.element_from_handle(hwnd)?;
            (hwnd, info, elem, Vec::new(), opts.raw_view, false)
        };

    let walker = client.tree_walker(effective_raw_view)?;
    let mut ctx = TreeWalkContext {
        walker: &walker,
        root_hwnd_usize: root_hwnd as usize,
        max_depth,
        max_nodes,
        max_visit,
        interactive_only: opts.interactive_only,
        role_filter_lower: opts.role.as_ref().map(|s| s.trim().to_ascii_lowercase()),
        name_filter_lower: opts
            .name_contains
            .as_ref()
            .map(|s| s.trim().to_ascii_lowercase()),
        exact_name: opts.exact_name,
        total_visited: 0,
        client_uia_children: 0,
        truncated: false,
        out_nodes: Vec::new(),
        snap_nodes: Vec::new(),
    };

    let mut path = base_path;
    ctx.walk(&start_elem, 0, &mut path, false);

    // Insert snapshot strictly into in-memory ring buffer (ZERO files written to disk).
    let snap_id = {
        let mut ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
        ring.insert(effective_raw_view, ctx.snap_nodes)
    };

    for (idx, node) in ctx.out_nodes.iter_mut().enumerate() {
        node.node_ref = format!("@s{snap_id}:e{}", idx + 1);
    }

    let gpu_rendered_hint = !is_subtree && !ctx.truncated && ctx.client_uia_children < 3;
    let exe_name = query_process_image_basename(win_info.pid);

    let capture_target_path: Option<PathBuf> = if let Some(ref explicit) = opts.fallback_capture_png
    {
        Some(explicit.clone())
    } else if opts.auto_vision_fallback && gpu_rendered_hint {
        Some(std::env::temp_dir().join(format!(
            "agy-probe-ui-p{}-0x{:x}-s{}.png",
            win_info.pid, root_hwnd as usize, snap_id
        )))
    } else {
        None
    };

    let mut fallback_capture = None;
    let mut fallback_capture_error = None;
    let mut agy_vision = None;

    if let Some(ref png_path) = capture_target_path {
        match window::capture_window_offscreen(root_hwnd, &win_info, png_path) {
            Ok(cap) => {
                if opts.check_agy_vision {
                    agy_vision = Some(window::run_agy_vision_l10n(png_path));
                }
                fallback_capture = Some(cap);
            }
            Err(err) => {
                fallback_capture_error = Some(err.to_string());
            }
        }
    }

    Ok(UiTreeReport {
        untrusted_screen_data: true,
        snapshot_id: snap_id,
        root_hwnd_hex: win_info.hwnd_hex,
        pid: win_info.pid,
        title: win_info.title,
        class_name: win_info.class_name,
        exe_name,
        view: if effective_raw_view { "raw" } else { "control" },
        max_depth,
        max_nodes,
        node_count: ctx.out_nodes.len(),
        client_uia_children: ctx.client_uia_children,
        total_visited: ctx.total_visited,
        truncated: ctx.truncated,
        gpu_rendered_hint,
        nodes: ctx.out_nodes,
        fallback_capture,
        fallback_capture_error,
        agy_vision,
    })
}

// ============================================================================
// `probe_ui_act`: Focusless Control Actuation + Policy Guardrails
// ============================================================================

struct StatelessFinder<'a> {
    walker: &'a ComPtr<IUIAutomationTreeWalker>,
    role_lower: Option<String>,
    automation_id: Option<String>,
    name_lower: Option<String>,
    exact_name: bool,
    target_index: usize,
    matched_count: usize,
    visited: usize,
    max_depth: usize,
    max_visit: usize,
    found: Option<ComPtr<IUIAutomationElement>>,
}

impl<'a> StatelessFinder<'a> {
    fn matches(&self, elem: &ComPtr<IUIAutomationElement>) -> bool {
        if let Some(ref r) = self.role_lower {
            let ct = elem_control_type(elem);
            if !control_type_to_role(ct).eq_ignore_ascii_case(r) {
                return false;
            }
        }
        if let Some(ref aid) = self.automation_id {
            if elem_automation_id(elem) != *aid {
                return false;
            }
        }
        if let Some(ref nf) = self.name_lower {
            let nm = elem_name(elem);
            if self.exact_name {
                if !nm.eq_ignore_ascii_case(nf) {
                    return false;
                }
            } else if !nm.to_ascii_lowercase().contains(nf) {
                return false;
            }
        }
        true
    }

    fn search(&mut self, elem: &ComPtr<IUIAutomationElement>, depth: usize) {
        if self.found.is_some() || self.visited >= self.max_visit || depth > self.max_depth {
            return;
        }
        let mut child_opt = walker_first_child(self.walker, elem);
        while let Some(child) = child_opt {
            self.visited += 1;
            if self.matches(&child) {
                if self.matched_count == self.target_index {
                    self.found = Some(child);
                    return;
                }
                self.matched_count += 1;
            }
            if depth < self.max_depth && self.visited < self.max_visit && self.found.is_none() {
                self.search(&child, depth + 1);
                if self.found.is_some() {
                    return;
                }
            }
            if self.visited >= self.max_visit {
                break;
            }
            child_opt = walker_next_sibling(self.walker, &child);
        }
    }
}

fn send_msg_timeout(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> Result<usize> {
    let mut res: usize = 0;
    // SAFETY: Caller verified `hwnd` is a live window; SMTO_ABORTIFHUNG prevents deadlocking on hung targets.
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            msg,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG,
            1500,
            &mut res,
        )
    };
    if ok == 0 {
        return Err(ProbeError::Win32 {
            api: "SendMessageTimeoutW",
            code: unsafe { GetLastError() },
        });
    }
    Ok(res)
}

/// Performs a focusless UIA pattern or targeted Win32 message action on a UI element
/// resolved either via an in-memory snapshot ref (`@s1:e3`) or stateless window+element selectors.
/// Never calls `SetForegroundWindow`, `SendInput`, or moves the physical cursor.
pub fn act_on_ui_element(opts: &UiActOptions) -> Result<UiActReport> {
    let action = opts.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "get_value"
            | "inspect"
            | "invoke"
            | "click"
            | "set_value"
            | "toggle"
            | "select"
            | "expand"
            | "collapse"
            | "post_key"
    ) {
        return Err(ProbeError::InvalidArg(format!(
            "unsupported ui action '{}'; expected one of: get_value, inspect, invoke, click, set_value, toggle, select, expand, collapse, post_key",
            opts.action
        )));
    }

    if action == "set_value" && opts.value.is_none() {
        return Err(ProbeError::InvalidArg(
            "set_value requires 'value' parameter".into(),
        ));
    }
    if action == "post_key" && opts.vk_code.is_none() {
        return Err(ProbeError::InvalidArg(
            "post_key requires 'vk_code' parameter".into(),
        ));
    }

    let client = UiaClient::new()?;

    // 1. Resolve root window and target UIA element (ref-based or stateless).
    let (root_hwnd, win_info, elem, resolved_ref) = if let Some(ref eref) = opts.element_ref {
        let (snap_id, node_id) = parse_element_ref(eref)?;
        let (snap_raw_view, snap_node) = {
            let ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
            ring.lookup(snap_id, node_id).ok_or_else(|| {
                ProbeError::NotFound(format!(
                    "snapshot ref '{eref}' not found in ring buffer"
                ))
            })?
        };
        let (hwnd, info, el) = relocate_snapshot_node(&client, snap_raw_view, &snap_node)?;
        (hwnd, info, el, Some(eref.clone()))
    } else {
        let (hwnd, info) = resolve_target_window(
            opts.hwnd.as_deref(),
            opts.pid,
            opts.title_contains.as_deref(),
            opts.class_contains.as_deref(),
            opts.include_hidden,
        )?;
        let root_elem = client.element_from_handle(hwnd)?;
        let has_elem_selector =
            opts.name.is_some() || opts.automation_id.is_some() || opts.role.is_some();
        let target_elem = if !has_elem_selector {
            if action == "post_key" || action == "get_value" || action == "inspect" {
                root_elem
            } else {
                return Err(ProbeError::InvalidArg(
                    "stateless probe_ui_act requires at least one element selector (name, automation_id, or role) or element_ref".into(),
                ));
            }
        } else {
            let walker = client.tree_walker(opts.raw_view)?;
            let mut finder = StatelessFinder {
                walker: &walker,
                role_lower: opts.role.as_ref().map(|s| s.trim().to_ascii_lowercase()),
                automation_id: opts.automation_id.clone(),
                name_lower: opts.name.as_ref().map(|s| s.trim().to_ascii_lowercase()),
                exact_name: opts.exact_name,
                target_index: opts.index,
                matched_count: 0,
                visited: 0,
                max_depth: 10,
                max_visit: 2000,
                found: None,
            };
            finder.search(&root_elem, 1);
            finder.found.ok_or_else(|| {
                ProbeError::NotFound(format!(
                    "no UI element matched selector (role={:?}, automation_id={:?}, name={:?}, index={}) in window {}",
                    opts.role, opts.automation_id, opts.name, opts.index, info.hwnd_hex
                ))
            })?
        };
        (hwnd, info, target_elem, None)
    };

    // 2. Enforce terminal/IDE/browser self-injection POLICY_DENIED guardrail on BOTH the target
    //    window AND its top-level GA_ROOT ancestor (preventing child-HWND bypass) BEFORE any mutation.
    let exe_name = query_process_image_basename(win_info.pid);
    check_target_policy(
        &win_info.class_name,
        &win_info.title,
        exe_name.as_deref(),
        &action,
        opts.allow_restricted_target,
    )?;
    // SAFETY: root_hwnd was validated live via IsWindow; GA_ROOT queries its top-level ancestor window.
    let ancestor_hwnd = unsafe { GetAncestor(root_hwnd, GA_ROOT) };
    if !ancestor_hwnd.is_null()
        && ancestor_hwnd != root_hwnd
        && unsafe { IsWindow(ancestor_hwnd) } != 0
    {
        let anc_info = window::read_window_info(ancestor_hwnd);
        let anc_exe = query_process_image_basename(anc_info.pid);
        check_target_policy(
            &anc_info.class_name,
            &anc_info.title,
            anc_exe.as_deref(),
            &action,
            opts.allow_restricted_target,
        )?;
    }

    let child_hwnd = elem_native_hwnd(&elem);
    let child_hwnd_valid = !child_hwnd.is_null() && unsafe { IsWindow(child_hwnd) } != 0;

    // 3. Execute focusless action.
    let mechanism: String = match action.as_str() {
        "get_value" | "inspect" => "uia_inspect".to_string(),
        "invoke" | "click" => {
            if let Some(inv) = elem_get_pattern::<IUIAutomationInvokePattern>(
                &elem,
                UIA_INVOKE_PATTERN_ID,
                &IID_IUIAUTOMATION_INVOKE_PATTERN,
            ) {
                // SAFETY: inv is a live IUIAutomationInvokePattern; slot 3 matches Invoke().
                let hr = unsafe { ((*(*inv.as_ptr()).vtbl).invoke)(inv.as_void()) };
                if hr >= 0 {
                    "InvokePattern::Invoke".to_string()
                } else {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationInvokePattern::Invoke",
                        code: hr as u32,
                    });
                }
            } else if let Some(leg) = elem_get_pattern::<IUIAutomationLegacyIAccessiblePattern>(
                &elem,
                UIA_LEGACY_IACCESSIBLE_PATTERN_ID,
                &IID_IUIAUTOMATION_LEGACY_IACCESSIBLE_PATTERN,
            ) {
                // SAFETY: leg is live; slot 4 matches DoDefaultAction().
                let hr = unsafe { ((*(*leg.as_ptr()).vtbl).do_default_action)(leg.as_void()) };
                if hr >= 0 {
                    "LegacyIAccessiblePattern::DoDefaultAction".to_string()
                } else if child_hwnd_valid {
                    let _ = send_msg_timeout(child_hwnd, BM_CLICK, 0, 0)?;
                    "Win32::SendMessageTimeoutW(BM_CLICK)".to_string()
                } else {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationLegacyIAccessiblePattern::DoDefaultAction",
                        code: hr as u32,
                    });
                }
            } else if child_hwnd_valid {
                let _ = send_msg_timeout(child_hwnd, BM_CLICK, 0, 0)?;
                "Win32::SendMessageTimeoutW(BM_CLICK)".to_string()
            } else {
                return Err(ProbeError::InvalidArg(
                    "element does not support InvokePattern, LegacyIAccessiblePattern, or a native child HWND for BM_CLICK".into(),
                ));
            }
        }
        "set_value" => {
            let new_val = opts.value.as_deref().ok_or_else(|| {
                ProbeError::InvalidArg("set_value requires 'value' parameter".into())
            })?;
            if !elem_is_enabled(&elem) {
                return Err(ProbeError::InvalidArg(
                    "cannot set_value on a disabled element".into(),
                ));
            }
            if let Some(vp) = elem_get_pattern::<IUIAutomationValuePattern>(
                &elem,
                UIA_VALUE_PATTERN_ID,
                &IID_IUIAUTOMATION_VALUE_PATTERN,
            ) {
                if pattern_is_read_only(&vp) {
                    return Err(ProbeError::InvalidArg(
                        "cannot set_value on a read-only element".into(),
                    ));
                }
                let bstr = BstrGuard::from_str(new_val)?;
                // SAFETY: vp is live; slot 3 matches SetValue(BSTR); bstr remains valid across the call.
                let hr = unsafe { ((*(*vp.as_ptr()).vtbl).set_value)(vp.as_void(), bstr.as_raw()) };
                if hr >= 0 {
                    "ValuePattern::SetValue".to_string()
                } else if child_hwnd_valid {
                    let wide = to_wide_null(new_val);
                    let _ = send_msg_timeout(child_hwnd, WM_SETTEXT, 0, wide.as_ptr() as LPARAM)?;
                    "Win32::SendMessageTimeoutW(WM_SETTEXT)".to_string()
                } else {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationValuePattern::SetValue",
                        code: hr as u32,
                    });
                }
            } else if child_hwnd_valid {
                let wide = to_wide_null(new_val);
                let _ = send_msg_timeout(child_hwnd, WM_SETTEXT, 0, wide.as_ptr() as LPARAM)?;
                "Win32::SendMessageTimeoutW(WM_SETTEXT)".to_string()
            } else if let Some(leg) = elem_get_pattern::<IUIAutomationLegacyIAccessiblePattern>(
                &elem,
                UIA_LEGACY_IACCESSIBLE_PATTERN_ID,
                &IID_IUIAUTOMATION_LEGACY_IACCESSIBLE_PATTERN,
            ) {
                let wide = to_wide_null(new_val);
                // SAFETY: leg is live; slot 5 matches SetValue(LPCWSTR); wide is NUL-terminated.
                let hr = unsafe { ((*(*leg.as_ptr()).vtbl).set_value)(leg.as_void(), wide.as_ptr()) };
                if hr >= 0 {
                    "LegacyIAccessiblePattern::SetValue".to_string()
                } else {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationLegacyIAccessiblePattern::SetValue",
                        code: hr as u32,
                    });
                }
            } else {
                return Err(ProbeError::InvalidArg(
                    "element does not support ValuePattern, WM_SETTEXT child HWND, or LegacyIAccessiblePattern::SetValue".into(),
                ));
            }
        }
        "toggle" => {
            if let Some(tp) = elem_get_pattern::<IUIAutomationTogglePattern>(
                &elem,
                UIA_TOGGLE_PATTERN_ID,
                &IID_IUIAUTOMATION_TOGGLE_PATTERN,
            ) {
                // SAFETY: tp is live; slot 3 matches Toggle().
                let hr = unsafe { ((*(*tp.as_ptr()).vtbl).toggle)(tp.as_void()) };
                if hr >= 0 {
                    "TogglePattern::Toggle".to_string()
                } else {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationTogglePattern::Toggle",
                        code: hr as u32,
                    });
                }
            } else if child_hwnd_valid {
                let _ = send_msg_timeout(child_hwnd, BM_CLICK, 0, 0)?;
                "Win32::SendMessageTimeoutW(BM_CLICK)".to_string()
            } else {
                return Err(ProbeError::InvalidArg(
                    "element does not support TogglePattern or native child HWND".into(),
                ));
            }
        }
        "select" => {
            let sp = elem_get_pattern::<IUIAutomationSelectionItemPattern>(
                &elem,
                UIA_SELECTION_ITEM_PATTERN_ID,
                &IID_IUIAUTOMATION_SELECTION_ITEM_PATTERN,
            )
            .ok_or_else(|| {
                ProbeError::InvalidArg("element does not support SelectionItemPattern".into())
            })?;
            // SAFETY: sp is live; slot 3 matches Select().
            let hr = unsafe { ((*(*sp.as_ptr()).vtbl).select)(sp.as_void()) };
            if hr < 0 {
                return Err(ProbeError::Win32 {
                    api: "IUIAutomationSelectionItemPattern::Select",
                    code: hr as u32,
                });
            }
            "SelectionItemPattern::Select".to_string()
        }
        "expand" | "collapse" => {
            let ep = elem_get_pattern::<IUIAutomationExpandCollapsePattern>(
                &elem,
                UIA_EXPAND_COLLAPSE_PATTERN_ID,
                &IID_IUIAUTOMATION_EXPAND_COLLAPSE_PATTERN,
            )
            .ok_or_else(|| {
                ProbeError::InvalidArg("element does not support ExpandCollapsePattern".into())
            })?;
            // SAFETY: ep is live; slots 3/4 match Expand()/Collapse().
            let hr = unsafe {
                let vtbl = (*ep.as_ptr()).vtbl;
                if action == "expand" {
                    ((*vtbl).expand)(ep.as_void())
                } else {
                    ((*vtbl).collapse)(ep.as_void())
                }
            };
            if hr < 0 {
                return Err(ProbeError::Win32 {
                    api: if action == "expand" {
                        "IUIAutomationExpandCollapsePattern::Expand"
                    } else {
                        "IUIAutomationExpandCollapsePattern::Collapse"
                    },
                    code: hr as u32,
                });
            }
            if action == "expand" {
                "ExpandCollapsePattern::Expand".to_string()
            } else {
                "ExpandCollapsePattern::Collapse".to_string()
            }
        }
        "post_key" => {
            let vk = opts.vk_code.ok_or_else(|| {
                ProbeError::InvalidArg("post_key requires 'vk_code' parameter".into())
            })?;
            let target_hwnd = if child_hwnd_valid {
                child_hwnd
            } else {
                root_hwnd
            };
            // Isolated WM_KEYDOWN + WM_KEYUP posted directly to target HWND without changing foreground focus.
            // SAFETY: target_hwnd is a validated live window handle.
            let ok_down = unsafe { PostMessageW(target_hwnd, WM_KEYDOWN, usize::from(vk), 0) };
            let ok_up = unsafe {
                PostMessageW(
                    target_hwnd,
                    WM_KEYUP,
                    usize::from(vk),
                    0xC000_0001u32 as isize,
                )
            };
            if ok_down == 0 || ok_up == 0 {
                return Err(ProbeError::Win32 {
                    api: "PostMessageW(WM_KEYDOWN/WM_KEYUP)",
                    code: unsafe { GetLastError() },
                });
            }
            format!(
                "Win32::PostMessageW(vk=0x{vk:02x}, hwnd=0x{:x})",
                target_hwnd as usize
            )
        }
        _ => unreachable!(),
    };

    // 4. Read back live post-action element state.
    let ct = elem_control_type(&elem);
    let value = pattern_get_value(&elem, 4096).or_else(|| pattern_get_legacy_value(&elem, 4096));
    let toggle_state = pattern_get_toggle_state(&elem);
    let expand_collapse_state = pattern_get_expand_collapse_state(&elem);
    let is_selected = pattern_get_is_selected(&elem);

    Ok(UiActReport {
        untrusted_screen_data: true,
        action,
        ok: true,
        mechanism,
        root_hwnd_hex: win_info.hwnd_hex,
        element_ref: resolved_ref,
        role: control_type_to_role(ct).to_string(),
        name: elem_name(&elem),
        automation_id: elem_automation_id(&elem),
        class_name: elem_class_name(&elem),
        enabled: elem_is_enabled(&elem),
        offscreen: elem_is_offscreen(&elem),
        rect: elem_bounding_rect(&elem),
        native_hwnd_hex: if child_hwnd_valid {
            Some(format!("0x{:x}", child_hwnd as usize))
        } else {
            None
        },
        value,
        toggle_state,
        expand_collapse_state,
        is_selected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn uia_vtable_slot_offsets_match_windows_sdk() {
        let ptr_sz = size_of::<usize>();

        // IUnknownVtbl (slots 0..2)
        assert_eq!(offset_of!(IUnknownVtbl, query_interface), 0 * ptr_sz);
        assert_eq!(offset_of!(IUnknownVtbl, add_ref), 1 * ptr_sz);
        assert_eq!(offset_of!(IUnknownVtbl, release), 2 * ptr_sz);

        // IUIAutomationVtbl
        assert_eq!(offset_of!(IUIAutomationVtbl, get_root_element), 5 * ptr_sz);
        assert_eq!(offset_of!(IUIAutomationVtbl, element_from_handle), 6 * ptr_sz);
        assert_eq!(
            offset_of!(IUIAutomationVtbl, get_control_view_walker),
            14 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationVtbl, get_raw_view_walker),
            16 * ptr_sz
        );

        // IUIAutomationTreeWalkerVtbl
        assert_eq!(
            offset_of!(IUIAutomationTreeWalkerVtbl, get_parent_element),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationTreeWalkerVtbl, get_first_child_element),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationTreeWalkerVtbl, get_next_sibling_element),
            6 * ptr_sz
        );

        // IUIAutomationElementVtbl
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_pattern_as),
            14 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_process_id),
            20 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_control_type),
            21 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_name),
            23 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_is_enabled),
            28 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_automation_id),
            29 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_class_name),
            30 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_native_window_handle),
            36 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_is_offscreen),
            38 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_bounding_rectangle),
            43 * ptr_sz
        );

        // Pattern vtables
        assert_eq!(offset_of!(IUIAutomationInvokePatternVtbl, invoke), 3 * ptr_sz);
        assert_eq!(offset_of!(IUIAutomationValuePatternVtbl, set_value), 3 * ptr_sz);
        assert_eq!(
            offset_of!(IUIAutomationValuePatternVtbl, get_current_value),
            4 * ptr_sz
        );
        assert_eq!(offset_of!(IUIAutomationTogglePatternVtbl, toggle), 3 * ptr_sz);
        assert_eq!(
            offset_of!(IUIAutomationTogglePatternVtbl, get_current_toggle_state),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationSelectionItemPatternVtbl, select),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationSelectionItemPatternVtbl, get_current_is_selected),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationExpandCollapsePatternVtbl, expand),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationExpandCollapsePatternVtbl, collapse),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationExpandCollapsePatternVtbl,
                get_current_expand_collapse_state
            ),
            5 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationLegacyIAccessiblePatternVtbl, do_default_action),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationLegacyIAccessiblePatternVtbl, set_value),
            5 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationLegacyIAccessiblePatternVtbl, get_current_value),
            8 * ptr_sz
        );
    }

    #[test]
    fn guid_encoding_matches_com_layout() {
        assert_eq!(CLSID_CUIAUTOMATION8.data1, 0xE22A_D333);
        assert_eq!(CLSID_CUIAUTOMATION8.data2, 0xB25F);
        assert_eq!(CLSID_CUIAUTOMATION8.data3, 0x460C);
        assert_eq!(
            CLSID_CUIAUTOMATION8.data4,
            [0x83, 0xD0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xC9]
        );
        assert_eq!(IID_IUIAUTOMATION.data1, 0x30CB_E57D);
        assert_eq!(IID_IUIAUTOMATION.data2, 0xD9D0);
        assert_eq!(IID_IUIAUTOMATION.data3, 0x452A);
    }

    #[test]
    fn parse_element_ref_valid_and_invalid() {
        assert_eq!(parse_element_ref("@s1:e3").unwrap(), (1, 3));
        assert_eq!(parse_element_ref("s42:e100").unwrap(), (42, 100));
        assert!(parse_element_ref("@s0:e1").is_err());
        assert!(parse_element_ref("@s1:e0").is_err());
        assert!(parse_element_ref("bad").is_err());
        assert!(parse_element_ref("@x1:e2").is_err());
    }

    #[test]
    fn snapshot_ring_evicts_oldest_above_capacity() {
        let mut ring = SnapshotRing::default();
        for i in 1..=(MAX_SNAPSHOTS as u64 + 4) {
            let sid = ring.insert(false, Vec::new());
            assert_eq!(sid, i);
        }
        assert_eq!(ring.snapshots.len(), MAX_SNAPSHOTS);
        assert_eq!(ring.snapshots.front().unwrap().snap_id, 5);
        assert_eq!(
            ring.snapshots.back().unwrap().snap_id,
            MAX_SNAPSHOTS as u64 + 4
        );
    }

    #[test]
    fn policy_guardrail_blocks_terminals_ides_and_browsers() {
        // Blocked terminal classes
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "invoke", false).is_err());
        assert!(check_target_policy("ConsoleWindowClass", "cmd", Some("conhost.exe"), "post_key", false).is_err());
        assert!(check_target_policy("mintty", "bash", Some("mintty.exe"), "set_value", false).is_err());

        // Blocked IDE & browser windows
        assert!(check_target_policy("Chrome_WidgetWin_1", "agy-probe - Visual Studio Code", Some("Code.exe"), "invoke", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Antigravity Workspace", Some("Antigravity.exe"), "click", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Cursor", Some("Cursor.exe"), "set_value", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "New Tab - Google Chrome", Some("chrome.exe"), "invoke", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Microsoft Edge", Some("msedge.exe"), "invoke", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Brave", Some("brave.exe"), "toggle", false).is_err());
        assert!(check_target_policy("MozillaWindowClass", "Mozilla Firefox", Some("firefox.exe"), "invoke", false).is_err());

        // Read-only inspect/get_value is always allowed even on restricted windows
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "get_value", false).is_ok());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Antigravity", Some("Antigravity.exe"), "inspect", false).is_ok());

        // Explicit override allows mutating action
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "invoke", true).is_ok());

        // Normal target apps are allowed
        assert!(check_target_policy("AgyProbeUiFixture", "Fixture Window", Some("agy-probe.exe"), "invoke", false).is_ok());
    }

    #[test]
    fn bstr_guard_roundtrip_and_empty() {
        let g = BstrGuard::from_str("hello café 日本語").expect("alloc bstr");
        assert_eq!(g.to_string_lossy(), "hello café 日本語");
        let empty = BstrGuard::from_str("").expect("alloc empty bstr");
        assert!(!empty.as_raw().is_null());
        assert_eq!(empty.to_string_lossy(), "");
    }
}
