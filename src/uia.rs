#![allow(non_camel_case_types, non_snake_case)]

use std::collections::{HashSet, VecDeque};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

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
/// `IID_IUIAutomationCondition`: `{352FFBA8-0973-437C-A61F-F64CAFD81DF9}`
pub const IID_IUIAUTOMATION_CONDITION: GUID =
    GUID::from_u128(0x352FFBA8_0973_437C_A61F_F64CAFD81DF9);
/// `IID_IUIAutomationCacheRequest`: `{B32A92B5-BC25-4078-9C08-D7EE95C48E03}`
pub const IID_IUIAUTOMATION_CACHE_REQUEST: GUID =
    GUID::from_u128(0xB32A92B5_BC25_4078_9C08_D7EE95C48E03);

/// `IID_IUIAutomationInvokePattern`: `{FB377FBE-8EA6-46D5-9C73-6499642D3059}`
pub const IID_IUIAUTOMATION_INVOKE_PATTERN: GUID =
    GUID::from_u128(0xFB377FBE_8EA6_46D5_9C73_6499642D3059);
/// `IID_IUIAutomationValuePattern`: `{A94CD8B1-0844-4CD6-9D2D-640537AB39E9}`
pub const IID_IUIAUTOMATION_VALUE_PATTERN: GUID =
    GUID::from_u128(0xA94CD8B1_0844_4CD6_9D2D_640537AB39E9);
/// `IID_IUIAutomationRangeValuePattern`: `{59213F4F-7346-49E5-B120-80555987A148}`
/// Verified against llvm-mingw `include/uiautomationclient.idl` (`{838A34A8-...}` is server-side `IRangeValueProvider`).
pub const IID_IUIAUTOMATION_RANGE_VALUE_PATTERN: GUID =
    GUID::from_u128(0x59213F4F_7346_49E5_B120_80555987A148);
/// `IID_IUIAutomationScrollPattern`: `{88F4D42A-E881-459D-A77C-73BBBB7E02DC}`
pub const IID_IUIAUTOMATION_SCROLL_PATTERN: GUID =
    GUID::from_u128(0x88F4D42A_E881_459D_A77C_73BBBB7E02DC);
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
pub const UIA_RANGE_VALUE_PATTERN_ID: i32 = 10003;
pub const UIA_SCROLL_PATTERN_ID: i32 = 10004;
pub const UIA_EXPAND_COLLAPSE_PATTERN_ID: i32 = 10005;
pub const UIA_SELECTION_ITEM_PATTERN_ID: i32 = 10010;
pub const UIA_TOGGLE_PATTERN_ID: i32 = 10015;
pub const UIA_LEGACY_IACCESSIBLE_PATTERN_ID: i32 = 10018;

// Property IDs (verified against llvm-mingw `include/uiautomationclient.h`)
pub const UIA_BOUNDING_RECTANGLE_PROPERTY_ID: i32 = 30001;
pub const UIA_PROCESS_ID_PROPERTY_ID: i32 = 30002;
pub const UIA_CONTROL_TYPE_PROPERTY_ID: i32 = 30003;
pub const UIA_NAME_PROPERTY_ID: i32 = 30005;
pub const UIA_IS_ENABLED_PROPERTY_ID: i32 = 30010;
pub const UIA_AUTOMATION_ID_PROPERTY_ID: i32 = 30011;
pub const UIA_CLASS_NAME_PROPERTY_ID: i32 = 30012;
pub const UIA_NATIVE_WINDOW_HANDLE_PROPERTY_ID: i32 = 30020;
pub const UIA_IS_OFFSCREEN_PROPERTY_ID: i32 = 30022;
pub const UIA_VALUE_VALUE_PROPERTY_ID: i32 = 30045;
pub const UIA_VALUE_IS_READ_ONLY_PROPERTY_ID: i32 = 30046;
pub const UIA_RANGE_VALUE_VALUE_PROPERTY_ID: i32 = 30047;
pub const UIA_RANGE_VALUE_IS_READ_ONLY_PROPERTY_ID: i32 = 30048;
pub const UIA_RANGE_VALUE_MINIMUM_PROPERTY_ID: i32 = 30049;
pub const UIA_RANGE_VALUE_MAXIMUM_PROPERTY_ID: i32 = 30050;
pub const UIA_TOGGLE_TOGGLE_STATE_PROPERTY_ID: i32 = 30086;

// TreeScope, AutomationElementMode & ScrollAmount enums (verified against `uiautomationclient.h` / `uiautomationcore.h`)
pub const TREE_SCOPE_ELEMENT: i32 = 0x1;
pub const TREE_SCOPE_CHILDREN: i32 = 0x2;
pub const TREE_SCOPE_DESCENDANTS: i32 = 0x4;
pub const TREE_SCOPE_SUBTREE: i32 = 0x7;

pub const AUTOMATION_ELEMENT_MODE_NONE: i32 = 0x0;
pub const AUTOMATION_ELEMENT_MODE_FULL: i32 = 0x1;

pub const SCROLL_AMOUNT_LARGE_DECREMENT: i32 = 0;
pub const SCROLL_AMOUNT_SMALL_DECREMENT: i32 = 1;
pub const SCROLL_AMOUNT_NO_AMOUNT: i32 = 2;
pub const SCROLL_AMOUNT_LARGE_INCREMENT: i32 = 3;
pub const SCROLL_AMOUNT_SMALL_INCREMENT: i32 = 4;

/// Sentinel percentage passed to `IUIAutomationScrollPattern::SetScrollPercent` to leave an axis unchanged.
pub const UIA_SCROLL_PATTERN_NO_SCROLL: f64 = -1.0;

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
struct IUIAutomationCondition {
    vtbl: *const IUnknownVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationCacheRequestVtbl {
    base: IUnknownVtbl,                                                                      // 0..2
    add_property: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,                    // 3
    add_pattern: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,                     // 4
    clone: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut IUIAutomationCacheRequest,
    ) -> HRESULT,                                                                            // 5
    get_tree_scope: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,             // 6
    put_tree_scope: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,                  // 7
    get_tree_filter: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut IUIAutomationCondition,
    ) -> HRESULT,                                                                            // 8
    put_tree_filter: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationCondition,
    ) -> HRESULT,                                                                            // 9
    get_automation_element_mode: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 10
    put_automation_element_mode: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,     // 11
}

#[repr(C)]
struct IUIAutomationCacheRequest {
    vtbl: *const IUIAutomationCacheRequestVtbl,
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
    element_from_handle_build_cache: unsafe extern "system" fn(
        *mut c_void,
        HWND,
        *mut IUIAutomationCacheRequest,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT,                                                                              // 10
    _element_from_point_build_cache: usize,                                                    // 11
    _get_focused_element_build_cache: usize,                                                   // 12
    _create_tree_walker: usize,                                                                // 13
    get_control_view_walker:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationTreeWalker) -> HRESULT,  // 14
    _get_content_view_walker: usize,                                                           // 15
    get_raw_view_walker:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationTreeWalker) -> HRESULT,  // 16
    get_raw_view_condition:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationCondition) -> HRESULT,   // 17
    get_control_view_condition:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationCondition) -> HRESULT,   // 18
    _get_content_view_condition: usize,                                                        // 19
    create_cache_request:
        unsafe extern "system" fn(*mut c_void, *mut *mut IUIAutomationCacheRequest) -> HRESULT, // 20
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
    _get_previous_sibling_element: usize, // 7
    _normalize_element: usize, // 8
    get_parent_element_build_cache: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationElement,
        *mut IUIAutomationCacheRequest,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 9
    get_first_child_element_build_cache: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationElement,
        *mut IUIAutomationCacheRequest,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 10
    _get_last_child_element_build_cache: usize, // 11
    get_next_sibling_element_build_cache: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationElement,
        *mut IUIAutomationCacheRequest,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 12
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
    build_updated_cache: unsafe extern "system" fn(
        *mut c_void,
        *mut IUIAutomationCacheRequest,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT, // 9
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
    get_cached_pattern_as: unsafe extern "system" fn(
        *mut c_void,
        i32,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT, // 15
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
    _get_current_labeled_by: usize,     // 44
    _get_current_aria_role: usize,      // 45
    _get_current_aria_properties: usize, // 46
    _get_current_is_data_valid_for_form: usize, // 47
    _get_current_controller_for: usize, // 48
    _get_current_described_by: usize,   // 49
    _get_current_flows_to: usize,       // 50
    _get_current_provider_description: usize, // 51
    // Cached property getters (verified against llvm-mingw `include/uiautomationclient.h`: slots 52..75)
    get_cached_process_id: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 52
    get_cached_control_type: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 53
    _get_cached_localized_control_type: usize, // 54
    get_cached_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 55
    _get_cached_accelerator_key: usize, // 56
    _get_cached_access_key: usize,      // 57
    _get_cached_has_keyboard_focus: usize, // 58
    _get_cached_is_keyboard_focusable: usize, // 59
    get_cached_is_enabled: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 60
    get_cached_automation_id: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 61
    get_cached_class_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 62
    _get_cached_help_text: usize,       // 63
    _get_cached_culture: usize,         // 64
    _get_cached_is_control_element: usize, // 65
    _get_cached_is_content_element: usize, // 66
    _get_cached_is_password: usize,     // 67
    get_cached_native_window_handle:
        unsafe extern "system" fn(*mut c_void, *mut HWND) -> HRESULT, // 68
    _get_cached_item_type: usize,       // 69
    get_cached_is_offscreen: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 70
    _get_cached_orientation: usize,     // 71
    _get_cached_framework_id: usize,    // 72
    _get_cached_is_required_for_form: usize, // 73
    _get_cached_item_status: usize,     // 74
    get_cached_bounding_rectangle:
        unsafe extern "system" fn(*mut c_void, *mut RECT) -> HRESULT, // 75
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
    get_cached_value: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT, // 6
    get_cached_is_read_only: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 7
}

#[repr(C)]
struct IUIAutomationValuePattern {
    vtbl: *const IUIAutomationValuePatternVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationRangeValuePatternVtbl {
    base: IUnknownVtbl,                                                           // 0..2
    set_value: unsafe extern "system" fn(*mut c_void, f64) -> HRESULT,            // 3
    get_current_value: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 4
    get_current_is_read_only: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 5
    get_current_maximum: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 6
    get_current_minimum: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 7
    get_current_large_change: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 8
    get_current_small_change: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 9
    get_cached_value: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 10
    get_cached_is_read_only: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT, // 11
    get_cached_maximum: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 12
    get_cached_minimum: unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT, // 13
}

#[repr(C)]
struct IUIAutomationRangeValuePattern {
    vtbl: *const IUIAutomationRangeValuePatternVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationScrollPatternVtbl {
    base: IUnknownVtbl,                                                           // 0..2
    scroll: unsafe extern "system" fn(*mut c_void, i32, i32) -> HRESULT,          // 3
    set_scroll_percent: unsafe extern "system" fn(*mut c_void, f64, f64) -> HRESULT, // 4
    get_current_horizontal_scroll_percent:
        unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT,              // 5
    get_current_vertical_scroll_percent:
        unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT,              // 6
    get_current_horizontal_view_size:
        unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT,              // 7
    get_current_vertical_view_size:
        unsafe extern "system" fn(*mut c_void, *mut f64) -> HRESULT,              // 8
    get_current_horizontally_scrollable:
        unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,             // 9
    get_current_vertically_scrollable:
        unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,             // 10
}

#[repr(C)]
struct IUIAutomationScrollPattern {
    vtbl: *const IUIAutomationScrollPatternVtbl,
}

#[repr(C)]
#[allow(dead_code)]
struct IUIAutomationTogglePatternVtbl {
    base: IUnknownVtbl,                                                           // 0..2
    toggle: unsafe extern "system" fn(*mut c_void) -> HRESULT,                    // 3
    get_current_toggle_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 4
    get_cached_toggle_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 5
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

// Compile-time ABI verification of every COM vtable slot against Windows SDK `UIAutomationClient.h`.
const _: () = {
    use std::mem::{offset_of, size_of};
    const P: usize = size_of::<usize>();

    assert!(offset_of!(IUIAutomationVtbl, element_from_handle_build_cache) == 10 * P);
    assert!(offset_of!(IUIAutomationVtbl, get_raw_view_condition) == 17 * P);
    assert!(offset_of!(IUIAutomationVtbl, get_control_view_condition) == 18 * P);
    assert!(offset_of!(IUIAutomationVtbl, create_cache_request) == 20 * P);

    assert!(offset_of!(IUIAutomationCacheRequestVtbl, add_property) == 3 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, add_pattern) == 4 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, clone) == 5 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, get_tree_scope) == 6 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, put_tree_scope) == 7 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, get_tree_filter) == 8 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, put_tree_filter) == 9 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, get_automation_element_mode) == 10 * P);
    assert!(offset_of!(IUIAutomationCacheRequestVtbl, put_automation_element_mode) == 11 * P);

    assert!(offset_of!(IUIAutomationTreeWalkerVtbl, get_parent_element_build_cache) == 9 * P);
    assert!(offset_of!(IUIAutomationTreeWalkerVtbl, get_first_child_element_build_cache) == 10 * P);
    assert!(offset_of!(IUIAutomationTreeWalkerVtbl, get_next_sibling_element_build_cache) == 12 * P);

    assert!(offset_of!(IUIAutomationElementVtbl, build_updated_cache) == 9 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_pattern_as) == 15 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_process_id) == 52 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_control_type) == 53 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_name) == 55 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_is_enabled) == 60 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_automation_id) == 61 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_class_name) == 62 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_native_window_handle) == 68 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_is_offscreen) == 70 * P);
    assert!(offset_of!(IUIAutomationElementVtbl, get_cached_bounding_rectangle) == 75 * P);

    assert!(offset_of!(IUIAutomationValuePatternVtbl, get_cached_value) == 6 * P);
    assert!(offset_of!(IUIAutomationValuePatternVtbl, get_cached_is_read_only) == 7 * P);
    assert!(offset_of!(IUIAutomationTogglePatternVtbl, get_cached_toggle_state) == 5 * P);

    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, set_value) == 3 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_value) == 4 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_is_read_only) == 5 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_maximum) == 6 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_minimum) == 7 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_value) == 10 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_is_read_only) == 11 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_maximum) == 12 * P);
    assert!(offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_minimum) == 13 * P);

    assert!(offset_of!(IUIAutomationScrollPatternVtbl, scroll) == 3 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, set_scroll_percent) == 4 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, get_current_horizontal_scroll_percent) == 5 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, get_current_vertical_scroll_percent) == 6 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, get_current_horizontal_view_size) == 7 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, get_current_vertical_view_size) == 8 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, get_current_horizontally_scrollable) == 9 * P);
    assert!(offset_of!(IUIAutomationScrollPatternVtbl, get_current_vertically_scrollable) == 10 * P);
};

/// Marker trait for `#[repr(C)]` COM interfaces whose first field is a vtable pointer starting with `IUnknownVtbl`.
unsafe trait ComInterface {}
unsafe impl ComInterface for IUIAutomation {}
unsafe impl ComInterface for IUIAutomationCondition {}
unsafe impl ComInterface for IUIAutomationCacheRequest {}
unsafe impl ComInterface for IUIAutomationTreeWalker {}
unsafe impl ComInterface for IUIAutomationElement {}
unsafe impl ComInterface for IUIAutomationInvokePattern {}
unsafe impl ComInterface for IUIAutomationValuePattern {}
unsafe impl ComInterface for IUIAutomationRangeValuePattern {}
unsafe impl ComInterface for IUIAutomationScrollPattern {}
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

    fn view_condition(&self, raw_view: bool) -> Result<ComPtr<IUIAutomationCondition>> {
        let mut out: *mut IUIAutomationCondition = ptr::null_mut();
        // SAFETY: auto is a live IUIAutomation COM object; slots 17/18 match get_RawViewCondition/get_ControlViewCondition.
        let hr = unsafe {
            let vtbl = (*self.auto.as_ptr()).vtbl;
            if raw_view {
                ((*vtbl).get_raw_view_condition)(self.auto.as_void(), &mut out)
            } else {
                ((*vtbl).get_control_view_condition)(self.auto.as_void(), &mut out)
            }
        };
        if hr < 0 || out.is_null() {
            return Err(ProbeError::Win32 {
                api: if raw_view {
                    "IUIAutomation::get_RawViewCondition"
                } else {
                    "IUIAutomation::get_ControlViewCondition"
                },
                code: hr as u32,
            });
        }
        ComPtr::from_raw(out).ok_or(ProbeError::Win32 {
            api: "IUIAutomation::get_ViewCondition",
            code: 0x8000_4003,
        })
    }

    fn create_cache_request(&self) -> Result<ComPtr<IUIAutomationCacheRequest>> {
        let mut out: *mut IUIAutomationCacheRequest = ptr::null_mut();
        // SAFETY: auto is live; slot 20 matches CreateCacheRequest.
        let hr = unsafe {
            let vtbl = (*self.auto.as_ptr()).vtbl;
            ((*vtbl).create_cache_request)(self.auto.as_void(), &mut out)
        };
        if hr < 0 || out.is_null() {
            return Err(ProbeError::Win32 {
                api: "IUIAutomation::CreateCacheRequest",
                code: hr as u32,
            });
        }
        ComPtr::from_raw(out).ok_or(ProbeError::Win32 {
            api: "IUIAutomation::CreateCacheRequest",
            code: 0x8000_4003,
        })
    }

    fn build_cache_request(
        &self,
        raw_view: bool,
        include_patterns: bool,
    ) -> Result<ComPtr<IUIAutomationCacheRequest>> {
        let req = self.create_cache_request()?;
        let core_props = [
            UIA_CONTROL_TYPE_PROPERTY_ID,
            UIA_NAME_PROPERTY_ID,
            UIA_IS_ENABLED_PROPERTY_ID,
            UIA_AUTOMATION_ID_PROPERTY_ID,
            UIA_CLASS_NAME_PROPERTY_ID,
            UIA_NATIVE_WINDOW_HANDLE_PROPERTY_ID,
            UIA_IS_OFFSCREEN_PROPERTY_ID,
            UIA_BOUNDING_RECTANGLE_PROPERTY_ID,
        ];
        // SAFETY: req is a live IUIAutomationCacheRequest; slots 3/4/7/9/11 verified against uiautomationclient.h.
        unsafe {
            let vtbl = (*req.as_ptr()).vtbl;
            for prop_id in core_props {
                let hr = ((*vtbl).add_property)(req.as_void(), prop_id);
                if hr < 0 {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationCacheRequest::AddProperty",
                        code: hr as u32,
                    });
                }
            }
            if include_patterns {
                let pattern_ids = [
                    UIA_VALUE_PATTERN_ID,
                    UIA_TOGGLE_PATTERN_ID,
                    UIA_RANGE_VALUE_PATTERN_ID,
                ];
                for pat_id in pattern_ids {
                    let hr = ((*vtbl).add_pattern)(req.as_void(), pat_id);
                    if hr < 0 {
                        return Err(ProbeError::Win32 {
                            api: "IUIAutomationCacheRequest::AddPattern",
                            code: hr as u32,
                        });
                    }
                }
                let pattern_props = [
                    UIA_VALUE_VALUE_PROPERTY_ID,
                    UIA_TOGGLE_TOGGLE_STATE_PROPERTY_ID,
                    UIA_RANGE_VALUE_VALUE_PROPERTY_ID,
                ];
                for prop_id in pattern_props {
                    let hr = ((*vtbl).add_property)(req.as_void(), prop_id);
                    if hr < 0 {
                        return Err(ProbeError::Win32 {
                            api: "IUIAutomationCacheRequest::AddProperty(pattern)",
                            code: hr as u32,
                        });
                    }
                }
            }
            let hr_scope = ((*vtbl).put_tree_scope)(req.as_void(), TREE_SCOPE_ELEMENT);
            if hr_scope < 0 {
                return Err(ProbeError::Win32 {
                    api: "IUIAutomationCacheRequest::put_TreeScope",
                    code: hr_scope as u32,
                });
            }
            if let Ok(cond) = self.view_condition(raw_view) {
                let hr_filter = ((*vtbl).put_tree_filter)(req.as_void(), cond.as_ptr());
                if hr_filter < 0 {
                    return Err(ProbeError::Win32 {
                        api: "IUIAutomationCacheRequest::put_TreeFilter",
                        code: hr_filter as u32,
                    });
                }
            }
            let hr_mode =
                ((*vtbl).put_automation_element_mode)(req.as_void(), AUTOMATION_ELEMENT_MODE_FULL);
            if hr_mode < 0 {
                return Err(ProbeError::Win32 {
                    api: "IUIAutomationCacheRequest::put_AutomationElementMode",
                    code: hr_mode as u32,
                });
            }
        }
        Ok(req)
    }

    fn element_from_handle_build_cache(
        &self,
        hwnd: HWND,
        cache_req: &ComPtr<IUIAutomationCacheRequest>,
    ) -> Result<ComPtr<IUIAutomationElement>> {
        let mut out: *mut IUIAutomationElement = ptr::null_mut();
        // SAFETY: auto and cache_req are live COM objects; slot 10 matches ElementFromHandleBuildCache.
        let hr = unsafe {
            let vtbl = (*self.auto.as_ptr()).vtbl;
            ((*vtbl).element_from_handle_build_cache)(
                self.auto.as_void(),
                hwnd,
                cache_req.as_ptr(),
                &mut out,
            )
        };
        if hr < 0 || out.is_null() {
            return Err(ProbeError::Win32 {
                api: "IUIAutomation::ElementFromHandleBuildCache",
                code: hr as u32,
            });
        }
        ComPtr::from_raw(out).ok_or_else(|| {
            ProbeError::NotFound(format!(
                "UIA cached element not found for HWND 0x{:x}",
                hwnd as usize
            ))
        })
    }
}

fn elem_build_updated_cache(
    elem: &ComPtr<IUIAutomationElement>,
    cache_req: &ComPtr<IUIAutomationCacheRequest>,
) -> Result<ComPtr<IUIAutomationElement>> {
    let mut out: *mut IUIAutomationElement = ptr::null_mut();
    // SAFETY: elem and cache_req are live COM interfaces; slot 9 matches BuildUpdatedCache.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).build_updated_cache)(elem.as_void(), cache_req.as_ptr(), &mut out)
    };
    if hr < 0 || out.is_null() {
        return Err(ProbeError::Win32 {
            api: "IUIAutomationElement::BuildUpdatedCache",
            code: hr as u32,
        });
    }
    ComPtr::from_raw(out).ok_or(ProbeError::Win32 {
        api: "IUIAutomationElement::BuildUpdatedCache",
        code: 0x8000_4003,
    })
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

fn walker_first_child_cached(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
    cache_req: &ComPtr<IUIAutomationCacheRequest>,
) -> std::result::Result<Option<ComPtr<IUIAutomationElement>>, HRESULT> {
    let mut out: *mut IUIAutomationElement = ptr::null_mut();
    // SAFETY: walker, elem, and cache_req are live COM interfaces; slot 10 matches GetFirstChildElementBuildCache.
    let hr = unsafe {
        let vtbl = (*walker.as_ptr()).vtbl;
        ((*vtbl).get_first_child_element_build_cache)(
            walker.as_void(),
            elem.as_ptr(),
            cache_req.as_ptr(),
            &mut out,
        )
    };
    if hr < 0 {
        Err(hr)
    } else {
        Ok(ComPtr::from_raw(out))
    }
}

fn walker_next_sibling_cached(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
    cache_req: &ComPtr<IUIAutomationCacheRequest>,
) -> std::result::Result<Option<ComPtr<IUIAutomationElement>>, HRESULT> {
    let mut out: *mut IUIAutomationElement = ptr::null_mut();
    // SAFETY: walker, elem, and cache_req are live COM interfaces; slot 12 matches GetNextSiblingElementBuildCache.
    let hr = unsafe {
        let vtbl = (*walker.as_ptr()).vtbl;
        ((*vtbl).get_next_sibling_element_build_cache)(
            walker.as_void(),
            elem.as_ptr(),
            cache_req.as_ptr(),
            &mut out,
        )
    };
    if hr < 0 {
        Err(hr)
    } else {
        Ok(ComPtr::from_raw(out))
    }
}

/// Navigates to the first child using `BuildCache` when `cache_req` is present, falling back to
/// uncached `GetFirstChildElement` strictly on error HRESULT (`hr < 0`), returning `(elem, is_cached)`.
fn walker_first_child_best(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
    cache_req: Option<&ComPtr<IUIAutomationCacheRequest>>,
) -> Option<(ComPtr<IUIAutomationElement>, bool)> {
    if let Some(req) = cache_req {
        match walker_first_child_cached(walker, elem, req) {
            Ok(opt) => return opt.map(|c| (c, true)),
            Err(_) => {}
        }
    }
    walker_first_child(walker, elem).map(|c| (c, false))
}

/// Navigates to the next sibling using `BuildCache` when `cache_req` is present, falling back to
/// uncached `GetNextSiblingElement` strictly on error HRESULT (`hr < 0`), returning `(elem, is_cached)`.
fn walker_next_sibling_best(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    elem: &ComPtr<IUIAutomationElement>,
    cache_req: Option<&ComPtr<IUIAutomationCacheRequest>>,
) -> Option<(ComPtr<IUIAutomationElement>, bool)> {
    if let Some(req) = cache_req {
        match walker_next_sibling_cached(walker, elem, req) {
            Ok(opt) => return opt.map(|c| (c, true)),
            Err(_) => {}
        }
    }
    walker_next_sibling(walker, elem).map(|c| (c, false))
}

fn elem_control_type_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> i32 {
    if use_cache {
        let mut ct: i32 = 0;
        // SAFETY: elem is live; slot 53 matches get_CachedControlType.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_control_type)(elem.as_void(), &mut ct)
        };
        if hr >= 0 && ct != 0 {
            return ct;
        }
    }
    elem_control_type(elem)
}

fn elem_name_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> String {
    if use_cache {
        let mut bstr: BSTR = ptr::null_mut();
        // SAFETY: elem is live; slot 55 matches get_CachedName and returns an owned BSTR on success.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_name)(elem.as_void(), &mut bstr)
        };
        let guard = BstrGuard::from_raw(bstr);
        if hr >= 0 {
            return guard.to_string_lossy();
        }
    }
    elem_name(elem)
}

fn elem_automation_id_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> String {
    if use_cache {
        let mut bstr: BSTR = ptr::null_mut();
        // SAFETY: elem is live; slot 61 matches get_CachedAutomationId.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_automation_id)(elem.as_void(), &mut bstr)
        };
        let guard = BstrGuard::from_raw(bstr);
        if hr >= 0 {
            return guard.to_string_lossy();
        }
    }
    elem_automation_id(elem)
}

fn elem_class_name_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> String {
    if use_cache {
        let mut bstr: BSTR = ptr::null_mut();
        // SAFETY: elem is live; slot 62 matches get_CachedClassName.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_class_name)(elem.as_void(), &mut bstr)
        };
        let guard = BstrGuard::from_raw(bstr);
        if hr >= 0 {
            return guard.to_string_lossy();
        }
    }
    elem_class_name(elem)
}

fn elem_is_enabled_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> bool {
    if use_cache {
        let mut val: BOOL = 0;
        // SAFETY: elem is live; slot 60 matches get_CachedIsEnabled.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_is_enabled)(elem.as_void(), &mut val)
        };
        if hr >= 0 {
            return val != 0;
        }
    }
    elem_is_enabled(elem)
}

fn elem_is_offscreen_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> bool {
    if use_cache {
        let mut val: BOOL = 0;
        // SAFETY: elem is live; slot 70 matches get_CachedIsOffscreen.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_is_offscreen)(elem.as_void(), &mut val)
        };
        if hr >= 0 {
            return val != 0;
        }
    }
    elem_is_offscreen(elem)
}

fn elem_native_hwnd_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> HWND {
    if use_cache {
        let mut hwnd: HWND = ptr::null_mut();
        // SAFETY: elem is live; slot 68 matches get_CachedNativeWindowHandle.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_native_window_handle)(elem.as_void(), &mut hwnd)
        };
        if hr >= 0 {
            return hwnd;
        }
    }
    elem_native_hwnd(elem)
}

fn elem_bounding_rect_ex(elem: &ComPtr<IUIAutomationElement>, use_cache: bool) -> [i32; 4] {
    if use_cache {
        let mut rc = RECT::default();
        // SAFETY: elem is live; slot 75 matches get_CachedBoundingRectangle.
        let hr = unsafe {
            let vtbl = (*elem.as_ptr()).vtbl;
            ((*vtbl).get_cached_bounding_rectangle)(elem.as_void(), &mut rc)
        };
        if hr >= 0 {
            return [
                rc.left,
                rc.top,
                rc.right.saturating_sub(rc.left),
                rc.bottom.saturating_sub(rc.top),
            ];
        }
    }
    elem_bounding_rect(elem)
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

fn elem_get_cached_pattern<P: ComInterface>(
    elem: &ComPtr<IUIAutomationElement>,
    pattern_id: i32,
    iid: &GUID,
) -> std::result::Result<Option<ComPtr<P>>, HRESULT> {
    let mut out: *mut c_void = ptr::null_mut();
    // SAFETY: elem is live; slot 15 matches GetCachedPatternAs.
    let hr = unsafe {
        let vtbl = (*elem.as_ptr()).vtbl;
        ((*vtbl).get_cached_pattern_as)(elem.as_void(), pattern_id, iid, &mut out)
    };
    if hr < 0 {
        Err(hr)
    } else {
        Ok(ComPtr::from_raw(out as *mut P))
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

fn pattern_get_value_ex(
    elem: &ComPtr<IUIAutomationElement>,
    max_chars: usize,
    use_cache: bool,
) -> Option<String> {
    if use_cache {
        match elem_get_cached_pattern::<IUIAutomationValuePattern>(
            elem,
            UIA_VALUE_PATTERN_ID,
            &IID_IUIAUTOMATION_VALUE_PATTERN,
        ) {
            Ok(Some(vp)) => {
                let mut bstr: BSTR = ptr::null_mut();
                // SAFETY: vp is a live IUIAutomationValuePattern; slot 6 matches get_CachedValue.
                let hr = unsafe {
                    let vtbl = (*vp.as_ptr()).vtbl;
                    ((*vtbl).get_cached_value)(vp.as_void(), &mut bstr)
                };
                let guard = BstrGuard::from_raw(bstr);
                if hr >= 0 {
                    return Some(truncate_chars(&guard.to_string_lossy(), max_chars));
                }
            }
            Ok(None) => return None,
            Err(_) => {}
        }
    }
    pattern_get_value(elem, max_chars)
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

fn pattern_get_toggle_state_ex(
    elem: &ComPtr<IUIAutomationElement>,
    use_cache: bool,
) -> Option<String> {
    if use_cache {
        match elem_get_cached_pattern::<IUIAutomationTogglePattern>(
            elem,
            UIA_TOGGLE_PATTERN_ID,
            &IID_IUIAUTOMATION_TOGGLE_PATTERN,
        ) {
            Ok(Some(tp)) => {
                let mut state: i32 = -1;
                // SAFETY: tp is a live IUIAutomationTogglePattern; slot 5 matches get_CachedToggleState.
                let hr = unsafe {
                    let vtbl = (*tp.as_ptr()).vtbl;
                    ((*vtbl).get_cached_toggle_state)(tp.as_void(), &mut state)
                };
                if hr >= 0 {
                    return Some(toggle_state_name(state).to_string());
                }
            }
            Ok(None) => return None,
            Err(_) => {}
        }
    }
    pattern_get_toggle_state(elem)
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

fn pattern_get_range_value_ex(
    elem: &ComPtr<IUIAutomationElement>,
    use_cache: bool,
) -> Option<f64> {
    if use_cache {
        match elem_get_cached_pattern::<IUIAutomationRangeValuePattern>(
            elem,
            UIA_RANGE_VALUE_PATTERN_ID,
            &IID_IUIAUTOMATION_RANGE_VALUE_PATTERN,
        ) {
            Ok(Some(rp)) => {
                let mut val: f64 = 0.0;
                // SAFETY: rp is a live IUIAutomationRangeValuePattern; slot 10 matches get_CachedValue.
                let hr = unsafe {
                    let vtbl = (*rp.as_ptr()).vtbl;
                    ((*vtbl).get_cached_value)(rp.as_void(), &mut val)
                };
                if hr >= 0 && val.is_finite() {
                    return Some(val);
                }
            }
            Ok(None) => return None,
            Err(_) => {}
        }
    }
    pattern_get_range_state(elem).0
}

fn range_pattern_is_read_only(rp: &ComPtr<IUIAutomationRangeValuePattern>) -> bool {
    let mut ro: BOOL = 0;
    // SAFETY: rp is live; slot 5 matches get_CurrentIsReadOnly.
    let hr = unsafe {
        let vtbl = (*rp.as_ptr()).vtbl;
        ((*vtbl).get_current_is_read_only)(rp.as_void(), &mut ro)
    };
    hr >= 0 && ro != 0
}

fn range_pattern_bounds(rp: &ComPtr<IUIAutomationRangeValuePattern>) -> (Option<f64>, Option<f64>) {
    let mut min_v: f64 = 0.0;
    let mut max_v: f64 = 0.0;
    // SAFETY: rp is live; slots 7/6 match get_CurrentMinimum/get_CurrentMaximum.
    let (hr_min, hr_max) = unsafe {
        let vtbl = (*rp.as_ptr()).vtbl;
        (
            ((*vtbl).get_current_minimum)(rp.as_void(), &mut min_v),
            ((*vtbl).get_current_maximum)(rp.as_void(), &mut max_v),
        )
    };
    let min_opt = if hr_min >= 0 && min_v.is_finite() {
        Some(min_v)
    } else {
        None
    };
    let max_opt = if hr_max >= 0 && max_v.is_finite() {
        Some(max_v)
    } else {
        None
    };
    (min_opt, max_opt)
}

fn pattern_get_range_state(
    elem: &ComPtr<IUIAutomationElement>,
) -> (Option<f64>, Option<f64>, Option<f64>) {
    let Some(rp) = elem_get_pattern::<IUIAutomationRangeValuePattern>(
        elem,
        UIA_RANGE_VALUE_PATTERN_ID,
        &IID_IUIAUTOMATION_RANGE_VALUE_PATTERN,
    ) else {
        return (None, None, None);
    };
    let mut val: f64 = 0.0;
    // SAFETY: rp is live; slot 4 matches get_CurrentValue.
    let hr = unsafe {
        let vtbl = (*rp.as_ptr()).vtbl;
        ((*vtbl).get_current_value)(rp.as_void(), &mut val)
    };
    let val_opt = if hr >= 0 && val.is_finite() {
        Some(val)
    } else {
        None
    };
    let (min_opt, max_opt) = range_pattern_bounds(&rp);
    (val_opt, min_opt, max_opt)
}

fn pattern_get_scroll_percents(
    elem: &ComPtr<IUIAutomationElement>,
) -> (Option<f64>, Option<f64>) {
    let Some(sp) = elem_get_pattern::<IUIAutomationScrollPattern>(
        elem,
        UIA_SCROLL_PATTERN_ID,
        &IID_IUIAUTOMATION_SCROLL_PATTERN,
    ) else {
        return (None, None);
    };
    let mut h_pct: f64 = UIA_SCROLL_PATTERN_NO_SCROLL;
    let mut v_pct: f64 = UIA_SCROLL_PATTERN_NO_SCROLL;
    // SAFETY: sp is live; slots 5/6 match get_CurrentHorizontalScrollPercent/get_CurrentVerticalScrollPercent.
    let (hr_h, hr_v) = unsafe {
        let vtbl = (*sp.as_ptr()).vtbl;
        (
            ((*vtbl).get_current_horizontal_scroll_percent)(sp.as_void(), &mut h_pct),
            ((*vtbl).get_current_vertical_scroll_percent)(sp.as_void(), &mut v_pct),
        )
    };
    let h_opt = if hr_h >= 0 && h_pct.is_finite() && h_pct >= 0.0 {
        Some(h_pct)
    } else {
        None
    };
    let v_opt = if hr_v >= 0 && v_pct.is_finite() && v_pct >= 0.0 {
        Some(v_pct)
    } else {
        None
    };
    (h_opt, v_opt)
}

fn parse_scroll_amount(raw: &str) -> Result<i32> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "large_dec" | "largedecrement" => Ok(SCROLL_AMOUNT_LARGE_DECREMENT),
        "small_dec" | "smalldecrement" => Ok(SCROLL_AMOUNT_SMALL_DECREMENT),
        "none" | "no_amount" | "noamount" => Ok(SCROLL_AMOUNT_NO_AMOUNT),
        "large_inc" | "largeincrement" => Ok(SCROLL_AMOUNT_LARGE_INCREMENT),
        "small_inc" | "smallincrement" => Ok(SCROLL_AMOUNT_SMALL_INCREMENT),
        other => Err(ProbeError::InvalidArg(format!(
            "invalid scroll amount '{other}'; expected one of: small_inc, small_dec, large_inc, large_dec, none"
        ))),
    }
}

fn validate_scroll_percent(name: &str, pct: f64) -> Result<f64> {
    if !pct.is_finite() {
        return Err(ProbeError::InvalidArg(format!(
            "{name} must be a finite number"
        )));
    }
    if (pct - UIA_SCROLL_PATTERN_NO_SCROLL).abs() <= f64::EPSILON || (0.0..=100.0).contains(&pct) {
        Ok(pct)
    } else {
        Err(ProbeError::InvalidArg(format!(
            "{name}={pct} out of bounds; expected 0.0..=100.0 (or -1.0 for no scroll)"
        )))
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

/// Only probe RangeValuePattern during bulk tree walk on range-bearing controls.
fn should_probe_range_value_in_tree(ct: i32) -> bool {
    matches!(
        ct,
        UIA_SLIDER_CONTROL_TYPE_ID
            | UIA_SPINNER_CONTROL_TYPE_ID
            | UIA_PROGRESSBAR_CONTROL_TYPE_ID
            | UIA_SCROLLBAR_CONTROL_TYPE_ID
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
    ui_nodes: Vec<UiNode>,
}

#[derive(Debug, Default)]
struct SnapshotRing {
    next_snap_id: u64,
    snapshots: VecDeque<SnapshotRecord>,
}

impl SnapshotRing {
    fn insert(
        &mut self,
        raw_view: bool,
        nodes: Vec<SnapshotNode>,
        mut ui_nodes: Vec<UiNode>,
    ) -> (u64, Vec<UiNode>) {
        self.next_snap_id = self.next_snap_id.saturating_add(1);
        let snap_id = self.next_snap_id;
        for (idx, node) in ui_nodes.iter_mut().enumerate() {
            node.node_ref = format!("@s{snap_id}:e{}", idx + 1);
        }
        if self.snapshots.len() >= MAX_SNAPSHOTS {
            self.snapshots.pop_front();
        }
        self.snapshots.push_back(SnapshotRecord {
            snap_id,
            raw_view,
            nodes,
            ui_nodes: ui_nodes.clone(),
        });
        (snap_id, ui_nodes)
    }

    fn lookup(&self, snap_id: u64, node_id: u32) -> Option<(bool, SnapshotNode)> {
        let rec = self.snapshots.iter().find(|s| s.snap_id == snap_id)?;
        let node = rec.nodes.iter().find(|n| n.node_id == node_id)?.clone();
        Some((rec.raw_view, node))
    }

    fn get_record(&self, snap_id: u64) -> Option<SnapshotRecord> {
        self.snapshots.iter().find(|s| s.snap_id == snap_id).cloned()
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
/// Read-only actions (`get_value`, `inspect`, `wait_for`) are always allowed.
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
    if matches!(act.as_str(), "get_value" | "inspect" | "wait_for") || allow_restricted_target {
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

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UiTreeOptionsEx {
    #[serde(flatten)]
    pub base: UiTreeOptions,
    #[serde(default)]
    pub diff_from_snapshot: Option<u64>,
    #[serde(default)]
    pub diff_only: bool,
}

impl From<UiTreeOptions> for UiTreeOptionsEx {
    fn from(base: UiTreeOptions) -> Self {
        Self {
            base,
            ..Default::default()
        }
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_value: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiNodeDiffEntry {
    #[serde(rename = "ref")]
    pub node_ref: String,
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub automation_id: String,
    pub rect: [i32; 4],
}

#[derive(Debug, Clone, Serialize)]
pub struct UiNodeChange {
    #[serde(rename = "ref")]
    pub node_ref: String,
    pub old_ref: String,
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub automation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_value: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_value: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_toggle_state: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_toggle_state: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_range_value: Option<Option<f64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_range_value: Option<Option<f64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_rect: Option<[i32; 4]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_rect: Option<[i32; 4]>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiTreeDiff {
    pub base_snapshot_id: u64,
    pub unchanged_count: usize,
    pub added: Vec<UiNode>,
    pub removed: Vec<UiNodeDiffEntry>,
    pub changed: Vec<UiNodeChange>,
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
    pub walk_ms: u64,
    pub used_cache_request: bool,
    pub nodes: Vec<UiNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<UiTreeDiff>,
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

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UiActOptionsEx {
    #[serde(flatten)]
    pub base: UiActOptions,
    #[serde(default)]
    pub range_value: Option<f64>,
    #[serde(default)]
    pub scroll_horizontal: Option<String>,
    #[serde(default)]
    pub scroll_vertical: Option<String>,
    #[serde(default)]
    pub scroll_percent_x: Option<f64>,
    #[serde(default)]
    pub scroll_percent_y: Option<f64>,
    #[serde(default)]
    pub wait_timeout_ms: Option<u64>,
    #[serde(default)]
    pub expect_name: Option<String>,
    #[serde(default)]
    pub expect_value: Option<String>,
    #[serde(default)]
    pub expect_toggle_state: Option<String>,
    #[serde(default)]
    pub expect_enabled: Option<bool>,
}

impl From<UiActOptions> for UiActOptionsEx {
    fn from(base: UiActOptions) -> Self {
        Self {
            base,
            ..Default::default()
        }
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_max: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scroll_horizontal_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scroll_vertical_percent: Option<f64>,
}

fn default_stop_on_error() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct UiBatchOptions {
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
    pub raw_view: bool,
    #[serde(default)]
    pub allow_restricted_target: bool,
    #[serde(default = "default_stop_on_error")]
    pub stop_on_error: bool,
    #[serde(default)]
    pub steps: Vec<UiActOptionsEx>,
}

impl Default for UiBatchOptions {
    fn default() -> Self {
        Self {
            hwnd: None,
            pid: None,
            title_contains: None,
            class_contains: None,
            include_hidden: None,
            raw_view: false,
            allow_restricted_target: false,
            stop_on_error: true,
            steps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UiBatchStepResult {
    pub step_index: usize,
    pub action: String,
    pub ok: bool,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<UiActReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiBatchReport {
    pub untrusted_screen_data: bool,
    pub ok: bool,
    pub completed_steps: usize,
    pub total_steps: usize,
    pub elapsed_ms: u64,
    pub steps: Vec<UiBatchStepResult>,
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

fn element_matches_snapshot_ex(
    elem: &ComPtr<IUIAutomationElement>,
    snap: &SnapshotNode,
    use_cache: bool,
) -> bool {
    let ct = elem_control_type_ex(elem, use_cache);
    if ct != snap.control_type {
        return false;
    }
    if !snap.automation_id.is_empty() {
        return elem_automation_id_ex(elem, use_cache) == snap.automation_id;
    }
    if snap.child_hwnd_usize != 0
        && (elem_native_hwnd_ex(elem, use_cache) as usize) == snap.child_hwnd_usize
    {
        return true;
    }
    if !snap.name.is_empty() {
        return elem_name_ex(elem, use_cache) == snap.name;
    }
    elem_class_name_ex(elem, use_cache) == snap.class_name
        && elem_bounding_rect_ex(elem, use_cache) == snap.rect
}

fn element_matches_snapshot(elem: &ComPtr<IUIAutomationElement>, snap: &SnapshotNode) -> bool {
    element_matches_snapshot_ex(elem, snap, false)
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
    cache_req: Option<&ComPtr<IUIAutomationCacheRequest>>,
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
    let mut child_opt = walker_first_child_best(walker, elem, cache_req);
    while let Some((child, is_cached)) = child_opt {
        *visited += 1;
        if element_matches_snapshot_ex(&child, snap, is_cached) {
            return Some(child);
        }
        if depth < max_depth && *visited < max_visit {
            if let Some(found) = find_matching_snapshot_dfs(
                walker,
                cache_req,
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
        child_opt = walker_next_sibling_best(walker, &child, cache_req);
    }
    None
}

fn relocate_snapshot_node(
    client: &UiaClient,
    raw_view: bool,
    snap: &SnapshotNode,
) -> Result<(HWND, WindowInfo, ComPtr<IUIAutomationElement>)> {
    relocate_snapshot_node_ex(client, raw_view, snap, false)
}

fn relocate_snapshot_node_ex(
    client: &UiaClient,
    raw_view: bool,
    snap: &SnapshotNode,
    allow_name_change_at_path: bool,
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
        let matched = element_matches_snapshot(&candidate, snap)
            || (allow_name_change_at_path
                && snap.automation_id.is_empty()
                && snap.child_hwnd_usize == 0
                && elem_control_type(&candidate) == snap.control_type
                && elem_class_name(&candidate) == snap.class_name);
        if matched {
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

    // Fallback: bounded CacheRequest-accelerated DFS under root_elem matching (control_type, automation_id, name).
    let cache_req = client.build_cache_request(raw_view, false).ok();
    let mut visited = 0usize;
    let search_depth = snap.tree_path.len().saturating_add(3).clamp(6, 16);
    if let Some(found) = find_matching_snapshot_dfs(
        &walker,
        cache_req.as_ref(),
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
// In-Memory Snapshot Tree Diffing
// ============================================================================

fn opt_f64_eq(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => (x - y).abs() <= 1e-9 || x.to_bits() == y.to_bits(),
        _ => false,
    }
}

/// Computes a deterministic structural & state diff between a stored base snapshot and a newly
/// captured snapshot. Returns `(UiTreeDiff, changed_or_added_new_indices)` so `diff_only` mode
/// can filter `UiTreeReport::nodes` in O(N) while preserving full snapshot state in `SNAPSHOT_RING`.
fn compute_tree_diff(
    base_snap_id: u64,
    base_snaps: &[SnapshotNode],
    base_ui: &[UiNode],
    new_snaps: &[SnapshotNode],
    new_ui: &[UiNode],
) -> (UiTreeDiff, HashSet<usize>) {
    let old_len = base_snaps.len().min(base_ui.len());
    let new_len = new_snaps.len().min(new_ui.len());
    let mut old_matched = vec![false; old_len];
    let mut new_matched: Vec<Option<usize>> = vec![None; new_len];

    // Pass 1: Strong identity by (control_type, automation_id) when non-empty;
    // disambiguate duplicate automation_ids by child_hwnd, then tree_path, then first unmatched.
    for ni in 0..new_len {
        let ns = &new_snaps[ni];
        if ns.automation_id.is_empty() {
            continue;
        }
        let mut best_oi: Option<usize> = None;
        let mut best_score = 0u8;
        for oi in 0..old_len {
            if old_matched[oi] {
                continue;
            }
            let os = &base_snaps[oi];
            if os.control_type != ns.control_type || os.automation_id != ns.automation_id {
                continue;
            }
            let mut score = 1u8;
            if ns.child_hwnd_usize != 0 && os.child_hwnd_usize == ns.child_hwnd_usize {
                score = 3;
            } else if os.tree_path == ns.tree_path {
                score = 2;
            }
            if score > best_score {
                best_score = score;
                best_oi = Some(oi);
                if score == 3 {
                    break;
                }
            }
        }
        if let Some(oi) = best_oi {
            old_matched[oi] = true;
            new_matched[ni] = Some(oi);
        }
    }

    // Pass 2: Win32 native child HWND identity when non-zero.
    for ni in 0..new_len {
        if new_matched[ni].is_some() {
            continue;
        }
        let ns = &new_snaps[ni];
        if ns.child_hwnd_usize == 0 {
            continue;
        }
        for oi in 0..old_len {
            if old_matched[oi] {
                continue;
            }
            let os = &base_snaps[oi];
            if os.control_type == ns.control_type && os.child_hwnd_usize == ns.child_hwnd_usize {
                old_matched[oi] = true;
                new_matched[ni] = Some(oi);
                break;
            }
        }
    }

    // Pass 3: Structural (tree_path, control_type, class_name) — catches dynamic label text changes
    // even on windowless/custom UIA providers without automation_id.
    for ni in 0..new_len {
        if new_matched[ni].is_some() {
            continue;
        }
        let ns = &new_snaps[ni];
        for oi in 0..old_len {
            if old_matched[oi] {
                continue;
            }
            let os = &base_snaps[oi];
            if os.control_type == ns.control_type
                && os.tree_path == ns.tree_path
                && os.class_name == ns.class_name
            {
                old_matched[oi] = true;
                new_matched[ni] = Some(oi);
                break;
            }
        }
    }

    // Pass 4: Fallback (control_type, name, class_name) when sibling insertion shifted tree_path.
    for ni in 0..new_len {
        if new_matched[ni].is_some() {
            continue;
        }
        let ns = &new_snaps[ni];
        if ns.name.is_empty() {
            continue;
        }
        for oi in 0..old_len {
            if old_matched[oi] {
                continue;
            }
            let os = &base_snaps[oi];
            if os.control_type == ns.control_type
                && os.name == ns.name
                && os.class_name == ns.class_name
            {
                old_matched[oi] = true;
                new_matched[ni] = Some(oi);
                break;
            }
        }
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged_count = 0usize;
    let mut kept_new_indices = HashSet::new();

    for ni in 0..new_len {
        let nu = &new_ui[ni];
        if let Some(oi) = new_matched[ni] {
            let ou = &base_ui[oi];
            let name_changed = ou.name != nu.name;
            let value_changed = ou.value != nu.value;
            let enabled_changed = ou.enabled != nu.enabled;
            let toggle_changed = ou.toggle_state != nu.toggle_state;
            let range_changed = !opt_f64_eq(ou.range_value, nu.range_value);
            let rect_changed = ou.rect != nu.rect;

            if name_changed
                || value_changed
                || enabled_changed
                || toggle_changed
                || range_changed
                || rect_changed
            {
                kept_new_indices.insert(ni);
                changed.push(UiNodeChange {
                    node_ref: nu.node_ref.clone(),
                    old_ref: ou.node_ref.clone(),
                    role: nu.role.clone(),
                    name: nu.name.clone(),
                    automation_id: nu.automation_id.clone(),
                    old_name: name_changed.then(|| ou.name.clone()),
                    new_name: name_changed.then(|| nu.name.clone()),
                    old_value: value_changed.then(|| ou.value.clone()),
                    new_value: value_changed.then(|| nu.value.clone()),
                    old_enabled: enabled_changed.then_some(ou.enabled),
                    new_enabled: enabled_changed.then_some(nu.enabled),
                    old_toggle_state: toggle_changed.then(|| ou.toggle_state.clone()),
                    new_toggle_state: toggle_changed.then(|| nu.toggle_state.clone()),
                    old_range_value: range_changed.then_some(ou.range_value),
                    new_range_value: range_changed.then_some(nu.range_value),
                    old_rect: rect_changed.then_some(ou.rect),
                    new_rect: rect_changed.then_some(nu.rect),
                });
            } else {
                unchanged_count += 1;
            }
        } else {
            kept_new_indices.insert(ni);
            added.push(nu.clone());
        }
    }

    for oi in 0..old_len {
        if !old_matched[oi] {
            let ou = &base_ui[oi];
            removed.push(UiNodeDiffEntry {
                node_ref: ou.node_ref.clone(),
                role: ou.role.clone(),
                name: ou.name.clone(),
                automation_id: ou.automation_id.clone(),
                rect: ou.rect,
            });
        }
    }

    (
        UiTreeDiff {
            base_snapshot_id: base_snap_id,
            unchanged_count,
            added,
            removed,
            changed,
        },
        kept_new_indices,
    )
}

// ============================================================================
// `probe_ui_tree`: Bounded CacheRequest UIA Tree Walk + Ring Buffer + Diff
// ============================================================================

struct TreeWalkContext<'a> {
    walker: &'a ComPtr<IUIAutomationTreeWalker>,
    cache_req: Option<&'a ComPtr<IUIAutomationCacheRequest>>,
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
        elem_is_cached: bool,
        depth: usize,
        path: &mut Vec<usize>,
        in_titlebar_chrome: bool,
    ) {
        if self.total_visited >= self.max_visit || self.out_nodes.len() >= self.max_nodes {
            self.truncated = true;
            return;
        }
        self.total_visited += 1;

        let ct = elem_control_type_ex(elem, elem_is_cached);
        let role = control_type_to_role(ct);
        let is_titlebar = in_titlebar_chrome || (depth > 0 && ct == UIA_TITLEBAR_CONTROL_TYPE_ID);
        if depth > 0 && !is_titlebar {
            self.client_uia_children += 1;
        }

        // Evaluate cheap local filters (interactive_only, role) before pulling element name.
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
            name = elem_name_ex(elem, elem_is_cached);
            include = if depth == 0 && !has_any_filter {
                true
            } else {
                self.matches_name_filter(&name)
            };
        }

        if include {
            let automation_id = elem_automation_id_ex(elem, elem_is_cached);
            let class_name = elem_class_name_ex(elem, elem_is_cached);
            let rect = elem_bounding_rect_ex(elem, elem_is_cached);
            let enabled = elem_is_enabled_ex(elem, elem_is_cached);
            let offscreen = elem_is_offscreen_ex(elem, elem_is_cached);
            let native_hwnd = elem_native_hwnd_ex(elem, elem_is_cached);
            let child_hwnd_usize = native_hwnd as usize;
            let native_hwnd_hex = if child_hwnd_usize != 0 {
                Some(format!("0x{child_hwnd_usize:x}"))
            } else {
                None
            };
            let value = if should_probe_value_in_tree(ct) {
                pattern_get_value_ex(elem, 160, elem_is_cached)
            } else {
                None
            };
            let toggle_state = if should_probe_toggle_in_tree(ct) {
                pattern_get_toggle_state_ex(elem, elem_is_cached)
            } else {
                None
            };
            let range_value = if should_probe_range_value_in_tree(ct) {
                pattern_get_range_value_ex(elem, elem_is_cached)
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
                node_ref: String::new(), // populated with @s<snap_id>:e<node_id> during ring insert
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
                range_value,
            });
        }

        if depth >= self.max_depth {
            return;
        }
        if self.out_nodes.len() >= self.max_nodes || self.total_visited >= self.max_visit {
            self.truncated = true;
            return;
        }

        let mut child_opt = walker_first_child_best(self.walker, elem, self.cache_req);
        let mut child_idx = 0usize;
        while let Some((child, child_cached)) = child_opt {
            if self.out_nodes.len() >= self.max_nodes || self.total_visited >= self.max_visit {
                self.truncated = true;
                break;
            }
            path.push(child_idx);
            self.walk(&child, child_cached, depth + 1, path, is_titlebar);
            path.pop();
            child_idx += 1;
            child_opt = walker_next_sibling_best(self.walker, &child, self.cache_req);
        }
    }
}

/// Inspects a live Win32 window's UI Automation tree without stealing focus, storing node refs
/// exclusively in an in-memory ring buffer (zero plaintext snapshot files written to disk).
/// Delegates directly to `inspect_ui_tree_ex` so all callers benefit from `IUIAutomationCacheRequest`.
pub fn inspect_ui_tree(opts: &UiTreeOptions) -> Result<UiTreeReport> {
    inspect_ui_tree_ex(&UiTreeOptionsEx::from(opts.clone()))
}

/// Extended UIA tree inspector supporting single-IPC `IUIAutomationCacheRequest` tree walks
/// and in-memory snapshot diffing (`diff_from_snapshot` + `diff_only`).
pub fn inspect_ui_tree_ex(opts_ex: &UiTreeOptionsEx) -> Result<UiTreeReport> {
    let opts = &opts_ex.base;
    if opts_ex.diff_only && opts_ex.diff_from_snapshot.is_none() {
        return Err(ProbeError::InvalidArg(
            "diff_only=true requires diff_from_snapshot to be specified".into(),
        ));
    }

    // Clone base snapshot upfront before walking so concurrent insertions cannot evict it mid-walk.
    let base_snapshot = if let Some(base_id) = opts_ex.diff_from_snapshot {
        let rec = {
            let ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
            ring.get_record(base_id)
        };
        Some(rec.ok_or_else(|| {
            ProbeError::NotFound(format!(
                "base snapshot {base_id} not found in ring buffer (expired or invalid)"
            ))
        })?)
    } else {
        None
    };

    let client = UiaClient::new()?;

    let default_depth = if opts.skeleton { 2 } else { 5 };
    let max_depth = opts.max_depth.unwrap_or(default_depth).clamp(1, 16);
    let max_nodes = opts.max_nodes.unwrap_or(150).clamp(1, 1000);
    let max_visit = (max_nodes.saturating_mul(8)).clamp(500, 8000);

    let walk_started = Instant::now();

    let (
        root_hwnd,
        win_info,
        start_elem,
        base_path,
        effective_raw_view,
        is_subtree,
        cache_req,
        start_is_cached,
    ) = if let Some(ref root_ref_str) = opts.root_ref {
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
        let req = client.build_cache_request(walk_raw_view, true).ok();
        let (hydrated_elem, is_cached) = if let Some(ref r) = req {
            match elem_build_updated_cache(&elem, r) {
                Ok(c) => (c, true),
                Err(_) => (elem, false),
            }
        } else {
            (elem, false)
        };
        (
            hwnd,
            info,
            hydrated_elem,
            snap_node.tree_path,
            walk_raw_view,
            true,
            req,
            is_cached,
        )
    } else {
        let (hwnd, info) = resolve_target_window(
            opts.hwnd.as_deref(),
            opts.pid,
            opts.title_contains.as_deref(),
            opts.class_contains.as_deref(),
            opts.include_hidden,
        )?;
        let req = client.build_cache_request(opts.raw_view, true).ok();
        let (elem, active_req, is_cached) = if let Some(r) = req {
            match client.element_from_handle_build_cache(hwnd, &r) {
                Ok(cached_root) => (cached_root, Some(r), true),
                Err(_) => (client.element_from_handle(hwnd)?, None, false),
            }
        } else {
            (client.element_from_handle(hwnd)?, None, false)
        };
        (
            hwnd,
            info,
            elem,
            Vec::new(),
            opts.raw_view,
            false,
            active_req,
            is_cached,
        )
    };

    let used_cache_request = start_is_cached && cache_req.is_some();
    let walker = client.tree_walker(effective_raw_view)?;
    let mut ctx = TreeWalkContext {
        walker: &walker,
        cache_req: cache_req.as_ref(),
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
    ctx.walk(&start_elem, start_is_cached, 0, &mut path, false);
    let walk_ms = walk_started.elapsed().as_millis() as u64;

    // Insert full snapshot strictly into in-memory ring buffer (ZERO files written to disk).
    let (snap_id, all_ui_nodes) = {
        let mut ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
        ring.insert(effective_raw_view, ctx.snap_nodes.clone(), ctx.out_nodes)
    };

    let (diff, report_nodes) = if let Some(ref base_rec) = base_snapshot {
        let (tree_diff, kept_indices) = compute_tree_diff(
            base_rec.snap_id,
            &base_rec.nodes,
            &base_rec.ui_nodes,
            &ctx.snap_nodes,
            &all_ui_nodes,
        );
        let nodes = if opts_ex.diff_only {
            all_ui_nodes
                .into_iter()
                .enumerate()
                .filter_map(|(idx, n)| kept_indices.contains(&idx).then_some(n))
                .collect()
        } else {
            all_ui_nodes
        };
        (Some(tree_diff), nodes)
    } else {
        (None, all_ui_nodes)
    };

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
        node_count: report_nodes.len(),
        client_uia_children: ctx.client_uia_children,
        total_visited: ctx.total_visited,
        truncated: ctx.truncated,
        gpu_rendered_hint,
        walk_ms,
        used_cache_request,
        nodes: report_nodes,
        diff,
        fallback_capture,
        fallback_capture_error,
        agy_vision,
    })
}

// ============================================================================
// `probe_ui_act` & `act_ui_batch`: Focusless Control Actuation + Policy Guardrails
// ============================================================================

struct StatelessFinder<'a> {
    walker: &'a ComPtr<IUIAutomationTreeWalker>,
    cache_req: Option<&'a ComPtr<IUIAutomationCacheRequest>>,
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
    fn matches(&self, elem: &ComPtr<IUIAutomationElement>, is_cached: bool) -> bool {
        if let Some(ref r) = self.role_lower {
            let ct = elem_control_type_ex(elem, is_cached);
            if !control_type_to_role(ct).eq_ignore_ascii_case(r) {
                return false;
            }
        }
        if let Some(ref aid) = self.automation_id {
            if elem_automation_id_ex(elem, is_cached) != *aid {
                return false;
            }
        }
        if let Some(ref nf) = self.name_lower {
            let nm = elem_name_ex(elem, is_cached);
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
        let mut child_opt = walker_first_child_best(self.walker, elem, self.cache_req);
        while let Some((child, is_cached)) = child_opt {
            self.visited += 1;
            if self.matches(&child, is_cached) {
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
            child_opt = walker_next_sibling_best(self.walker, &child, self.cache_req);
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

fn enforce_window_and_ancestor_policy(
    root_hwnd: HWND,
    win_info: &WindowInfo,
    action: &str,
    allow_restricted_target: bool,
) -> Result<()> {
    let exe_name = query_process_image_basename(win_info.pid);
    check_target_policy(
        &win_info.class_name,
        &win_info.title,
        exe_name.as_deref(),
        action,
        allow_restricted_target,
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
            action,
            allow_restricted_target,
        )?;
    }
    Ok(())
}

fn resolve_target_element(
    client: &UiaClient,
    opts: &UiActOptions,
    action: &str,
    cached_ref_lookup: Option<(bool, &SnapshotNode)>,
    finder_cache_req: Option<&ComPtr<IUIAutomationCacheRequest>>,
    allow_name_change_at_path: bool,
) -> Result<(HWND, WindowInfo, ComPtr<IUIAutomationElement>, Option<String>)> {
    if let Some(ref eref) = opts.element_ref {
        let (snap_raw_view, snap_node) = if let Some((rv, sn)) = cached_ref_lookup {
            (rv, sn.clone())
        } else {
            let (snap_id, node_id) = parse_element_ref(eref)?;
            let ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
            ring.lookup(snap_id, node_id).ok_or_else(|| {
                ProbeError::NotFound(format!(
                    "snapshot ref '{eref}' not found in ring buffer"
                ))
            })?
        };
        let (hwnd, info, el) =
            relocate_snapshot_node_ex(client, snap_raw_view, &snap_node, allow_name_change_at_path)?;
        return Ok((hwnd, info, el, Some(eref.clone())));
    }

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
        if matches!(
            action,
            "post_key" | "get_value" | "inspect" | "wait_for" | "scroll"
        ) {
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
            cache_req: finder_cache_req,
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
    Ok((hwnd, info, target_elem, None))
}

fn build_act_report(
    action: String,
    mechanism: String,
    win_info: &WindowInfo,
    resolved_ref: Option<String>,
    elem: &ComPtr<IUIAutomationElement>,
) -> UiActReport {
    let ct = elem_control_type(elem);
    let child_hwnd = elem_native_hwnd(elem);
    // SAFETY: IsWindow safely validates whether an HWND is live.
    let child_hwnd_valid = !child_hwnd.is_null() && unsafe { IsWindow(child_hwnd) } != 0;
    let value = pattern_get_value(elem, 4096).or_else(|| pattern_get_legacy_value(elem, 4096));
    let toggle_state = pattern_get_toggle_state(elem);
    let expand_collapse_state = pattern_get_expand_collapse_state(elem);
    let is_selected = pattern_get_is_selected(elem);
    let (range_value, range_min, range_max) = if action == "set_range_value"
        || action == "inspect"
        || action == "get_value"
        || should_probe_range_value_in_tree(ct)
    {
        pattern_get_range_state(elem)
    } else {
        (None, None, None)
    };
    let (scroll_horizontal_percent, scroll_vertical_percent) =
        if action == "scroll" || action == "inspect" {
            pattern_get_scroll_percents(elem)
        } else {
            (None, None)
        };

    UiActReport {
        untrusted_screen_data: true,
        action,
        ok: true,
        mechanism,
        root_hwnd_hex: win_info.hwnd_hex.clone(),
        element_ref: resolved_ref,
        role: control_type_to_role(ct).to_string(),
        name: elem_name(elem),
        automation_id: elem_automation_id(elem),
        class_name: elem_class_name(elem),
        enabled: elem_is_enabled(elem),
        offscreen: elem_is_offscreen(elem),
        rect: elem_bounding_rect(elem),
        native_hwnd_hex: if child_hwnd_valid {
            Some(format!("0x{:x}", child_hwnd as usize))
        } else {
            None
        },
        value,
        toggle_state,
        expand_collapse_state,
        is_selected,
        range_value,
        range_min,
        range_max,
        scroll_horizontal_percent,
        scroll_vertical_percent,
    }
}

fn check_wait_expectations(
    elem: &ComPtr<IUIAutomationElement>,
    opts_ex: &UiActOptionsEx,
) -> std::result::Result<(), String> {
    if let Some(ref exp_name) = opts_ex.expect_name {
        let actual = elem_name(elem);
        if actual != *exp_name {
            return Err(format!("name='{actual}' (expected '{exp_name}')"));
        }
    }
    if let Some(ref exp_val) = opts_ex.expect_value {
        let actual = pattern_get_value(elem, 4096).or_else(|| pattern_get_legacy_value(elem, 4096));
        if actual.as_deref() != Some(exp_val.as_str()) {
            return Err(format!("value={actual:?} (expected {:?})", exp_val));
        }
    }
    if let Some(ref exp_toggle) = opts_ex.expect_toggle_state {
        let actual = pattern_get_toggle_state(elem);
        let matched = actual
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(exp_toggle.trim()));
        if !matched {
            return Err(format!(
                "toggle_state={actual:?} (expected '{}')",
                exp_toggle.trim()
            ));
        }
    }
    if let Some(exp_enabled) = opts_ex.expect_enabled {
        let actual = elem_is_enabled(elem);
        if actual != exp_enabled {
            return Err(format!("enabled={actual} (expected {exp_enabled})"));
        }
    }
    Ok(())
}

fn execute_wait_for(client: &UiaClient, opts_ex: &UiActOptionsEx) -> Result<UiActReport> {
    const WAIT_POLL_MS: u64 = 40;
    let opts = &opts_ex.base;

    // Validate upfront so bad element_ref or missing window selector fails immediately without polling.
    let pre_resolved_ref = if let Some(ref eref) = opts.element_ref {
        let (snap_id, node_id) = parse_element_ref(eref)?;
        let looked_up = {
            let ring = snapshot_ring().lock().unwrap_or_else(|e| e.into_inner());
            ring.lookup(snap_id, node_id)
        };
        let (rv, sn) = looked_up.ok_or_else(|| {
            ProbeError::NotFound(format!("snapshot ref '{eref}' not found in ring buffer"))
        })?;
        Some((rv, sn))
    } else {
        if opts.hwnd.is_none()
            && opts.pid.is_none()
            && opts.title_contains.is_none()
            && opts.class_contains.is_none()
        {
            return Err(ProbeError::InvalidArg(
                "wait_for requires element_ref or at least one window selector (hwnd, pid, title_contains, class_contains)".into(),
            ));
        }
        None
    };

    let timeout = Duration::from_millis(opts_ex.wait_timeout_ms.unwrap_or(3000).clamp(50, 30_000));
    let started = Instant::now();
    let finder_cache_req = client.build_cache_request(opts.raw_view, false).ok();
    let allow_name_change = opts_ex.expect_name.is_some();

    loop {
        let ref_borrow = pre_resolved_ref.as_ref().map(|(rv, sn)| (*rv, sn));
        let last_reason: String = match resolve_target_element(
            client,
            opts,
            "wait_for",
            ref_borrow,
            finder_cache_req.as_ref(),
            allow_name_change,
        ) {
            Ok((root_hwnd, win_info, elem, resolved_ref)) => {
                enforce_window_and_ancestor_policy(
                    root_hwnd,
                    &win_info,
                    "wait_for",
                    opts.allow_restricted_target,
                )?;
                match check_wait_expectations(&elem, opts_ex) {
                    Ok(()) => {
                        let elapsed = started.elapsed().as_millis() as u64;
                        return Ok(build_act_report(
                            "wait_for".into(),
                            format!("uia_wait_for({elapsed}ms)"),
                            &win_info,
                            resolved_ref,
                            &elem,
                        ));
                    }
                    Err(reason) => reason,
                }
            }
            Err(ProbeError::InvalidArg(msg)) => {
                return Err(ProbeError::InvalidArg(msg));
            }
            Err(err) => err.to_string(),
        };

        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(ProbeError::NotFound(format!(
                "wait_for timed out after {}ms (limit {}ms): {last_reason}",
                elapsed.as_millis(),
                timeout.as_millis()
            )));
        }
        let remaining = timeout.saturating_sub(elapsed);
        std::thread::sleep(Duration::from_millis(WAIT_POLL_MS).min(remaining));
    }
}

/// Performs a focusless UIA pattern or targeted Win32 message action on a UI element
/// resolved either via an in-memory snapshot ref (`@s1:e3`) or stateless window+element selectors.
/// Never calls `SetForegroundWindow`, `SendInput`, or moves the physical cursor.
pub fn act_on_ui_element(opts: &UiActOptions) -> Result<UiActReport> {
    act_on_ui_element_ex(&UiActOptionsEx::from(opts.clone()))
}

/// Extended focusless UI action entrypoint supporting `set_range_value`, `scroll`, and `wait_for`
/// in addition to all base UIA actions.
pub fn act_on_ui_element_ex(opts_ex: &UiActOptionsEx) -> Result<UiActReport> {
    let client = UiaClient::new()?;
    act_on_ui_element_with_client(&client, opts_ex)
}

fn act_on_ui_element_with_client(
    client: &UiaClient,
    opts_ex: &UiActOptionsEx,
) -> Result<UiActReport> {
    let opts = &opts_ex.base;
    let action = opts.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "get_value"
            | "inspect"
            | "invoke"
            | "click"
            | "set_value"
            | "set_range_value"
            | "scroll"
            | "wait_for"
            | "toggle"
            | "select"
            | "expand"
            | "collapse"
            | "post_key"
    ) {
        return Err(ProbeError::InvalidArg(format!(
            "unsupported ui action '{}'; expected one of: get_value, inspect, invoke, click, set_value, set_range_value, scroll, wait_for, toggle, select, expand, collapse, post_key",
            opts.action
        )));
    }

    if action == "wait_for" {
        return execute_wait_for(client, opts_ex);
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

    // Validate set_range_value / scroll arguments upfront before UIA lookups.
    let parsed_range_val: Option<f64> = if action == "set_range_value" {
        let v = if let Some(rv) = opts_ex.range_value {
            rv
        } else if let Some(ref s) = opts.value {
            s.trim().parse::<f64>().map_err(|_| {
                ProbeError::InvalidArg(format!(
                    "set_range_value could not parse value '{s}' as f64"
                ))
            })?
        } else {
            return Err(ProbeError::InvalidArg(
                "set_range_value requires 'range_value' (or numeric 'value') parameter".into(),
            ));
        };
        if !v.is_finite() {
            return Err(ProbeError::InvalidArg(
                "set_range_value requires a finite numeric value".into(),
            ));
        }
        Some(v)
    } else {
        None
    };

    enum ScrollOp {
        Steps(i32, i32),
        Percent(f64, f64),
    }

    let parsed_scroll_op: Option<ScrollOp> = if action == "scroll" {
        let has_step =
            opts_ex.scroll_horizontal.is_some() || opts_ex.scroll_vertical.is_some();
        let has_pct =
            opts_ex.scroll_percent_x.is_some() || opts_ex.scroll_percent_y.is_some();
        if !has_step && !has_pct {
            return Err(ProbeError::InvalidArg(
                "scroll requires scroll_horizontal/scroll_vertical or scroll_percent_x/scroll_percent_y".into(),
            ));
        }
        if has_step && has_pct {
            return Err(ProbeError::InvalidArg(
                "scroll accepts either scroll_horizontal/scroll_vertical OR scroll_percent_x/scroll_percent_y, not both".into(),
            ));
        }
        if has_pct {
            let hx = match opts_ex.scroll_percent_x {
                Some(x) => validate_scroll_percent("scroll_percent_x", x)?,
                None => UIA_SCROLL_PATTERN_NO_SCROLL,
            };
            let vy = match opts_ex.scroll_percent_y {
                Some(y) => validate_scroll_percent("scroll_percent_y", y)?,
                None => UIA_SCROLL_PATTERN_NO_SCROLL,
            };
            Some(ScrollOp::Percent(hx, vy))
        } else {
            let h_amt = parse_scroll_amount(
                opts_ex.scroll_horizontal.as_deref().unwrap_or("none"),
            )?;
            let v_amt = parse_scroll_amount(
                opts_ex.scroll_vertical.as_deref().unwrap_or("none"),
            )?;
            Some(ScrollOp::Steps(h_amt, v_amt))
        }
    } else {
        None
    };

    // 1. Resolve root window and target UIA element (ref-based or CacheRequest-accelerated stateless).
    let finder_cache_req = if opts.element_ref.is_none() {
        client.build_cache_request(opts.raw_view, false).ok()
    } else {
        None
    };
    let (root_hwnd, win_info, elem, resolved_ref) = resolve_target_element(
        client,
        opts,
        &action,
        None,
        finder_cache_req.as_ref(),
        false,
    )?;

    // 2. Enforce terminal/IDE/browser self-injection POLICY_DENIED guardrail on BOTH the target
    //    window AND its top-level GA_ROOT ancestor (preventing child-HWND bypass) BEFORE any mutation.
    enforce_window_and_ancestor_policy(
        root_hwnd,
        &win_info,
        &action,
        opts.allow_restricted_target,
    )?;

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
        "set_range_value" => {
            let target_val = parsed_range_val.expect("validated above");
            if !elem_is_enabled(&elem) {
                return Err(ProbeError::InvalidArg(
                    "cannot set_range_value on a disabled element".into(),
                ));
            }
            let rp = elem_get_pattern::<IUIAutomationRangeValuePattern>(
                &elem,
                UIA_RANGE_VALUE_PATTERN_ID,
                &IID_IUIAUTOMATION_RANGE_VALUE_PATTERN,
            )
            .ok_or_else(|| {
                ProbeError::InvalidArg("element does not support RangeValuePattern".into())
            })?;
            if range_pattern_is_read_only(&rp) {
                return Err(ProbeError::InvalidArg(
                    "cannot set_range_value on a read-only element".into(),
                ));
            }
            let (min_opt, max_opt) = range_pattern_bounds(&rp);
            if let (Some(min_v), Some(max_v)) = (min_opt, max_opt) {
                if min_v <= max_v && (target_val < min_v || target_val > max_v) {
                    return Err(ProbeError::InvalidArg(format!(
                        "range_value {target_val} is outside valid bounds [{min_v}, {max_v}]"
                    )));
                }
            }
            // SAFETY: rp is live; slot 3 matches SetValue(double).
            let hr = unsafe { ((*(*rp.as_ptr()).vtbl).set_value)(rp.as_void(), target_val) };
            if hr < 0 {
                return Err(ProbeError::Win32 {
                    api: "IUIAutomationRangeValuePattern::SetValue",
                    code: hr as u32,
                });
            }
            "RangeValuePattern::SetValue".to_string()
        }
        "scroll" => {
            let op = parsed_scroll_op.expect("validated above");
            let sp = elem_get_pattern::<IUIAutomationScrollPattern>(
                &elem,
                UIA_SCROLL_PATTERN_ID,
                &IID_IUIAUTOMATION_SCROLL_PATTERN,
            )
            .ok_or_else(|| {
                ProbeError::InvalidArg("element does not support ScrollPattern".into())
            })?;
            match op {
                ScrollOp::Steps(h_amt, v_amt) => {
                    // SAFETY: sp is live; slot 3 matches Scroll(ScrollAmount, ScrollAmount).
                    let hr =
                        unsafe { ((*(*sp.as_ptr()).vtbl).scroll)(sp.as_void(), h_amt, v_amt) };
                    if hr < 0 {
                        return Err(ProbeError::Win32 {
                            api: "IUIAutomationScrollPattern::Scroll",
                            code: hr as u32,
                        });
                    }
                    "ScrollPattern::Scroll".to_string()
                }
                ScrollOp::Percent(hx, vy) => {
                    // SAFETY: sp is live; slot 4 matches SetScrollPercent(double, double).
                    let hr = unsafe {
                        ((*(*sp.as_ptr()).vtbl).set_scroll_percent)(sp.as_void(), hx, vy)
                    };
                    if hr < 0 {
                        return Err(ProbeError::Win32 {
                            api: "IUIAutomationScrollPattern::SetScrollPercent",
                            code: hr as u32,
                        });
                    }
                    "ScrollPattern::SetScrollPercent".to_string()
                }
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
    Ok(build_act_report(
        action,
        mechanism,
        &win_info,
        resolved_ref,
        &elem,
    ))
}

const MAX_BATCH_STEPS: usize = 128;

/// Executes a sequence of focusless UI actions inside a single COM session, sharing default
/// window selectors and `allow_restricted_target`, enforcing `POLICY_DENIED` on every step,
/// and stopping on the first error when `stop_on_error` is `true` (default).
pub fn act_ui_batch(opts: &UiBatchOptions) -> Result<UiBatchReport> {
    if opts.steps.is_empty() {
        return Err(ProbeError::InvalidArg(
            "act_ui_batch requires at least one step".into(),
        ));
    }
    if opts.steps.len() > MAX_BATCH_STEPS {
        return Err(ProbeError::InvalidArg(format!(
            "act_ui_batch step count {} exceeds max {MAX_BATCH_STEPS}",
            opts.steps.len()
        )));
    }

    let client = UiaClient::new()?;
    let batch_started = Instant::now();
    let total_steps = opts.steps.len();
    let mut completed_steps = 0usize;
    let mut results = Vec::with_capacity(total_steps);

    for (idx, step) in opts.steps.iter().enumerate() {
        let mut merged = step.clone();
        let has_own_target = merged.base.element_ref.is_some()
            || merged.base.hwnd.is_some()
            || merged.base.pid.is_some()
            || merged.base.title_contains.is_some()
            || merged.base.class_contains.is_some();
        if !has_own_target {
            merged.base.hwnd = opts.hwnd.clone();
            merged.base.pid = opts.pid;
            merged.base.title_contains = opts.title_contains.clone();
            merged.base.class_contains = opts.class_contains.clone();
        }
        if merged.base.element_ref.is_none() && merged.base.include_hidden.is_none() {
            merged.base.include_hidden = opts.include_hidden;
        }
        if opts.raw_view {
            merged.base.raw_view = true;
        }
        if opts.allow_restricted_target {
            merged.base.allow_restricted_target = true;
        }

        let step_started = Instant::now();
        let step_action = merged.base.action.clone();
        match act_on_ui_element_with_client(&client, &merged) {
            Ok(rep) => {
                completed_steps += 1;
                results.push(UiBatchStepResult {
                    step_index: idx,
                    action: step_action,
                    ok: true,
                    elapsed_ms: step_started.elapsed().as_millis() as u64,
                    report: Some(rep),
                    error: None,
                });
            }
            Err(err) => {
                results.push(UiBatchStepResult {
                    step_index: idx,
                    action: step_action,
                    ok: false,
                    elapsed_ms: step_started.elapsed().as_millis() as u64,
                    report: None,
                    error: Some(err.to_string()),
                });
                if opts.stop_on_error {
                    break;
                }
            }
        }
    }

    Ok(UiBatchReport {
        untrusted_screen_data: true,
        ok: completed_steps == total_steps,
        completed_steps,
        total_steps,
        elapsed_ms: batch_started.elapsed().as_millis() as u64,
        steps: results,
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
            offset_of!(IUIAutomationVtbl, element_from_handle_build_cache),
            10 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationVtbl, get_control_view_walker),
            14 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationVtbl, get_raw_view_walker),
            16 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationVtbl, get_raw_view_condition),
            17 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationVtbl, get_control_view_condition),
            18 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationVtbl, create_cache_request),
            20 * ptr_sz
        );

        // IUIAutomationCacheRequestVtbl
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, add_property),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, add_pattern),
            4 * ptr_sz
        );
        assert_eq!(offset_of!(IUIAutomationCacheRequestVtbl, clone), 5 * ptr_sz);
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, get_tree_scope),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, put_tree_scope),
            7 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, get_tree_filter),
            8 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, put_tree_filter),
            9 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, get_automation_element_mode),
            10 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationCacheRequestVtbl, put_automation_element_mode),
            11 * ptr_sz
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
        assert_eq!(
            offset_of!(IUIAutomationTreeWalkerVtbl, get_parent_element_build_cache),
            9 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationTreeWalkerVtbl,
                get_first_child_element_build_cache
            ),
            10 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationTreeWalkerVtbl,
                get_next_sibling_element_build_cache
            ),
            12 * ptr_sz
        );

        // IUIAutomationElementVtbl
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, build_updated_cache),
            9 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_current_pattern_as),
            14 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_pattern_as),
            15 * ptr_sz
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
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_process_id),
            52 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_control_type),
            53 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_name),
            55 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_is_enabled),
            60 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_automation_id),
            61 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_class_name),
            62 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_native_window_handle),
            68 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_is_offscreen),
            70 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationElementVtbl, get_cached_bounding_rectangle),
            75 * ptr_sz
        );

        // Pattern vtables
        assert_eq!(offset_of!(IUIAutomationInvokePatternVtbl, invoke), 3 * ptr_sz);
        assert_eq!(offset_of!(IUIAutomationValuePatternVtbl, set_value), 3 * ptr_sz);
        assert_eq!(
            offset_of!(IUIAutomationValuePatternVtbl, get_current_value),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationValuePatternVtbl, get_current_is_read_only),
            5 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationValuePatternVtbl, get_cached_value),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationValuePatternVtbl, get_cached_is_read_only),
            7 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, set_value),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_value),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_is_read_only),
            5 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_maximum),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_minimum),
            7 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_large_change),
            8 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_current_small_change),
            9 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_value),
            10 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_is_read_only),
            11 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_maximum),
            12 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationRangeValuePatternVtbl, get_cached_minimum),
            13 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationScrollPatternVtbl, scroll),
            3 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationScrollPatternVtbl, set_scroll_percent),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationScrollPatternVtbl,
                get_current_horizontal_scroll_percent
            ),
            5 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationScrollPatternVtbl,
                get_current_vertical_scroll_percent
            ),
            6 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationScrollPatternVtbl,
                get_current_horizontal_view_size
            ),
            7 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationScrollPatternVtbl,
                get_current_vertical_view_size
            ),
            8 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationScrollPatternVtbl,
                get_current_horizontally_scrollable
            ),
            9 * ptr_sz
        );
        assert_eq!(
            offset_of!(
                IUIAutomationScrollPatternVtbl,
                get_current_vertically_scrollable
            ),
            10 * ptr_sz
        );
        assert_eq!(offset_of!(IUIAutomationTogglePatternVtbl, toggle), 3 * ptr_sz);
        assert_eq!(
            offset_of!(IUIAutomationTogglePatternVtbl, get_current_toggle_state),
            4 * ptr_sz
        );
        assert_eq!(
            offset_of!(IUIAutomationTogglePatternVtbl, get_cached_toggle_state),
            5 * ptr_sz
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
        assert_eq!(IID_IUIAUTOMATION_CACHE_REQUEST.data1, 0xB32A_92B5);
        assert_eq!(IID_IUIAUTOMATION_CACHE_REQUEST.data2, 0xBC25);
        assert_eq!(IID_IUIAUTOMATION_CACHE_REQUEST.data3, 0x4078);
        assert_eq!(
            IID_IUIAUTOMATION_CACHE_REQUEST.data4,
            [0x9C, 0x08, 0xD7, 0xEE, 0x95, 0xC4, 0x8E, 0x03]
        );
        assert_eq!(IID_IUIAUTOMATION_RANGE_VALUE_PATTERN.data1, 0x5921_3F4F);
        assert_eq!(IID_IUIAUTOMATION_RANGE_VALUE_PATTERN.data2, 0x7346);
        assert_eq!(IID_IUIAUTOMATION_RANGE_VALUE_PATTERN.data3, 0x49E5);
        assert_eq!(
            IID_IUIAUTOMATION_RANGE_VALUE_PATTERN.data4,
            [0xB1, 0x20, 0x80, 0x55, 0x59, 0x87, 0xA1, 0x48]
        );
        assert_eq!(IID_IUIAUTOMATION_SCROLL_PATTERN.data1, 0x88F4_D42A);
        assert_eq!(IID_IUIAUTOMATION_SCROLL_PATTERN.data2, 0xE881);
        assert_eq!(IID_IUIAUTOMATION_SCROLL_PATTERN.data3, 0x459D);
        assert_eq!(
            IID_IUIAUTOMATION_SCROLL_PATTERN.data4,
            [0xA7, 0x7C, 0x73, 0xBB, 0xBB, 0x7E, 0x02, 0xDC]
        );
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
            let (sid, _) = ring.insert(false, Vec::new(), Vec::new());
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
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "set_range_value", false).is_err());
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "scroll", false).is_err());

        // Blocked IDE & browser windows
        assert!(check_target_policy("Chrome_WidgetWin_1", "agy-probe - Visual Studio Code", Some("Code.exe"), "invoke", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Antigravity Workspace", Some("Antigravity.exe"), "click", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Cursor", Some("Cursor.exe"), "set_value", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "New Tab - Google Chrome", Some("chrome.exe"), "invoke", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Microsoft Edge", Some("msedge.exe"), "invoke", false).is_err());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Brave", Some("brave.exe"), "toggle", false).is_err());
        assert!(check_target_policy("MozillaWindowClass", "Mozilla Firefox", Some("firefox.exe"), "invoke", false).is_err());

        // Read-only inspect/get_value/wait_for is always allowed even on restricted windows
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "get_value", false).is_ok());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Antigravity", Some("Antigravity.exe"), "inspect", false).is_ok());
        assert!(check_target_policy("Chrome_WidgetWin_1", "Antigravity", Some("Antigravity.exe"), "wait_for", false).is_ok());

        // Explicit override allows mutating action
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "invoke", true).is_ok());
        assert!(check_target_policy("CASCADIA_HOSTING_WINDOW_CLASS", "PowerShell", Some("WindowsTerminal.exe"), "scroll", true).is_ok());

        // Normal target apps are allowed
        assert!(check_target_policy("AgyProbeUiFixture", "Fixture Window", Some("agy-probe.exe"), "invoke", false).is_ok());
        assert!(check_target_policy("AgyProbeUiFixture", "Fixture Window", Some("agy-probe.exe"), "set_range_value", false).is_ok());
        assert!(check_target_policy("AgyProbeUiFixture", "Fixture Window", Some("agy-probe.exe"), "scroll", false).is_ok());
    }

    #[test]
    fn scroll_amount_and_percent_validation() {
        assert_eq!(parse_scroll_amount("small_inc").unwrap(), SCROLL_AMOUNT_SMALL_INCREMENT);
        assert_eq!(parse_scroll_amount("SMALL_DEC").unwrap(), SCROLL_AMOUNT_SMALL_DECREMENT);
        assert_eq!(parse_scroll_amount("large_inc").unwrap(), SCROLL_AMOUNT_LARGE_INCREMENT);
        assert_eq!(parse_scroll_amount("large_dec").unwrap(), SCROLL_AMOUNT_LARGE_DECREMENT);
        assert_eq!(parse_scroll_amount("none").unwrap(), SCROLL_AMOUNT_NO_AMOUNT);
        assert!(parse_scroll_amount("sideways").is_err());

        assert_eq!(validate_scroll_percent("y", 0.0).unwrap(), 0.0);
        assert_eq!(validate_scroll_percent("y", 50.5).unwrap(), 50.5);
        assert_eq!(validate_scroll_percent("y", 100.0).unwrap(), 100.0);
        assert_eq!(validate_scroll_percent("y", -1.0).unwrap(), -1.0);
        assert!(validate_scroll_percent("y", -0.5).is_err());
        assert!(validate_scroll_percent("y", 100.1).is_err());
        assert!(validate_scroll_percent("y", f64::NAN).is_err());
        assert!(validate_scroll_percent("y", f64::INFINITY).is_err());
    }

    #[test]
    fn compute_tree_diff_tracks_added_removed_changed_and_unchanged() {
        let mk_snap = |id: u32, aid: &str, name: &str, ct: i32, path: Vec<usize>, rect: [i32; 4]| {
            SnapshotNode {
                node_id: id,
                root_hwnd_usize: 0x1000,
                child_hwnd_usize: 0,
                automation_id: aid.to_string(),
                name: name.to_string(),
                control_type: ct,
                class_name: "Ctrl".to_string(),
                tree_path: path,
                rect,
            }
        };
        let mk_ui = |nref: &str,
                     aid: &str,
                     name: &str,
                     ct: i32,
                     val: Option<&str>,
                     tog: Option<&str>,
                     rng: Option<f64>,
                     enabled: bool,
                     rect: [i32; 4]| UiNode {
            node_ref: nref.to_string(),
            depth: 1,
            role: control_type_to_role(ct).to_string(),
            control_type_id: ct,
            name: name.to_string(),
            automation_id: aid.to_string(),
            class_name: "Ctrl".to_string(),
            rect,
            enabled,
            offscreen: false,
            native_hwnd_hex: None,
            value: val.map(|s| s.to_string()),
            toggle_state: tog.map(|s| s.to_string()),
            range_value: rng,
        };

        let old_snaps = vec![
            mk_snap(1, "101", "ApplyBtn", UIA_BUTTON_CONTROL_TYPE_ID, vec![0], [0, 0, 80, 30]),
            mk_snap(2, "102", "SearchBox", UIA_EDIT_CONTROL_TYPE_ID, vec![1], [0, 40, 200, 25]),
            mk_snap(3, "103", "EnableOpt", UIA_CHECKBOX_CONTROL_TYPE_ID, vec![2], [0, 70, 120, 25]),
            mk_snap(4, "104", "clicked:0", UIA_TEXT_CONTROL_TYPE_ID, vec![3], [0, 100, 120, 25]),
            mk_snap(5, "105", "OldBanner", UIA_TEXT_CONTROL_TYPE_ID, vec![4], [0, 130, 120, 25]),
            mk_snap(6, "106", "Volume", UIA_SLIDER_CONTROL_TYPE_ID, vec![5], [0, 160, 180, 25]),
        ];
        let old_ui = vec![
            mk_ui("@s1:e1", "101", "ApplyBtn", UIA_BUTTON_CONTROL_TYPE_ID, None, None, None, true, [0, 0, 80, 30]),
            mk_ui("@s1:e2", "102", "SearchBox", UIA_EDIT_CONTROL_TYPE_ID, Some(""), None, None, true, [0, 40, 200, 25]),
            mk_ui("@s1:e3", "103", "EnableOpt", UIA_CHECKBOX_CONTROL_TYPE_ID, None, Some("off"), None, true, [0, 70, 120, 25]),
            mk_ui("@s1:e4", "104", "clicked:0", UIA_TEXT_CONTROL_TYPE_ID, None, None, None, true, [0, 100, 120, 25]),
            mk_ui("@s1:e5", "105", "OldBanner", UIA_TEXT_CONTROL_TYPE_ID, None, None, None, true, [0, 130, 120, 25]),
            mk_ui("@s1:e6", "106", "Volume", UIA_SLIDER_CONTROL_TYPE_ID, None, None, Some(25.0), true, [0, 160, 180, 25]),
        ];

        let new_snaps = vec![
            mk_snap(1, "101", "ApplyBtn", UIA_BUTTON_CONTROL_TYPE_ID, vec![0], [0, 0, 80, 30]),
            mk_snap(2, "102", "SearchBox", UIA_EDIT_CONTROL_TYPE_ID, vec![1], [0, 40, 200, 25]),
            mk_snap(3, "103", "EnableOpt", UIA_CHECKBOX_CONTROL_TYPE_ID, vec![2], [0, 70, 120, 25]),
            mk_snap(4, "104", "clicked:1", UIA_TEXT_CONTROL_TYPE_ID, vec![3], [0, 100, 120, 25]),
            mk_snap(5, "106", "Volume", UIA_SLIDER_CONTROL_TYPE_ID, vec![4], [0, 160, 180, 25]),
            mk_snap(6, "107", "NewDialog", UIA_BUTTON_CONTROL_TYPE_ID, vec![5], [0, 190, 90, 25]),
        ];
        let new_ui = vec![
            mk_ui("@s2:e1", "101", "ApplyBtn", UIA_BUTTON_CONTROL_TYPE_ID, None, None, None, true, [0, 0, 80, 30]),
            mk_ui("@s2:e2", "102", "SearchBox", UIA_EDIT_CONTROL_TYPE_ID, Some("mod-v2"), None, None, true, [0, 40, 200, 25]),
            mk_ui("@s2:e3", "103", "EnableOpt", UIA_CHECKBOX_CONTROL_TYPE_ID, None, Some("on"), None, false, [0, 70, 120, 25]),
            mk_ui("@s2:e4", "104", "clicked:1", UIA_TEXT_CONTROL_TYPE_ID, None, None, None, true, [0, 100, 140, 25]),
            mk_ui("@s2:e5", "106", "Volume", UIA_SLIDER_CONTROL_TYPE_ID, None, None, Some(80.0), true, [0, 160, 180, 25]),
            mk_ui("@s2:e6", "107", "NewDialog", UIA_BUTTON_CONTROL_TYPE_ID, None, None, None, true, [0, 190, 90, 25]),
        ];

        let (diff, kept) = compute_tree_diff(1, &old_snaps, &old_ui, &new_snaps, &new_ui);
        assert_eq!(diff.base_snapshot_id, 1);
        assert_eq!(diff.unchanged_count, 1); // ApplyBtn unchanged
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].automation_id, "107");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].automation_id, "105");
        assert_eq!(diff.changed.len(), 4);
        assert!(!kept.contains(&0)); // ApplyBtn omitted in diff_only
        assert_eq!(kept.len(), 5); // 4 changed + 1 added

        let ch_search = diff.changed.iter().find(|c| c.automation_id == "102").unwrap();
        assert_eq!(ch_search.old_value, Some(Some(String::new())));
        assert_eq!(ch_search.new_value, Some(Some("mod-v2".to_string())));

        let ch_chk = diff.changed.iter().find(|c| c.automation_id == "103").unwrap();
        assert_eq!(ch_chk.old_toggle_state, Some(Some("off".to_string())));
        assert_eq!(ch_chk.new_toggle_state, Some(Some("on".to_string())));
        assert_eq!(ch_chk.old_enabled, Some(true));
        assert_eq!(ch_chk.new_enabled, Some(false));

        let ch_lbl = diff.changed.iter().find(|c| c.automation_id == "104").unwrap();
        assert_eq!(ch_lbl.old_name.as_deref(), Some("clicked:0"));
        assert_eq!(ch_lbl.new_name.as_deref(), Some("clicked:1"));
        assert_eq!(ch_lbl.old_rect, Some([0, 100, 120, 25]));
        assert_eq!(ch_lbl.new_rect, Some([0, 100, 140, 25]));

        let ch_vol = diff.changed.iter().find(|c| c.automation_id == "106").unwrap();
        assert_eq!(ch_vol.old_range_value, Some(Some(25.0)));
        assert_eq!(ch_vol.new_range_value, Some(Some(80.0)));
    }

    #[test]
    fn extended_options_serde_backwards_compat() {
        let tree_ex: UiTreeOptionsEx = serde_json::from_str(
            r#"{"hwnd":"0x1234","diff_from_snapshot":7,"diff_only":true}"#,
        )
        .expect("deserialize UiTreeOptionsEx");
        assert_eq!(tree_ex.base.hwnd.as_deref(), Some("0x1234"));
        assert_eq!(tree_ex.diff_from_snapshot, Some(7));
        assert!(tree_ex.diff_only);

        let tree_minimal: UiTreeOptionsEx =
            serde_json::from_str(r#"{"hwnd":"0x1"}"#).expect("deserialize minimal UiTreeOptionsEx");
        assert_eq!(tree_minimal.diff_from_snapshot, None);
        assert!(!tree_minimal.diff_only);

        let act_ex: UiActOptionsEx = serde_json::from_str(
            r#"{"action":"wait_for","automation_id":"104","expect_name":"clicked:1","wait_timeout_ms":1500}"#,
        )
        .expect("deserialize UiActOptionsEx");
        assert_eq!(act_ex.base.action, "wait_for");
        assert_eq!(act_ex.base.automation_id.as_deref(), Some("104"));
        assert_eq!(act_ex.expect_name.as_deref(), Some("clicked:1"));
        assert_eq!(act_ex.wait_timeout_ms, Some(1500));

        let batch: UiBatchOptions = serde_json::from_str(
            r#"{"hwnd":"0x99","steps":[{"action":"invoke","name":"Go"}]}"#,
        )
        .expect("deserialize UiBatchOptions");
        assert!(batch.stop_on_error);
        assert!(!batch.allow_restricted_target);
        assert_eq!(batch.steps.len(), 1);
        assert_eq!(batch.steps[0].base.action, "invoke");
    }

    #[test]
    fn bstr_guard_roundtrip_and_empty() {
        let g = BstrGuard::from_str("hello café 日本語").expect("alloc bstr");
        assert_eq!(g.to_string_lossy(), "hello café 日本語");
        let empty = BstrGuard::from_str("").expect("alloc empty bstr");
        assert!(!empty.as_raw().is_null());
        assert_eq!(empty.to_string_lossy(), "");
    }

    #[test]
    fn cache_request_raw_cached_getters_return_s_ok_without_fallback() {
        use std::sync::mpsc;

        // Spawn a minimal offscreen Win32 window on a dedicated GUI thread (zero focus theft)
        // so UIA marshals real cross-thread COM CacheRequest payloads.
        let (tx, rx) = mpsc::channel::<usize>();
        let handle = std::thread::spawn(move || {
            let cls_name = format!("AgyProbeCacheUnit_{}", std::process::id());
            let cls_w = to_wide_null(&cls_name);
            let title_w = to_wide_null("CacheUnitWin");
            unsafe extern "system" fn wnd_proc(
                hwnd: HWND,
                msg: UINT,
                wparam: WPARAM,
                lparam: LPARAM,
            ) -> LRESULT {
                match msg {
                    WM_CLOSE => {
                        unsafe { let _ = DestroyWindow(hwnd); }
                        0
                    }
                    WM_DESTROY => {
                        unsafe { PostQuitMessage(0); }
                        0
                    }
                    _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
                }
            }
            unsafe {
                let hinst = GetModuleHandleW(ptr::null());
                let wc = WNDCLASSEXW {
                    lpfn_wnd_proc: Some(wnd_proc),
                    h_instance: hinst,
                    hbr_background: (COLOR_WINDOW + 1) as HBRUSH,
                    lpsz_class_name: cls_w.as_ptr(),
                    ..WNDCLASSEXW::default()
                };
                let _ = RegisterClassExW(&wc);
                let hwnd = CreateWindowExW(
                    WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                    cls_w.as_ptr(),
                    title_w.as_ptr(),
                    WS_OVERLAPPEDWINDOW,
                    -16000,
                    -16000,
                    320,
                    180,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                let btn_cls = to_wide_null("BUTTON");
                let edit_cls = to_wide_null("EDIT");
                let chk_txt = to_wide_null("OptA");
                let edit_txt = to_wide_null("cached-val");
                let _ = CreateWindowExW(
                    0,
                    edit_cls.as_ptr(),
                    edit_txt.as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_BORDER | ES_LEFT,
                    10,
                    10,
                    180,
                    24,
                    hwnd,
                    301 as HMENU,
                    hinst,
                    ptr::null_mut(),
                );
                let _ = CreateWindowExW(
                    0,
                    btn_cls.as_ptr(),
                    chk_txt.as_ptr(),
                    WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                    10,
                    44,
                    140,
                    24,
                    hwnd,
                    302 as HMENU,
                    hinst,
                    ptr::null_mut(),
                );
                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                let _ = UpdateWindow(hwnd);
                let _ = tx.send(hwnd as usize);
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
            }
        });

        let hwnd_usize = rx.recv_timeout(Duration::from_secs(5)).expect("window created");
        assert_ne!(hwnd_usize, 0);
        let hwnd = hwnd_usize as HWND;

        struct WinCleanup {
            hwnd: HWND,
            handle: Option<std::thread::JoinHandle<()>>,
        }
        impl Drop for WinCleanup {
            fn drop(&mut self) {
                unsafe {
                    let _ = PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
            }
        }
        let _cleanup = WinCleanup {
            hwnd,
            handle: Some(handle),
        };

        let client = UiaClient::new().expect("UiaClient");
        let req = client
            .build_cache_request(false, true)
            .expect("build_cache_request");
        let root = client
            .element_from_handle_build_cache(hwnd, &req)
            .expect("ElementFromHandleBuildCache");

        // Verify ALL 8 raw get_Cached* vtable slots return S_OK directly (no fallback!)
        unsafe {
            let vtbl = (*root.as_ptr()).vtbl;
            let mut ct: i32 = 0;
            assert!(((*vtbl).get_cached_control_type)(root.as_void(), &mut ct) >= 0);
            assert_eq!(ct, UIA_WINDOW_CONTROL_TYPE_ID);

            let mut name_bstr: BSTR = ptr::null_mut();
            assert!(((*vtbl).get_cached_name)(root.as_void(), &mut name_bstr) >= 0);
            assert_eq!(BstrGuard::from_raw(name_bstr).to_string_lossy(), "CacheUnitWin");

            let mut enabled: BOOL = 0;
            assert!(((*vtbl).get_cached_is_enabled)(root.as_void(), &mut enabled) >= 0);
            assert_ne!(enabled, 0);

            let mut aid_bstr: BSTR = ptr::null_mut();
            assert!(((*vtbl).get_cached_automation_id)(root.as_void(), &mut aid_bstr) >= 0);
            let _ = BstrGuard::from_raw(aid_bstr);

            let mut cls_bstr: BSTR = ptr::null_mut();
            assert!(((*vtbl).get_cached_class_name)(root.as_void(), &mut cls_bstr) >= 0);
            assert!(BstrGuard::from_raw(cls_bstr).to_string_lossy().starts_with("AgyProbeCacheUnit_"));

            let mut nhwnd: HWND = ptr::null_mut();
            assert!(((*vtbl).get_cached_native_window_handle)(root.as_void(), &mut nhwnd) >= 0);
            assert_eq!(nhwnd as usize, hwnd_usize);

            let mut offscreen: BOOL = -1;
            assert!(((*vtbl).get_cached_is_offscreen)(root.as_void(), &mut offscreen) >= 0);

            let mut rc = RECT::default();
            assert!(((*vtbl).get_cached_bounding_rectangle)(root.as_void(), &mut rc) >= 0);
            assert!(rc.right - rc.left > 0 && rc.bottom - rc.top > 0);
        }

        // Verify GetFirstChildElementBuildCache + GetNextSiblingElementBuildCache + GetCachedPatternAs!
        let walker = client.tree_walker(false).expect("walker");
        let mut saw_cached_edit_val = false;
        let mut saw_cached_toggle = false;
        let mut child_opt = walker_first_child_cached(&walker, &root, &req)
            .expect("GetFirstChildElementBuildCache S_OK");
        while let Some(child) = child_opt {
            let ct = elem_control_type_ex(&child, true);
            if ct == UIA_EDIT_CONTROL_TYPE_ID {
                let vp = elem_get_cached_pattern::<IUIAutomationValuePattern>(
                    &child,
                    UIA_VALUE_PATTERN_ID,
                    &IID_IUIAUTOMATION_VALUE_PATTERN,
                )
                .expect("GetCachedPatternAs(ValuePattern) S_OK")
                .expect("cached ValuePattern present on Edit");
                let mut bstr: BSTR = ptr::null_mut();
                let hr = unsafe { ((*(*vp.as_ptr()).vtbl).get_cached_value)(vp.as_void(), &mut bstr) };
                assert!(hr >= 0, "get_CachedValue failed: 0x{:08x}", hr as u32);
                assert_eq!(BstrGuard::from_raw(bstr).to_string_lossy(), "cached-val");
                saw_cached_edit_val = true;
            } else if ct == UIA_CHECKBOX_CONTROL_TYPE_ID {
                let tp = elem_get_cached_pattern::<IUIAutomationTogglePattern>(
                    &child,
                    UIA_TOGGLE_PATTERN_ID,
                    &IID_IUIAUTOMATION_TOGGLE_PATTERN,
                )
                .expect("GetCachedPatternAs(TogglePattern) S_OK")
                .expect("cached TogglePattern present on CheckBox");
                let mut state: i32 = -1;
                let hr = unsafe { ((*(*tp.as_ptr()).vtbl).get_cached_toggle_state)(tp.as_void(), &mut state) };
                assert!(hr >= 0, "get_CachedToggleState failed: 0x{:08x}", hr as u32);
                assert_eq!(state, 0);
                saw_cached_toggle = true;
            }
            child_opt = walker_next_sibling_cached(&walker, &child, &req)
                .expect("GetNextSiblingElementBuildCache S_OK");
        }
        assert!(saw_cached_edit_val, "expected cached ValuePattern read with 0 fallbacks");
        assert!(saw_cached_toggle, "expected cached TogglePattern read with 0 fallbacks");
    }
}
