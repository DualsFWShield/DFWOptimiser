//! Moteur COM Windows Disk Cleanup (`IEmptyVolumeCache` / `IEmptyVolumeCache2`) 100 % Rust.
//!
//! Interroge et purge les handlers natifs inscrits sous
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches`.

use std::sync::atomic::AtomicBool;

/// Parse une chaîne GUID avec ou sans accolades `{...}` en tuple compatible `windows_sys::core::GUID`.
pub fn parse_guid_str(s: &str) -> Option<(u32, u16, u16, [u8; 8])> {
    let trimmed = s.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    if parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let p3 = u16::from_str_radix(parts[3], 16).ok()?;
    let p4 = u64::from_str_radix(parts[4], 16).ok()?;
    let mut data4 = [0u8; 8];
    data4[0] = (p3 >> 8) as u8;
    data4[1] = (p3 & 0xFF) as u8;
    data4[2] = ((p4 >> 40) & 0xFF) as u8;
    data4[3] = ((p4 >> 32) & 0xFF) as u8;
    data4[4] = ((p4 >> 24) & 0xFF) as u8;
    data4[5] = ((p4 >> 16) & 0xFF) as u8;
    data4[6] = ((p4 >> 8) & 0xFF) as u8;
    data4[7] = (p4 & 0xFF) as u8;
    Some((data1, data2, data3, data4))
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::win_utils::{from_wide_null, to_wide_null};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use windows_sys::core::{GUID, HRESULT};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    const E_ABORT: HRESULT = 0x8000_4004u32 as i32;
    const E_NOINTERFACE: HRESULT = 0x8000_4002u32 as i32;
    const S_OK: HRESULT = 0;
    const STG_E_NOMOREFILES: HRESULT = 0x8003_0012u32 as i32;

    const IID_IUNKNOWN: GUID = GUID {
        data1: 0x0000_0000,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IEMPTY_VOLUME_CACHE: GUID = GUID {
        data1: 0x8FCE_5227,
        data2: 0x04DA,
        data3: 0x11d1,
        data4: [0xA0, 0x04, 0x00, 0x80, 0x5F, 0x8A, 0xBE, 0x06],
    };
    const IID_IEMPTY_VOLUME_CACHE2: GUID = GUID {
        data1: 0x02B7_E3BA,
        data2: 0x4DB3,
        data3: 0x11d2,
        data4: [0xB2, 0xD9, 0x00, 0xC0, 0x4F, 0x8E, 0xEC, 0x8C],
    };
    const IID_CALLBACK: GUID = GUID {
        data1: 0x6E79_3361,
        data2: 0x73C6,
        data3: 0x11D0,
        data4: [0x84, 0x69, 0x00, 0xAA, 0x00, 0x44, 0x29, 0x01],
    };

    #[repr(C)]
    struct IEmptyVolumeCacheVtbl {
        query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        initialize: unsafe extern "system" fn(
            *mut c_void,
            HKEY,
            *const u16,
            *mut *mut u16,
            *mut *mut u16,
            *mut u32,
        ) -> HRESULT,
        get_space_used: unsafe extern "system" fn(*mut c_void, *mut i64, *mut c_void) -> HRESULT,
        purge: unsafe extern "system" fn(*mut c_void, i64, *mut c_void) -> HRESULT,
        show_properties: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        deactivate: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    }

    #[repr(C)]
    struct IEmptyVolumeCache2Vtbl {
        base: IEmptyVolumeCacheVtbl,
        initialize_ex: unsafe extern "system" fn(
            *mut c_void,
            HKEY,
            *const u16,
            *const u16,
            *mut *mut u16,
            *mut *mut u16,
            *mut *mut u16,
            *mut u32,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct CallbackVtbl {
        query_interface: unsafe extern "system" fn(*mut CallbackObj, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut CallbackObj) -> u32,
        release: unsafe extern "system" fn(*mut CallbackObj) -> u32,
        scan_progress: unsafe extern "system" fn(*mut CallbackObj, i64, u32, *const u16) -> HRESULT,
        purge_progress: unsafe extern "system" fn(*mut CallbackObj, i64, i64, u32, *const u16) -> HRESULT,
    }

    #[repr(C)]
    struct CallbackObj {
        vtbl: *const CallbackVtbl,
        ref_count: AtomicU32,
        cancel: Arc<AtomicBool>,
    }

    static CALLBACK_VTBL: CallbackVtbl = CallbackVtbl {
        query_interface: cb_query_interface,
        add_ref: cb_add_ref,
        release: cb_release,
        scan_progress: cb_scan_progress,
        purge_progress: cb_purge_progress,
    };

    unsafe extern "system" fn cb_query_interface(
        this: *mut CallbackObj,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_NOINTERFACE;
        }
        let id = &*riid;
        let eq = |a: &GUID, b: &GUID| {
            a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
        };
        if eq(id, &IID_IUNKNOWN) || eq(id, &IID_CALLBACK) {
            cb_add_ref(this);
            *ppv = this.cast::<c_void>();
            S_OK
        } else {
            *ppv = null_mut();
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn cb_add_ref(this: *mut CallbackObj) -> u32 {
        (*this).ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }

    unsafe extern "system" fn cb_release(this: *mut CallbackObj) -> u32 {
        let prev = (*this).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(this));
            0
        } else {
            prev - 1
        }
    }

    unsafe extern "system" fn cb_scan_progress(
        this: *mut CallbackObj,
        _space_used: i64,
        _flags: u32,
        _status: *const u16,
    ) -> HRESULT {
        if (*this).cancel.load(Ordering::Relaxed) {
            E_ABORT
        } else {
            S_OK
        }
    }

    unsafe extern "system" fn cb_purge_progress(
        this: *mut CallbackObj,
        _space_freed: i64,
        _space_to_free: i64,
        _flags: u32,
        _status: *const u16,
    ) -> HRESULT {
        if (*this).cancel.load(Ordering::Relaxed) {
            E_ABORT
        } else {
            S_OK
        }
    }

    fn system_drive_root() -> String {
        let windir = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        format!("{}\\", windir.trim_end_matches(['\\', '/']))
    }

    fn open_handler_key(handler_name: &str) -> Option<(HKEY, GUID)> {
        let subkey = format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\{handler_name}"
        );
        let wide_sub = to_wide_null(&subkey);
        let mut hkey: HKEY = null_mut();
        unsafe {
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey)
                != ERROR_SUCCESS
                || hkey.is_null()
            {
                return None;
            }
            let mut buf_size: u32 = 256;
            let mut buf: Vec<u8> = vec![0u8; buf_size as usize];
            let mut val_type: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                null(),
                null(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut buf_size,
            );
            if rc != ERROR_SUCCESS || buf_size < 2 {
                RegCloseKey(hkey);
                return None;
            }
            let u16_len = (buf_size as usize) / 2;
            let mut wide = Vec::with_capacity(u16_len);
            for chunk in buf[..u16_len * 2].chunks_exact(2) {
                wide.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            let clsid_str = from_wide_null(&wide);
            let Some((d1, d2, d3, d4)) = parse_guid_str(&clsid_str) else {
                RegCloseKey(hkey);
                return None;
            };
            Some((
                hkey,
                GUID {
                    data1: d1,
                    data2: d2,
                    data3: d3,
                    data4: d4,
                },
            ))
        }
    }

    fn run_on_sta(handler_name: &str, purge: bool, cancel: Arc<AtomicBool>) -> u64 {
        let name = handler_name.to_string();
        std::thread::Builder::new()
            .name("dfw-optimizer-winsys-sta".to_string())
            .spawn(move || unsafe {
                let hr_init = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
                let result = run_handler_in_sta(&name, purge, cancel);
                if hr_init >= 0 {
                    CoUninitialize();
                }
                result
            })
            .ok()
            .and_then(|h| h.join().ok())
            .unwrap_or(0)
    }

    unsafe fn run_handler_in_sta(
        handler_name: &str,
        purge: bool,
        cancel: Arc<AtomicBool>,
    ) -> u64 {
        if cancel.load(Ordering::Relaxed) {
            return 0;
        }
        let Some((hkey, clsid)) = open_handler_key(handler_name) else {
            return 0;
        };

        let ctx = CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER;
        let mut obj_v2: *mut c_void = null_mut();
        let mut obj_v1: *mut c_void = null_mut();
        let hr_v2 = CoCreateInstance(&clsid, null_mut(), ctx, &IID_IEMPTY_VOLUME_CACHE2, &mut obj_v2);
        let use_v2 = hr_v2 >= 0 && !obj_v2.is_null();
        let obj = if use_v2 {
            obj_v2
        } else {
            let hr_v1 = CoCreateInstance(&clsid, null_mut(), ctx, &IID_IEMPTY_VOLUME_CACHE, &mut obj_v1);
            if hr_v1 < 0 || obj_v1.is_null() {
                RegCloseKey(hkey);
                return 0;
            }
            obj_v1
        };

        let drive_wide = to_wide_null(&system_drive_root());
        let name_wide = to_wide_null(handler_name);
        let mut display_name: *mut u16 = null_mut();
        let mut description: *mut u16 = null_mut();
        let mut button_text: *mut u16 = null_mut();
        let mut flags: u32 = 0;

        let init_hr = if use_v2 {
            let vtbl = *(obj as *const *const IEmptyVolumeCache2Vtbl);
            ((*vtbl).initialize_ex)(
                obj,
                hkey,
                drive_wide.as_ptr(),
                name_wide.as_ptr(),
                &mut display_name,
                &mut description,
                &mut button_text,
                &mut flags,
            )
        } else {
            let vtbl = *(obj as *const *const IEmptyVolumeCacheVtbl);
            ((*vtbl).initialize)(
                obj,
                hkey,
                drive_wide.as_ptr(),
                &mut display_name,
                &mut description,
                &mut flags,
            )
        };
        if !display_name.is_null() {
            CoTaskMemFree(display_name.cast());
        }
        if !description.is_null() {
            CoTaskMemFree(description.cast());
        }
        if !button_text.is_null() {
            CoTaskMemFree(button_text.cast());
        }

        let base_vtbl = *(obj as *const *const IEmptyVolumeCacheVtbl);
        if init_hr != S_OK {
            let mut dflags = 0u32;
            let _ = ((*base_vtbl).deactivate)(obj, &mut dflags);
            let _ = ((*base_vtbl).release)(obj);
            RegCloseKey(hkey);
            return 0;
        }

        let cb = Box::into_raw(Box::new(CallbackObj {
            vtbl: &CALLBACK_VTBL,
            ref_count: AtomicU32::new(1),
            cancel,
        }));

        let mut space_used: i64 = 0;
        let scan_hr = ((*base_vtbl).get_space_used)(obj, &mut space_used, cb.cast());
        let mut result_bytes = 0u64;
        if scan_hr >= 0 && space_used > 0 {
            if !purge {
                result_bytes = space_used as u64;
            } else {
                let purge_hr = ((*base_vtbl).purge)(obj, space_used, cb.cast());
                if purge_hr >= 0 || purge_hr == STG_E_NOMOREFILES {
                    result_bytes = space_used as u64;
                }
            }
        }

        cb_release(cb);
        let mut dflags = 0u32;
        let _ = ((*base_vtbl).deactivate)(obj, &mut dflags);
        let _ = ((*base_vtbl).release)(obj);
        RegCloseKey(hkey);
        result_bytes
    }

    pub fn analyze_volume_cache(handler: &str, cancel: &AtomicBool) -> u64 {
        let cancel_arc = Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed)));
        run_on_sta(handler, false, cancel_arc)
    }

    pub fn clean_volume_cache(handler: &str, cancel: &AtomicBool) -> u64 {
        let cancel_arc = Arc::new(AtomicBool::new(cancel.load(Ordering::Relaxed)));
        run_on_sta(handler, true, cancel_arc)
    }
}

#[cfg(windows)]
pub use win_impl::{analyze_volume_cache, clean_volume_cache};

#[cfg(not(windows))]
pub fn analyze_volume_cache(_handler: &str, _cancel: &AtomicBool) -> u64 {
    0
}

#[cfg(not(windows))]
pub fn clean_volume_cache(_handler: &str, _cancel: &AtomicBool) -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_guid_with_or_without_braces() {
        let a = parse_guid_str("{8FCE5227-04DA-11d1-A004-00805F8ABE06}").unwrap();
        let b = parse_guid_str("8fce5227-04da-11d1-a004-00805f8abe06").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.0, 0x8FCE_5227);
        assert_eq!(a.1, 0x04DA);
        assert_eq!(a.2, 0x11D1);
        assert_eq!(a.3, [0xA0, 0x04, 0x00, 0x80, 0x5F, 0x8A, 0xBE, 0x06]);
        assert!(parse_guid_str("not-a-guid").is_none());
    }
}
