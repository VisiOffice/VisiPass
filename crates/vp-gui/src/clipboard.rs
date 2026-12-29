//! Copying secrets without leaving them in clipboard history.
//!
//! - On Wayland, clipboard managers (Omarchy's history, cliphist, KDE Klipper)
//!   skip an entry offered with `x-kde-passwordManagerHint`; secrets go through
//!   `wl-copy --sensitive`.
//! - On macOS, clipboard managers (Raycast, Maccy, Alfred, Paste) skip entries
//!   marked with `org.nspasteboard.ConcealedType` and
//!   `org.nspasteboard.TransientType`; secrets are written atomically on one
//!   `NSPasteboardItem` carrying both marker types alongside plain text.
//! - Elsewhere it falls back to GPUI's clipboard.

use gpui::{App, ClipboardItem};
use std::io::Write;
use std::process::{Command, Stdio};

fn wayland() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        && std::env::var_os("PATH")
            .is_some_and(|path| std::env::split_paths(&path).any(|d| d.join("wl-copy").is_file()))
}

/// Copies a value. `secret` marks it so clipboard history leaves it out.
pub fn copy(value: &str, secret: bool, cx: &mut App) {
    #[cfg(target_os = "macos")]
    if macos::copy(value, secret) {
        return;
    }
    if secret && wayland() {
        // wl-copy forks a background owner for the selection and exits.
        let child = Command::new("wl-copy")
            .args(["--sensitive", "--type", "text/plain;charset=utf-8"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if let Ok(mut child) = child {
            let written = child
                .stdin
                .take()
                .map(|mut s| s.write_all(value.as_bytes()).is_ok())
                .unwrap_or(false);
            if written && child.wait().is_ok_and(|s| s.success()) {
                return;
            }
        }
    }
    cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
}

/// Clears the clipboard, but only if it still holds `value`: never wipe
/// something the person copied since.
pub fn clear_if_still(value: &str, cx: &mut App) {
    #[cfg(target_os = "macos")]
    {
        let _ = cx;
        macos::clear_if_still(value);
    }
    #[cfg(not(target_os = "macos"))]
    {
        if wayland() {
            let current = Command::new("wl-paste")
                .args(["--no-newline", "--type", "text"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| o.stdout);
            if current.as_deref() == Some(value.as_bytes()) {
                let _ = Command::new("wl-copy")
                    .arg("--clear")
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            return;
        }
        if cx
            .read_from_clipboard()
            .and_then(|c| c.text())
            .is_some_and(|t| t == value)
        {
            cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CStr, c_char, c_void};

    const NS_UTF8_STRING_ENCODING: usize = 4;
    const PLAIN_TEXT: &str = "public.utf8-plain-text";
    const CONCEALED: &str = "org.nspasteboard.ConcealedType";
    const TRANSIENT: &str = "org.nspasteboard.TransientType";

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    struct Pool(*mut c_void);

    impl Pool {
        fn new() -> Self {
            Self(unsafe { objc_autoreleasePoolPush() })
        }
    }

    impl Drop for Pool {
        fn drop(&mut self) {
            unsafe { objc_autoreleasePoolPop(self.0) };
        }
    }

    unsafe fn class(name: &CStr) -> *mut c_void {
        unsafe { objc_getClass(name.as_ptr()) }
    }

    unsafe fn sel(name: &CStr) -> *mut c_void {
        unsafe { sel_registerName(name.as_ptr()) }
    }

    unsafe fn msg0_ptr(obj: *mut c_void, selector: &CStr) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, sel(selector)) }
    }

    unsafe fn msg0_isize(obj: *mut c_void, selector: &CStr) -> isize {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, sel(selector)) }
    }

    unsafe fn msg1_ptr(obj: *mut c_void, selector: &CStr, a: *mut c_void) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, sel(selector), a) }
    }

    unsafe fn msg1_bool(obj: *mut c_void, selector: &CStr, a: *mut c_void) -> bool {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i8 =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, sel(selector), a) != 0 }
    }

    unsafe fn msg2_bool(obj: *mut c_void, selector: &CStr, a: *mut c_void, b: *mut c_void) -> bool {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> i8 =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, sel(selector), a, b) != 0 }
    }

    /// Creates an autoreleased `NSString` from UTF-8 bytes (supports interior NULs).
    unsafe fn ns_string(s: &str) -> *mut c_void {
        let cls = unsafe { class(c"NSString") };
        let alloc = unsafe { msg0_ptr(cls, c"alloc") };
        let init: unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            *const c_void,
            usize,
            usize,
        ) -> *mut c_void = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        let obj = unsafe {
            init(
                alloc,
                sel(c"initWithBytes:length:encoding:"),
                s.as_ptr().cast(),
                s.len(),
                NS_UTF8_STRING_ENCODING,
            )
        };
        if obj.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { msg0_ptr(obj, c"autorelease") }
    }

    unsafe fn general_pasteboard() -> *mut c_void {
        let cls = unsafe { class(c"NSPasteboard") };
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { msg0_ptr(cls, c"generalPasteboard") }
    }

    /// Writes `value` to `pasteboard` atomically as one `NSPasteboardItem`.
    /// When `secret` is true, attaches `ConcealedType` and `TransientType` on the
    /// same item so clipboard managers never observe the value unmarked.
    unsafe fn write_pasteboard(pasteboard: *mut c_void, value: &str, secret: bool) -> bool {
        if pasteboard.is_null() {
            return false;
        }
        let item_cls = unsafe { class(c"NSPasteboardItem") };
        let array_cls = unsafe { class(c"NSArray") };
        if item_cls.is_null() || array_cls.is_null() {
            return false;
        }
        let item = unsafe { msg0_ptr(msg0_ptr(item_cls, c"alloc"), c"init") };
        if item.is_null() {
            return false;
        }
        let item = unsafe { msg0_ptr(item, c"autorelease") };
        let text = unsafe { ns_string(value) };
        let plain_type = unsafe { ns_string(PLAIN_TEXT) };
        if text.is_null() || plain_type.is_null() {
            return false;
        }
        if !unsafe { msg2_bool(item, c"setString:forType:", text, plain_type) } {
            return false;
        }
        if secret {
            let data_cls = unsafe { class(c"NSData") };
            let empty = unsafe { msg0_ptr(data_cls, c"data") };
            let concealed = unsafe { ns_string(CONCEALED) };
            let transient = unsafe { ns_string(TRANSIENT) };
            if empty.is_null() || concealed.is_null() || transient.is_null() {
                return false;
            }
            if !unsafe { msg2_bool(item, c"setData:forType:", empty, concealed) }
                || !unsafe { msg2_bool(item, c"setData:forType:", empty, transient) }
            {
                return false;
            }
        }
        let objects = unsafe { msg1_ptr(array_cls, c"arrayWithObject:", item) };
        if objects.is_null() {
            return false;
        }
        unsafe { msg0_isize(pasteboard, c"clearContents") };
        unsafe { msg1_bool(pasteboard, c"writeObjects:", objects) }
    }

    unsafe fn clear_pasteboard_if_still(pasteboard: *mut c_void, value: &str) {
        if pasteboard.is_null() {
            return;
        }
        let plain_type = unsafe { ns_string(PLAIN_TEXT) };
        let expected = unsafe { ns_string(value) };
        if plain_type.is_null() || expected.is_null() {
            return;
        }
        let current = unsafe { msg1_ptr(pasteboard, c"stringForType:", plain_type) };
        if !current.is_null() && unsafe { msg1_bool(current, c"isEqualToString:", expected) } {
            unsafe { msg0_isize(pasteboard, c"clearContents") };
        }
    }

    pub fn copy(value: &str, secret: bool) -> bool {
        let _pool = Pool::new();
        unsafe { write_pasteboard(general_pasteboard(), value, secret) }
    }

    pub fn clear_if_still(value: &str) {
        let _pool = Pool::new();
        unsafe { clear_pasteboard_if_still(general_pasteboard(), value) };
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        unsafe fn has_type(pasteboard: *mut c_void, ty: &str) -> bool {
            let types = unsafe { msg0_ptr(pasteboard, c"types") };
            let target = unsafe { ns_string(ty) };
            !types.is_null()
                && !target.is_null()
                && unsafe { msg1_bool(types, c"containsObject:", target) }
        }

        unsafe fn release_globally(pasteboard: *mut c_void) {
            let f: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                unsafe { std::mem::transmute(objc_msgSend as *const ()) };
            unsafe { f(pasteboard, sel(c"releaseGlobally")) };
        }

        #[test]
        fn secret_copy_marks_concealed_and_transient_and_clears_only_when_unchanged() {
            let _pool = Pool::new();
            let pb = unsafe { msg0_ptr(class(c"NSPasteboard"), c"pasteboardWithUniqueName") };
            assert!(!pb.is_null());

            assert!(unsafe { write_pasteboard(pb, "sentinel-secret", true) });
            assert!(unsafe { has_type(pb, PLAIN_TEXT) });
            assert!(unsafe { has_type(pb, CONCEALED) });
            assert!(unsafe { has_type(pb, TRANSIENT) });

            // Clearing with a different value leaves the pasteboard alone.
            unsafe { clear_pasteboard_if_still(pb, "something-else") };
            let plain = unsafe { msg1_ptr(pb, c"stringForType:", ns_string(PLAIN_TEXT)) };
            assert!(!plain.is_null());

            // Clearing with the same value empties it.
            unsafe { clear_pasteboard_if_still(pb, "sentinel-secret") };
            let plain = unsafe { msg1_ptr(pb, c"stringForType:", ns_string(PLAIN_TEXT)) };
            assert!(plain.is_null());

            // Non-secret copies are not marked concealed or transient.
            assert!(unsafe { write_pasteboard(pb, "public-user", false) });
            assert!(unsafe { has_type(pb, PLAIN_TEXT) });
            assert!(!unsafe { has_type(pb, CONCEALED) });
            assert!(!unsafe { has_type(pb, TRANSIENT) });

            unsafe { release_globally(pb) };
        }
    }
}
