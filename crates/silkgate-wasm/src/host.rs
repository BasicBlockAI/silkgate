//! Generic object-handle reflection FFI bindings (`wasm32` imports + native host test harness).

/// Reserved handle representing `null` or `undefined`.
pub const HANDLE_NULL: u32 = 0;

/// Pre-seeded handle pointing to `globalThis` (`window`).
pub const HANDLE_GLOBAL: u32 = 1;

/// Pre-seeded handle pointing to the closed Shadow-DOM mount element.
pub const HANDLE_MOUNT: u32 = 2;

#[cfg(target_arch = "wasm32")]
mod imp {
    use crate::strings::wipe_bytes;

    const CALL_NO_ARGS: u32 = 0;
    const CALL_UTF8_ARG: u32 = 1;
    const CALL_HANDLE_ARG: u32 = 2;
    const CALL_I32_ARG: u32 = 3;
    const CALL_TWO_I32_ARGS: u32 = 4;
    const CALL_TWO_HANDLES: u32 = 5;
    const CALL_HANDLE_AND_UTF8: u32 = 6;

    // SAFETY: External host reflection functions provided by the minimal JS bridge under module `"sg"`.
    // Short opaque `link_name` slots avoid leaking plaintext probe hints in the `.wasm` import table.
    // Every pointer/length pair references a live stack slice within WASM linear memory for the duration of the call.
    #[expect(
        unsafe_code,
        reason = "Edition 2024 requires unsafe extern blocks for WebAssembly host imports"
    )]
    #[link(wasm_import_module = "sg")]
    unsafe extern "C" {
        #[link_name = "a"]
        unsafe fn h_get(obj: u32, key_ptr: *const u8, key_len: usize) -> u32;
        #[link_name = "b"]
        unsafe fn h_has_own(obj: u32, key_ptr: *const u8, key_len: usize) -> u32;
        #[link_name = "c"]
        unsafe fn h_desc_getter(obj: u32, key_ptr: *const u8, key_len: usize) -> u32;
        #[link_name = "d"]
        unsafe fn h_set_str(
            obj: u32,
            key_ptr: *const u8,
            key_len: usize,
            val_ptr: *const u8,
            val_len: usize,
        );
        #[link_name = "e"]
        unsafe fn h_call(
            this_h: u32,
            fn_ptr: *const u8,
            fn_len: usize,
            mode: u32,
            extra: u32,
            first: i32,
            second: i32,
        ) -> u32;
        #[link_name = "f"]
        unsafe fn h_to_str(h: u32, dst_ptr: *mut u8, dst_cap: usize) -> usize;
        #[link_name = "g"]
        unsafe fn h_to_f64(h: u32) -> f64;
        #[link_name = "h"]
        unsafe fn h_truthy(h: u32) -> u32;
        #[link_name = "i"]
        unsafe fn h_cdp_trap(
            prop_ptr: *const u8,
            prop_len: usize,
            sink_h: u32,
            fn_ptr: *const u8,
            fn_len: usize,
        ) -> u32;
        #[link_name = "j"]
        unsafe fn h_gl_draw_quad4x4(gl_h: u32, attr_loc: i32, out_rgba64_ptr: *mut u8) -> u32;
        #[link_name = "k"]
        unsafe fn h_set_worker_blob(src_ptr: *const u8, src_len: usize);
        #[link_name = "l"]
        unsafe fn h_read_worker(dst_ptr: *mut u8, dst_cap: usize) -> usize;
        #[link_name = "m"]
        unsafe fn h_write_sealed_hex(src_ptr: *const u8, src_len: usize);
    }

    pub(crate) fn host_get(object_handle: u32, key: &[u8]) -> u32 {
        // SAFETY: `key` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_get(object_handle, key.as_ptr(), key.len())
        }
    }

    pub(crate) fn host_has_own(object_handle: u32, key: &[u8]) -> bool {
        // SAFETY: `key` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_has_own(object_handle, key.as_ptr(), key.len()) != 0
        }
    }

    pub(crate) fn host_desc_getter(object_handle: u32, key: &[u8]) -> u32 {
        // SAFETY: `key` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_desc_getter(object_handle, key.as_ptr(), key.len())
        }
    }

    pub(crate) fn host_set_str(object_handle: u32, key: &[u8], value: &[u8]) {
        // SAFETY: `key` and `value` are valid live slices in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slices")]
        unsafe {
            h_set_str(
                object_handle,
                key.as_ptr(),
                key.len(),
                value.as_ptr(),
                value.len(),
            );
        }
    }

    pub(crate) fn host_call0(target_handle: u32, method: &[u8]) -> u32 {
        // SAFETY: `method` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_NO_ARGS,
                0,
                0,
                0,
            )
        }
    }

    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation,
        reason = "WASM32 linear memory pointers and slice lengths fit within non-negative i32"
    )]
    pub(crate) fn host_call1_str(target_handle: u32, method: &[u8], arg: &[u8]) -> u32 {
        // SAFETY: `method` and `arg` are valid live slices in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slices")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_UTF8_ARG,
                0,
                arg.as_ptr() as usize as i32,
                arg.len() as i32,
            )
        }
    }

    #[expect(
        clippy::cast_possible_wrap,
        reason = "host handle indices are small non-negative integers"
    )]
    pub(crate) fn host_call1_handle(target_handle: u32, method: &[u8], arg_handle: u32) -> u32 {
        // SAFETY: `method` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_HANDLE_ARG,
                0,
                arg_handle as i32,
                0,
            )
        }
    }

    pub(crate) fn host_call1_i32(target_handle: u32, method: &[u8], arg: i32) -> u32 {
        // SAFETY: `method` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_I32_ARG,
                0,
                arg,
                0,
            )
        }
    }

    pub(crate) fn host_call2_i32(
        target_handle: u32,
        method: &[u8],
        first_arg: i32,
        second_arg: i32,
    ) -> u32 {
        // SAFETY: `method` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_TWO_I32_ARGS,
                0,
                first_arg,
                second_arg,
            )
        }
    }

    #[expect(
        clippy::cast_possible_wrap,
        reason = "host handle indices are small non-negative integers"
    )]
    pub(crate) fn host_call2_handles(
        target_handle: u32,
        method: &[u8],
        first_handle: u32,
        second_handle: u32,
    ) -> u32 {
        // SAFETY: `method` is a valid live slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_TWO_HANDLES,
                0,
                first_handle as i32,
                second_handle as i32,
            )
        }
    }

    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_possible_truncation,
        reason = "WASM32 linear memory pointers and slice lengths fit within non-negative i32"
    )]
    pub(crate) fn host_call2_handle_str(
        target_handle: u32,
        method: &[u8],
        arg_handle: u32,
        str_arg: &[u8],
    ) -> u32 {
        // SAFETY: `method` and `str_arg` are valid live slices in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slices")]
        unsafe {
            h_call(
                target_handle,
                method.as_ptr(),
                method.len(),
                CALL_HANDLE_AND_UTF8,
                arg_handle,
                str_arg.as_ptr() as usize as i32,
                str_arg.len() as i32,
            )
        }
    }

    pub(crate) fn host_read_utf8(value_handle: u32, dest: &mut [u8]) -> usize {
        // SAFETY: `dest` is a valid mutable stack buffer in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid buffer")]
        let written = unsafe { h_to_str(value_handle, dest.as_mut_ptr(), dest.len()) };
        written.min(dest.len())
    }

    pub(crate) fn host_read_f64(value_handle: u32) -> f64 {
        // SAFETY: primitive integer handle argument.
        #[expect(unsafe_code, reason = "calling WASM host import")]
        unsafe {
            h_to_f64(value_handle)
        }
    }

    pub(crate) fn host_is_truthy(value_handle: u32) -> bool {
        // SAFETY: primitive integer handle argument.
        #[expect(unsafe_code, reason = "calling WASM host import")]
        unsafe {
            h_truthy(value_handle) != 0
        }
    }

    pub(crate) fn host_cdp_getter_trap(prop: &[u8], sink_handle: u32, method: &[u8]) -> bool {
        // SAFETY: `prop` and `method` are valid live slices in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slices")]
        unsafe {
            h_cdp_trap(
                prop.as_ptr(),
                prop.len(),
                sink_handle,
                method.as_ptr(),
                method.len(),
            ) != 0
        }
    }

    pub(crate) fn host_gl_draw_quad4x4(
        gl_handle: u32,
        attr_loc: i32,
        out_rgba: &mut [u8; 64],
    ) -> bool {
        // SAFETY: `out_rgba` (64 bytes) is a valid live stack slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid buffer")]
        unsafe {
            h_gl_draw_quad4x4(gl_handle, attr_loc, out_rgba.as_mut_ptr()) != 0
        }
    }

    pub(crate) fn host_set_worker_script(script: &[u8]) {
        // SAFETY: `script` is a valid live stack slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_set_worker_blob(script.as_ptr(), script.len());
        }
    }

    pub(crate) fn host_read_worker_reply(dest: &mut [u8]) -> usize {
        // SAFETY: `dest` is a valid mutable stack buffer in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid buffer")]
        let written = unsafe { h_read_worker(dest.as_mut_ptr(), dest.len()) };
        written.min(dest.len())
    }

    const fn nibble_to_hex(nibble: u8) -> u8 {
        if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        }
    }

    pub(crate) fn host_emit_sealed_proof(sealed: &[u8]) {
        let mut hex_pairs = [[0_u8; 2]; 64];
        let count = sealed.len().min(hex_pairs.len());
        for (&byte, [hi, lo]) in sealed.iter().zip(hex_pairs.iter_mut()) {
            *hi = nibble_to_hex(byte >> 4);
            *lo = nibble_to_hex(byte & 0x0F);
        }
        let hex_bytes = hex_pairs.as_flattened();
        // SAFETY: `hex_bytes[..count * 2]` is a live stack slice in WASM linear memory.
        #[expect(unsafe_code, reason = "calling WASM host import with valid slice")]
        unsafe {
            h_write_sealed_hex(hex_bytes.as_ptr(), count * 2);
        }
        wipe_bytes(hex_pairs.as_flattened_mut());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[path = "host_mock.rs"]
pub(crate) mod imp;

pub(crate) use imp::{
    host_call0, host_call1_handle, host_call1_i32, host_call1_str, host_call2_handle_str,
    host_call2_handles, host_call2_i32, host_cdp_getter_trap, host_desc_getter,
    host_emit_sealed_proof, host_get, host_gl_draw_quad4x4, host_has_own, host_is_truthy,
    host_read_f64, host_read_utf8, host_read_worker_reply, host_set_str, host_set_worker_script,
};
