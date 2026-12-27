//! `#![no_std]` in-WASM execution of all 4 headless browser probes (`OffscreenCanvas`, `4x4` Shader, `CDP`, `Flexbox`).

use silkgate_proto::vm::VmInputs;
use silkgate_proto::wire::{CheckboxTelemetry, ProbeFlags};

use crate::host::{
    HANDLE_GLOBAL, HANDLE_MOUNT, HANDLE_NULL, host_call0, host_call1_handle, host_call1_i32,
    host_call1_str, host_call2_handle_str, host_call2_handles, host_call2_i32,
    host_cdp_getter_trap, host_desc_getter, host_get, host_gl_draw_quad4x4, host_has_own,
    host_is_truthy, host_read_f64, host_read_utf8, host_read_worker_reply, host_set_str,
};
use crate::strings::{
    S_ANGLE, S_APPEND_CHILD, S_ATTACH_SHADER, S_ATTR_P, S_BASIC_RENDER, S_CANVAS, S_COMMA,
    S_COMPILE_SHADER, S_CONSOLE, S_CREATE_ELEMENT, S_CREATE_PROGRAM, S_CREATE_SHADER, S_CSS_TEXT,
    S_DEBUG, S_DEBUG_RENDERER_EXT, S_DIV, S_DOCUMENT, S_ENABLE_ATTR_ARR, S_FLEX_1_CSS,
    S_FLEX_2_CSS, S_FLEX_CONTAINER_CSS, S_FRAG_SHADER_4X4, S_GET_ATTRIB_LOC,
    S_GET_BOUNDING_CLIENT_RECT, S_GET_CONTEXT, S_GET_EXTENSION, S_GET_PARAMETER,
    S_GET_SHADER_PRECISION, S_HW_CONCURRENCY, S_JOIN, S_LANGUAGES, S_LAVAPIPE, S_LINK_PROGRAM,
    S_LLVMPIPE, S_MESA_OFFSCREEN, S_NATIVE_CODE, S_NAVIGATOR, S_NAVIGATOR_CTOR, S_PLATFORM,
    S_PRECISION, S_PROTOTYPE, S_RANGE_MAX, S_RANGE_MIN, S_REMOVE, S_SHADER_SOURCE,
    S_SOFTWARE_RASTERIZER, S_SPAN, S_STACK, S_STYLE, S_SWIFTSHADER, S_USE_PROGRAM,
    S_VERTEX_SHADER_4X4, S_WEBDRIVER, S_WEBGL, S_WIDTH, contains_vault_substr, wipe_bytes,
    with_vault_str,
};

/// WebGL `UNMASKED_RENDERER_WEBGL` parameter constant (`WEBGL_debug_renderer_info`).
const GL_UNMASKED_RENDERER: i32 = 0x9246;
/// WebGL `FRAGMENT_SHADER` constant.
const GL_FRAGMENT_SHADER: i32 = 0x8B30;
/// WebGL `VERTEX_SHADER` constant.
const GL_VERTEX_SHADER: i32 = 0x8B31;
/// WebGL `HIGH_FLOAT` precision constant.
const GL_HIGH_FLOAT: i32 = 0x8DF2;

/// Streaming 32-bit `FNV-1a` hasher (`#![no_std]`, zero heap allocation).
struct Fnv1a32(u32);

impl Fnv1a32 {
    const fn new() -> Self {
        Self(0x811C_9DC5)
    }

    fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u32::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0193);
        }
    }

    fn update_u32_decimal(&mut self, mut val: u32) {
        if val == 0 {
            self.update(b"0");
            return;
        }
        let mut digits = [0_u8; 10];
        let mut pos = digits.len();
        while val > 0 && pos > 0 {
            pos -= 1;
            if let Some(slot) = digits.get_mut(pos) {
                *slot = b'0' + u8::try_from(val % 10).unwrap_or(0);
            }
            val /= 10;
        }
        if let Some(slice) = digits.get(pos..) {
            self.update(slice);
        }
    }

    const fn finish(self) -> u32 {
        self.0
    }
}

/// Executes all 4 browser probes inside WASM linear memory without any client-side `if is_bot` early exit.
pub fn collect_all_probes(nonce: u64, checkbox: Option<CheckboxTelemetry>) -> VmInputs {
    let mut flags = 0_u32;

    let mut main_renderer_buf = [0_u8; 192];
    let (gl_flags, main_renderer_len, webgl_renderer_hash, webgl_float_packed) =
        probe_webgl_and_shader_4x4(&mut main_renderer_buf);
    flags |= gl_flags;

    let main_renderer_slice = main_renderer_buf.get(..main_renderer_len).unwrap_or(&[]);
    let (navigator_flags, worker_xor_digest) = probe_navigator_and_worker(main_renderer_slice);
    flags |= navigator_flags;
    wipe_bytes(&mut main_renderer_buf);

    if probe_cdp_serialization_trap() {
        flags |= ProbeFlags::CDP_SIDE_CHANNEL;
    }

    let (layout_flags, layout_w1_milli_px, layout_w2_milli_px) = probe_flexbox_subpixel_layout();
    flags |= layout_flags;

    VmInputs {
        nonce,
        probe_flags: flags,
        worker_xor_digest,
        webgl_renderer_hash,
        webgl_float_packed,
        layout_w1_milli_px,
        layout_w2_milli_px,
        checkbox,
    }
}

fn is_software_renderer_str(slice: &[u8]) -> bool {
    contains_vault_substr(slice, &S_SWIFTSHADER)
        || contains_vault_substr(slice, &S_LLVMPIPE)
        || contains_vault_substr(slice, &S_LAVAPIPE)
        || contains_vault_substr(slice, &S_SOFTWARE_RASTERIZER)
        || contains_vault_substr(slice, &S_BASIC_RENDER)
        || contains_vault_substr(slice, &S_MESA_OFFSCREEN)
}

/// Probe 1: Main-thread `Navigator` + `WebGL` vs. dedicated `Blob WebWorker` (`navigator.languages` + `OffscreenCanvas`).
fn probe_navigator_and_worker(main_renderer: &[u8]) -> (u32, u32) {
    let mut flags = 0_u32;
    let navigator_handle = with_vault_str(&S_NAVIGATOR, |key| host_get(HANDLE_GLOBAL, key));
    if navigator_handle == HANDLE_NULL {
        return (
            ProbeFlags::WEBDRIVER | ProbeFlags::WORKER_MISMATCH,
            0xDEAD_0001,
        );
    }

    let (webdriver_truthy, webdriver_own_prop) = with_vault_str(&S_WEBDRIVER, |key| {
        let value_handle = host_get(navigator_handle, key);
        (
            host_is_truthy(value_handle),
            host_has_own(navigator_handle, key),
        )
    });
    if webdriver_truthy || webdriver_own_prop {
        flags |= ProbeFlags::WEBDRIVER;
    }

    let navigator_ctor = with_vault_str(&S_NAVIGATOR_CTOR, |key| host_get(HANDLE_GLOBAL, key));
    let navigator_proto = with_vault_str(&S_PROTOTYPE, |key| host_get(navigator_ctor, key));
    let getter_handle = with_vault_str(&S_WEBDRIVER, |key| host_desc_getter(navigator_proto, key));
    if getter_handle == HANDLE_NULL {
        flags |= ProbeFlags::WEBDRIVER;
    } else {
        let mut getter_buf = [0_u8; 96];
        let getter_len = host_read_utf8(getter_handle, &mut getter_buf);
        let getter_slice = getter_buf.get(..getter_len).unwrap_or(&[]);
        if !contains_vault_substr(getter_slice, &S_NATIVE_CODE) {
            flags |= ProbeFlags::WEBDRIVER;
        }
        wipe_bytes(&mut getter_buf);
    }

    let hardware_concurrency_f64 = with_vault_str(&S_HW_CONCURRENCY, |key| {
        host_read_f64(host_get(navigator_handle, key))
    });
    let hardware_concurrency = f64_to_u32_clamped(hardware_concurrency_f64);

    let mut platform_buf = [0_u8; 64];
    let platform_len = with_vault_str(&S_PLATFORM, |key| {
        host_read_utf8(host_get(navigator_handle, key), &mut platform_buf)
    });

    let languages_array = with_vault_str(&S_LANGUAGES, |key| host_get(navigator_handle, key));
    let languages_str_handle = if languages_array == HANDLE_NULL {
        HANDLE_NULL
    } else {
        with_vault_str(&S_JOIN, |method_key| {
            with_vault_str(&S_COMMA, |separator| {
                host_call1_str(languages_array, method_key, separator)
            })
        })
    };
    let mut languages_buf = [0_u8; 96];
    let languages_len = if languages_str_handle == HANDLE_NULL {
        0
    } else {
        host_read_utf8(languages_str_handle, &mut languages_buf)
    };

    let mut worker_buf = [0_u8; 320];
    let worker_len = host_read_worker_reply(&mut worker_buf);
    if worker_len == 0 {
        wipe_bytes(&mut platform_buf);
        wipe_bytes(&mut languages_buf);
        wipe_bytes(&mut worker_buf);
        flags |= ProbeFlags::WORKER_UNAVAILABLE;
        return (flags, 0xFFFF_FFFF);
    }

    let worker_slice = worker_buf.get(..worker_len).unwrap_or(&[]);
    let worker_gpu_renderer = extract_fifth_pipe_field(worker_slice);
    if !worker_gpu_renderer.is_empty() && is_software_renderer_str(worker_gpu_renderer) {
        flags |= ProbeFlags::SOFTWARE_WEBGL;
    }
    if fourth_pipe_field_is_one(worker_slice) {
        flags |= ProbeFlags::WEBDRIVER | ProbeFlags::WORKER_MISMATCH;
    }

    // Build expected main-thread digest `<cores>|<platform>|<languages>|<webdriver>|<renderer_if_worker_has_offscreen>`:
    let mut main_hasher = Fnv1a32::new();
    main_hasher.update_u32_decimal(hardware_concurrency);
    main_hasher.update(b"|");
    main_hasher.update(platform_buf.get(..platform_len).unwrap_or(&[]));
    main_hasher.update(b"|");
    main_hasher.update(languages_buf.get(..languages_len).unwrap_or(&[]));
    main_hasher.update(b"|");
    main_hasher.update(if webdriver_truthy { b"1|" } else { b"0|" });
    if !worker_gpu_renderer.is_empty() {
        main_hasher.update(main_renderer);
    }
    let main_digest = main_hasher.finish();

    let mut worker_hasher = Fnv1a32::new();
    worker_hasher.update(worker_slice);
    let xor_digest = main_digest ^ worker_hasher.finish();

    wipe_bytes(&mut platform_buf);
    wipe_bytes(&mut languages_buf);
    wipe_bytes(&mut worker_buf);

    if xor_digest != 0 {
        flags |= ProbeFlags::WORKER_MISMATCH;
    }
    (flags, xor_digest)
}

fn extract_fifth_pipe_field(raw: &[u8]) -> &[u8] {
    let mut pipes = 0_usize;
    for (idx, &b) in raw.iter().enumerate() {
        if b == b'|' {
            pipes += 1;
            if pipes == 4 {
                return raw.get(idx + 1..).unwrap_or(&[]);
            }
        }
    }
    &[]
}

fn fourth_pipe_field_is_one(raw: &[u8]) -> bool {
    let mut pipes = 0_usize;
    let mut start = 0_usize;
    for (idx, &b) in raw.iter().enumerate() {
        if b == b'|' {
            pipes += 1;
            if pipes == 3 {
                start = idx + 1;
            } else if pipes == 4 {
                return raw.get(start..idx) == Some(b"1");
            }
        }
    }
    false
}

/// Probe 2: `WebGL` software rasterizer scan + `HIGH_FLOAT` precision + `4x4` GLSL Shader `readPixels` audit.
fn probe_webgl_and_shader_4x4(renderer_out: &mut [u8; 192]) -> (u32, usize, u32, u32) {
    let document_handle = with_vault_str(&S_DOCUMENT, |key| host_get(HANDLE_GLOBAL, key));
    if document_handle == HANDLE_NULL {
        return (ProbeFlags::SOFTWARE_WEBGL, 0, 0, 0);
    }

    let canvas = with_vault_str(&S_CREATE_ELEMENT, |method_key| {
        with_vault_str(&S_CANVAS, |tag| {
            host_call1_str(document_handle, method_key, tag)
        })
    });
    let gl = with_vault_str(&S_GET_CONTEXT, |method_key| {
        with_vault_str(&S_WEBGL, |context_type| {
            host_call1_str(canvas, method_key, context_type)
        })
    });
    if gl == HANDLE_NULL {
        return (ProbeFlags::SOFTWARE_WEBGL, 0, 0, 0);
    }

    let mut flags = 0_u32;
    let mut hasher = Fnv1a32::new();
    let mut renderer_len = 0_usize;
    let mut claims_angle = false;

    let debug_renderer_ext = with_vault_str(&S_GET_EXTENSION, |method_key| {
        with_vault_str(&S_DEBUG_RENDERER_EXT, |ext_name| {
            host_call1_str(gl, method_key, ext_name)
        })
    });
    if debug_renderer_ext != HANDLE_NULL {
        let renderer_handle = with_vault_str(&S_GET_PARAMETER, |method_key| {
            host_call1_i32(gl, method_key, GL_UNMASKED_RENDERER)
        });
        renderer_len = host_read_utf8(renderer_handle, renderer_out);
        let renderer_slice = renderer_out.get(..renderer_len).unwrap_or(&[]);
        hasher.update(renderer_slice);

        if is_software_renderer_str(renderer_slice) {
            flags |= ProbeFlags::SOFTWARE_WEBGL;
        }
        claims_angle = contains_vault_substr(renderer_slice, &S_ANGLE);
    }

    // Execute real `4x4` GLSL floating-point fragment shader & inspect `readPixels` RGBA output!
    let mut rgba_64 = [0_u8; 64];
    let drew_ok = compile_and_draw_4x4_shader(gl, &mut rgba_64);
    let shader_pixels_valid = drew_ok && verify_4x4_shader_pixels(&rgba_64);
    if shader_pixels_valid {
        hasher.update(&rgba_64);
    } else {
        flags |= ProbeFlags::SHADER_FLOAT_MISMATCH;
    }
    wipe_bytes(&mut rgba_64);

    let precision_format_handle = with_vault_str(&S_GET_SHADER_PRECISION, |method_key| {
        host_call2_i32(gl, method_key, GL_FRAGMENT_SHADER, GL_HIGH_FLOAT)
    });
    let (range_min, range_max, float_precision) = if precision_format_handle == HANDLE_NULL {
        (0_u32, 0_u32, 0_u32)
    } else {
        let range_min_f64 = with_vault_str(&S_RANGE_MIN, |key| {
            host_read_f64(host_get(precision_format_handle, key))
        });
        let range_max_f64 = with_vault_str(&S_RANGE_MAX, |key| {
            host_read_f64(host_get(precision_format_handle, key))
        });
        let precision_f64 = with_vault_str(&S_PRECISION, |key| {
            host_read_f64(host_get(precision_format_handle, key))
        });
        (
            f64_to_u32_clamped(range_min_f64) & 0xFF,
            f64_to_u32_clamped(range_max_f64) & 0xFF,
            f64_to_u32_clamped(precision_f64) & 0xFF,
        )
    };

    if float_precision == 0 && claims_angle {
        flags |= ProbeFlags::SHADER_FLOAT_MISMATCH;
    }

    let shader_bit = u32::from(shader_pixels_valid) << 25;
    let packed =
        shader_bit | (1_u32 << 24) | (range_min << 16) | (range_max << 8) | float_precision;
    (flags, renderer_len, hasher.finish(), packed)
}

fn attach_gl_shader(gl: u32, program: u32, shader_type: i32, encrypted_glsl: &[u8]) {
    let shader = with_vault_str(&S_CREATE_SHADER, |m| host_call1_i32(gl, m, shader_type));
    if shader == HANDLE_NULL {
        return;
    }
    with_vault_str(&S_SHADER_SOURCE, |m| {
        with_vault_str(encrypted_glsl, |glsl| {
            let _ = host_call2_handle_str(gl, m, shader, glsl);
        });
    });
    with_vault_str(&S_COMPILE_SHADER, |m| {
        let _ = host_call1_handle(gl, m, shader);
    });
    with_vault_str(&S_ATTACH_SHADER, |m| {
        let _ = host_call2_handles(gl, m, program, shader);
    });
}

fn compile_and_draw_4x4_shader(gl: u32, rgba_out: &mut [u8; 64]) -> bool {
    let program = with_vault_str(&S_CREATE_PROGRAM, |m| host_call0(gl, m));
    if program == HANDLE_NULL {
        return false;
    }
    attach_gl_shader(gl, program, GL_VERTEX_SHADER, &S_VERTEX_SHADER_4X4);
    attach_gl_shader(gl, program, GL_FRAGMENT_SHADER, &S_FRAG_SHADER_4X4);
    with_vault_str(&S_LINK_PROGRAM, |m| {
        let _ = host_call1_handle(gl, m, program);
    });
    with_vault_str(&S_USE_PROGRAM, |m| {
        let _ = host_call1_handle(gl, m, program);
    });
    let loc_handle = with_vault_str(&S_GET_ATTRIB_LOC, |m| {
        with_vault_str(&S_ATTR_P, |attr| {
            host_call2_handle_str(gl, m, program, attr)
        })
    });
    #[expect(
        clippy::cast_possible_wrap,
        reason = "WebGL attribute slot fits in small i32"
    )]
    let attr_loc = f64_to_u32_clamped(host_read_f64(loc_handle)) as i32;
    with_vault_str(&S_ENABLE_ATTR_ARR, |m| {
        let _ = host_call1_i32(gl, m, attr_loc);
    });
    host_gl_draw_quad4x4(gl, attr_loc, rgba_out)
}

fn verify_4x4_shader_pixels(rgba: &[u8; 64]) -> bool {
    let mut distinct_r_mask = 0_u16;
    for &[r, _g, _b, a] in rgba.as_chunks::<4>().0 {
        if a != 255 {
            return false;
        }
        distinct_r_mask |= 1_u16 << (r >> 4);
    }
    // `fract(sin(gl_FragCoord) * 43758.5453)` across 16 coordinates spans multiple upper nibbles; flat/zero mock fills <= 1!
    distinct_r_mask.count_ones() >= 4
}

/// Probe 3: Chrome `DevTools` Protocol (`CDP`) `Runtime` object serialization getter trap.
fn probe_cdp_serialization_trap() -> bool {
    let console_h = with_vault_str(&S_CONSOLE, |k| host_get(HANDLE_GLOBAL, k));
    if console_h == HANDLE_NULL {
        return false;
    }
    with_vault_str(&S_STACK, |prop| {
        with_vault_str(&S_DEBUG, |method| {
            host_cdp_getter_trap(prop, console_h, method)
        })
    })
}

/// Probe 4: Native C++ `ShadowRoot + Flexbox` `37.5px` (`1:2` -> `12.5px` + `25.0px`) sub-pixel geometry audit.
fn probe_flexbox_subpixel_layout() -> (u32, u32, u32) {
    let document_handle = with_vault_str(&S_DOCUMENT, |key| host_get(HANDLE_GLOBAL, key));
    if document_handle == HANDLE_NULL || HANDLE_MOUNT == HANDLE_NULL {
        return (ProbeFlags::LAYOUT_QUIRK_FAIL, 0, 0);
    }

    let container = with_vault_str(&S_CREATE_ELEMENT, |method_key| {
        with_vault_str(&S_DIV, |tag| {
            host_call1_str(document_handle, method_key, tag)
        })
    });
    let child_1 = with_vault_str(&S_CREATE_ELEMENT, |method_key| {
        with_vault_str(&S_SPAN, |tag| {
            host_call1_str(document_handle, method_key, tag)
        })
    });
    let child_2 = with_vault_str(&S_CREATE_ELEMENT, |method_key| {
        with_vault_str(&S_SPAN, |tag| {
            host_call1_str(document_handle, method_key, tag)
        })
    });

    set_element_css(container, &S_FLEX_CONTAINER_CSS);
    set_element_css(child_1, &S_FLEX_1_CSS);
    set_element_css(child_2, &S_FLEX_2_CSS);

    with_vault_str(&S_APPEND_CHILD, |method_key| {
        let _ = host_call1_handle(container, method_key, child_1);
        let _ = host_call1_handle(container, method_key, child_2);
        let _ = host_call1_handle(HANDLE_MOUNT, method_key, container);
    });

    let w1_px = measure_element_width(child_1);
    let w2_px = measure_element_width(child_2);

    with_vault_str(&S_REMOVE, |method_key| {
        let _ = host_call0(container, method_key);
    });

    let w1_milli = f64_to_u32_clamped(w1_px * 1_000.0);
    let w2_milli = f64_to_u32_clamped(w2_px * 1_000.0);
    let sum_milli = w1_milli.saturating_add(w2_milli);

    // Tolerates +-1.2px sub-pixel device-pixel snapping across 50%..200% browser zoom levels while
    // rejecting non-browser DOM emulators (JSDOM / HappyDOM / LinkeDOM) that report 0px.
    let geometry_valid = (11_300..=13_700).contains(&w1_milli)
        && (22_600..=27_400).contains(&w2_milli)
        && (36_000..=39_000).contains(&sum_milli);

    let flag = if geometry_valid {
        0
    } else {
        ProbeFlags::LAYOUT_QUIRK_FAIL
    };
    (flag, w1_milli, w2_milli)
}

fn set_element_css(element_handle: u32, encrypted_css: &[u8]) {
    let style_handle = with_vault_str(&S_STYLE, |key| host_get(element_handle, key));
    with_vault_str(&S_CSS_TEXT, |prop| {
        with_vault_str(encrypted_css, |css| host_set_str(style_handle, prop, css));
    });
}

fn measure_element_width(element_handle: u32) -> f64 {
    let rect_handle = with_vault_str(&S_GET_BOUNDING_CLIENT_RECT, |method_key| {
        host_call0(element_handle, method_key)
    });
    with_vault_str(&S_WIDTH, |key| host_read_f64(host_get(rect_handle, key)))
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped to non-negative finite 0.0..=1_000_000_000.0 before u32 conversion"
)]
fn f64_to_u32_clamped(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    if val >= 1_000_000_000.0 {
        return 1_000_000_000;
    }
    (val + 0.5) as u32
}
