//! Simulated browser DOM, `WebGL`, and `WebWorker` environment for native `x86_64` unit testing of `silkgate-wasm`.

use std::cell::RefCell;

use silkgate_proto::wire::SEALED_TELEMETRY_LEN;

/// Configurable simulated browser environment for native unit testing of `silkgate-wasm`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Test mock mirrors independent browser DOM flags"
)]
#[derive(Debug, Clone)]
pub(crate) struct MockBrowserEnv {
    pub(crate) webdriver_truthy: bool,
    pub(crate) webdriver_own_prop: bool,
    pub(crate) getter_source: String,
    pub(crate) hw_concurrency: f64,
    pub(crate) platform: String,
    pub(crate) languages_joined: String,
    pub(crate) worker_reply: String,
    pub(crate) renderer: String,
    pub(crate) float_precision: f64,
    pub(crate) shader_4x4_works: bool,
    pub(crate) cdp_active: bool,
    pub(crate) flex_w1: f64,
    pub(crate) flex_w2: f64,
    pub(crate) emitted_worker_script: Vec<u8>,
    pub(crate) last_sealed: [u8; SEALED_TELEMETRY_LEN],
    pub(crate) last_sealed_bytes: Vec<u8>,
}

impl Default for MockBrowserEnv {
    fn default() -> Self {
        Self {
            webdriver_truthy: false,
            webdriver_own_prop: false,
            getter_source: String::from("function get webdriver() { [native code] }"),
            hw_concurrency: 8.0,
            platform: String::from("MacIntel"),
            languages_joined: String::from("en-US,en"),
            worker_reply: String::from("8|MacIntel|en-US,en|0|ANGLE (Apple, Apple M3, OpenGL 4.1)"),
            renderer: String::from("ANGLE (Apple, Apple M3, OpenGL 4.1)"),
            float_precision: 23.0,
            shader_4x4_works: true,
            cdp_active: false,
            flex_w1: 12.5,
            flex_w2: 25.0,
            emitted_worker_script: Vec::new(),
            last_sealed: [0_u8; SEALED_TELEMETRY_LEN],
            last_sealed_bytes: Vec::new(),
        }
    }
}

thread_local! {
    pub(crate) static MOCK_ENV: RefCell<MockBrowserEnv> = RefCell::new(MockBrowserEnv::default());
    static NEXT_SPAN_IDX: RefCell<u32> = const { RefCell::new(0) };
}

const H_NAV: u32 = 10;
const H_NAV_CTOR: u32 = 11;
const H_NAV_PROTO: u32 = 12;
const H_WD_VAL: u32 = 13;
const H_WD_GETTER: u32 = 14;
const H_HWC: u32 = 15;
const H_PLAT: u32 = 16;
const H_LANGS_ARR: u32 = 17;
const H_LANGS_STR: u32 = 18;
const H_DOC: u32 = 20;
const H_CANVAS: u32 = 21;
const H_GL: u32 = 22;
const H_DBG_EXT: u32 = 23;
const H_RENDERER_STR: u32 = 24;
const H_PREC_FMT: u32 = 25;
const H_PREC_RANGE: u32 = 26;
const H_PREC_VAL: u32 = 27;
const H_CONSOLE: u32 = 30;
const H_DIV: u32 = 40;
const H_SPAN_1: u32 = 41;
const H_SPAN_2: u32 = 42;
const H_STYLE: u32 = 43;
const H_RECT_1: u32 = 44;
const H_RECT_2: u32 = 45;
const H_WIDTH_1: u32 = 46;
const H_WIDTH_2: u32 = 47;

pub(crate) fn host_get(object_handle: u32, key: &[u8]) -> u32 {
    match (object_handle, key) {
        (1, b"navigator") => H_NAV,
        (1, b"Navigator") => H_NAV_CTOR,
        (H_NAV_CTOR, b"prototype") => H_NAV_PROTO,
        (H_NAV, b"webdriver") => H_WD_VAL,
        (H_NAV, b"hardwareConcurrency") => H_HWC,
        (H_NAV, b"platform") => H_PLAT,
        (H_NAV, b"languages") => H_LANGS_ARR,
        (1, b"document") => H_DOC,
        (1, b"console") => H_CONSOLE,
        (H_DIV | H_SPAN_1 | H_SPAN_2, b"style") => H_STYLE,
        (H_PREC_FMT, b"rangeMin" | b"rangeMax") => H_PREC_RANGE,
        (H_PREC_FMT, b"precision") => H_PREC_VAL,
        (H_RECT_1, b"width") => H_WIDTH_1,
        (H_RECT_2, b"width") => H_WIDTH_2,
        _ => 0,
    }
}

pub(crate) fn host_has_own(object_handle: u32, key: &[u8]) -> bool {
    if object_handle == H_NAV && key == b"webdriver" {
        return MOCK_ENV.with(|env| env.borrow().webdriver_own_prop);
    }
    false
}

pub(crate) fn host_desc_getter(object_handle: u32, key: &[u8]) -> u32 {
    if object_handle == H_NAV_PROTO && key == b"webdriver" {
        H_WD_GETTER
    } else {
        0
    }
}

pub(crate) fn host_set_str(_object_handle: u32, _key: &[u8], _value: &[u8]) {}

pub(crate) fn host_call0(target_handle: u32, method: &[u8]) -> u32 {
    match (target_handle, method) {
        (H_SPAN_1, b"getBoundingClientRect") => H_RECT_1,
        (H_SPAN_2, b"getBoundingClientRect") => H_RECT_2,
        (H_GL, b"createProgram") => 50,
        _ => 0,
    }
}

pub(crate) fn host_call1_str(target_handle: u32, method: &[u8], arg: &[u8]) -> u32 {
    match (target_handle, method, arg) {
        (H_LANGS_ARR, b"join", b",") => H_LANGS_STR,
        (H_DOC, b"createElement", b"canvas") => H_CANVAS,
        (H_DOC, b"createElement", b"div") => {
            NEXT_SPAN_IDX.with(|cell| *cell.borrow_mut() = 0);
            H_DIV
        }
        (H_DOC, b"createElement", b"span") => NEXT_SPAN_IDX.with(|cell| {
            let mut current = cell.borrow_mut();
            *current += 1;
            if *current == 1 { H_SPAN_1 } else { H_SPAN_2 }
        }),
        (H_CANVAS, b"getContext", b"webgl") => H_GL,
        (H_GL, b"getExtension", b"WEBGL_debug_renderer_info") => H_DBG_EXT,
        _ => 0,
    }
}

pub(crate) fn host_call1_handle(_target_handle: u32, _method: &[u8], arg_handle: u32) -> u32 {
    arg_handle
}

pub(crate) fn host_call1_i32(target_handle: u32, method: &[u8], arg: i32) -> u32 {
    if target_handle == H_GL && method == b"getParameter" && arg == 0x9246 {
        H_RENDERER_STR
    } else if target_handle == H_GL && method == b"createShader" {
        51
    } else {
        0
    }
}

pub(crate) fn host_call2_i32(target_handle: u32, method: &[u8], _first: i32, _second: i32) -> u32 {
    if target_handle == H_GL && method == b"getShaderPrecisionFormat" {
        H_PREC_FMT
    } else {
        0
    }
}

pub(crate) fn host_call2_handles(
    _target_handle: u32,
    _method: &[u8],
    _first_handle: u32,
    _second_handle: u32,
) -> u32 {
    0
}

pub(crate) fn host_call2_handle_str(
    _target_handle: u32,
    _method: &[u8],
    _arg_handle: u32,
    _str_arg: &[u8],
) -> u32 {
    0
}

pub(crate) fn host_read_utf8(value_handle: u32, dest: &mut [u8]) -> usize {
    MOCK_ENV.with(|cell| {
        let env = cell.borrow();
        let src = match value_handle {
            H_WD_GETTER => env.getter_source.as_bytes(),
            H_PLAT => env.platform.as_bytes(),
            H_LANGS_STR => env.languages_joined.as_bytes(),
            H_RENDERER_STR => env.renderer.as_bytes(),
            _ => &[],
        };
        let len = src.len().min(dest.len());
        if let (Some(out), Some(input)) = (dest.get_mut(..len), src.get(..len)) {
            out.copy_from_slice(input);
        }
        len
    })
}

pub(crate) fn host_read_f64(value_handle: u32) -> f64 {
    MOCK_ENV.with(|cell| {
        let env = cell.borrow();
        match value_handle {
            H_HWC => env.hw_concurrency,
            H_PREC_RANGE => 127.0,
            H_PREC_VAL => env.float_precision,
            H_WIDTH_1 => env.flex_w1,
            H_WIDTH_2 => env.flex_w2,
            _ => 0.0,
        }
    })
}

pub(crate) fn host_is_truthy(value_handle: u32) -> bool {
    if value_handle == H_WD_VAL {
        MOCK_ENV.with(|cell| cell.borrow().webdriver_truthy)
    } else {
        false
    }
}

pub(crate) fn host_cdp_getter_trap(_prop: &[u8], _sink_handle: u32, _method: &[u8]) -> bool {
    MOCK_ENV.with(|cell| cell.borrow().cdp_active)
}

pub(crate) fn host_gl_draw_quad4x4(
    _gl_handle: u32,
    _attr_loc: i32,
    out_rgba: &mut [u8; 64],
) -> bool {
    MOCK_ENV.with(|cell| {
        if !cell.borrow().shader_4x4_works {
            out_rgba.fill(0);
            return false;
        }
        for (index, [red, green, blue, alpha]) in
            out_rgba.as_chunks_mut::<4>().0.iter_mut().enumerate()
        {
            let seed = u8::try_from((index * 37 + 19) & 0xFF).unwrap_or(17);
            *red = seed;
            *green = seed.wrapping_mul(3);
            *blue = seed.wrapping_mul(7);
            *alpha = 255;
        }
        true
    })
}

pub(crate) fn host_set_worker_script(script: &[u8]) {
    MOCK_ENV.with(|cell| cell.borrow_mut().emitted_worker_script = script.to_vec());
}

pub(crate) fn host_read_worker_reply(dest: &mut [u8]) -> usize {
    MOCK_ENV.with(|cell| {
        let env = cell.borrow();
        let src = env.worker_reply.as_bytes();
        let len = src.len().min(dest.len());
        if let (Some(out), Some(input)) = (dest.get_mut(..len), src.get(..len)) {
            out.copy_from_slice(input);
        }
        len
    })
}

pub(crate) fn host_emit_sealed_proof(sealed: &[u8]) {
    MOCK_ENV.with(|cell| {
        let mut env = cell.borrow_mut();
        env.last_sealed_bytes = sealed.to_vec();
        if let Some(fixed) = sealed.first_chunk::<SEALED_TELEMETRY_LEN>() {
            env.last_sealed = *fixed;
        }
    });
}
