//! Compile-time stream-encrypted probe string vault and immediate linear-memory wipe helpers.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use silkgate_proto::vm::{apply_stream_mask, encrypt_const_bytes};

/// Static compile-time domain key ensuring `.wasm` `.rodata` contains zero plaintext ASCII probe literals.
pub const VAULT_KEY: u64 = 0x5347_5741_534D_5632;

/// Overwrites `buf` with zeros and blocks LLVM dead-store elimination via `black_box` + `SeqCst` compiler fence.
#[inline(never)]
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn decrypt_vault_slice<'a>(cipher: &[u8], scratch: &'a mut [u8; 320]) -> &'a [u8] {
    let len = cipher.len().min(scratch.len());
    for (dst, &src) in scratch.iter_mut().zip(cipher.iter()) {
        *dst = src;
    }
    if let Some(dst) = scratch.get_mut(..len) {
        apply_stream_mask(dst, VAULT_KEY);
        return dst;
    }
    &[]
}

/// Decrypts a compile-time encrypted literal onto a fixed WASM stack buffer, invokes `f`, and wipes it immediately.
pub fn with_vault_str<R>(cipher: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    let mut scratch = [0_u8; 320];
    let result = f(decrypt_vault_slice(cipher, &mut scratch));
    wipe_bytes(&mut scratch);
    result
}

/// Checks whether `haystack` contains the compile-time encrypted `needle`, wiping `needle` immediately.
#[must_use]
#[inline(never)]
pub fn contains_vault_substr(haystack: &[u8], encrypted_needle: &[u8]) -> bool {
    with_vault_str(encrypted_needle, |needle| {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    })
}

macro_rules! vault_lit {
    ($name:ident, $lit:expr) => {
        pub const $name: [u8; $lit.len()] = encrypt_const_bytes($lit, VAULT_KEY);
    };
}

vault_lit!(S_NAVIGATOR, b"navigator");
vault_lit!(S_NAVIGATOR_CTOR, b"Navigator");
vault_lit!(S_PROTOTYPE, b"prototype");
vault_lit!(S_WEBDRIVER, b"webdriver");
vault_lit!(S_NATIVE_CODE, b"[native code]");
vault_lit!(S_HW_CONCURRENCY, b"hardwareConcurrency");
vault_lit!(S_PLATFORM, b"platform");
vault_lit!(S_LANGUAGES, b"languages");
vault_lit!(S_JOIN, b"join");
vault_lit!(S_COMMA, b",");

vault_lit!(S_DOCUMENT, b"document");
vault_lit!(S_CREATE_ELEMENT, b"createElement");
vault_lit!(S_CANVAS, b"canvas");
vault_lit!(S_GET_CONTEXT, b"getContext");
vault_lit!(S_WEBGL, b"webgl");
vault_lit!(S_GET_EXTENSION, b"getExtension");
vault_lit!(S_DEBUG_RENDERER_EXT, b"WEBGL_debug_renderer_info");
vault_lit!(S_GET_PARAMETER, b"getParameter");
vault_lit!(S_GET_SHADER_PRECISION, b"getShaderPrecisionFormat");
vault_lit!(S_RANGE_MIN, b"rangeMin");
vault_lit!(S_RANGE_MAX, b"rangeMax");
vault_lit!(S_PRECISION, b"precision");

vault_lit!(
    S_VERTEX_SHADER_4X4,
    b"attribute vec2 p;void main(){gl_Position=vec4(p,0,1);}"
);
vault_lit!(
    S_FRAG_SHADER_4X4,
    b"precision highp float;void main(){float v=sin(gl_FragCoord.x*12.9898+gl_FragCoord.y*78.233)*43758.5453;gl_FragColor=vec4(fract(v),fract(v*1.7),fract(v*2.3),1.0);}"
);
vault_lit!(S_CREATE_SHADER, b"createShader");
vault_lit!(S_SHADER_SOURCE, b"shaderSource");
vault_lit!(S_COMPILE_SHADER, b"compileShader");
vault_lit!(S_CREATE_PROGRAM, b"createProgram");
vault_lit!(S_ATTACH_SHADER, b"attachShader");
vault_lit!(S_LINK_PROGRAM, b"linkProgram");
vault_lit!(S_USE_PROGRAM, b"useProgram");
vault_lit!(S_GET_ATTRIB_LOC, b"getAttribLocation");
vault_lit!(S_ENABLE_ATTR_ARR, b"enableVertexAttribArray");
vault_lit!(S_ATTR_P, b"p");

vault_lit!(S_SWIFTSHADER, b"SwiftShader");
vault_lit!(S_LLVMPIPE, b"llvmpipe");
vault_lit!(S_LAVAPIPE, b"lavapipe");
vault_lit!(S_SOFTWARE_RASTERIZER, b"Software Rasterizer");
vault_lit!(S_BASIC_RENDER, b"Microsoft Basic Render");
vault_lit!(S_MESA_OFFSCREEN, b"Mesa OffScreen");
vault_lit!(S_ANGLE, b"ANGLE");

vault_lit!(S_CONSOLE, b"console");
vault_lit!(S_DEBUG, b"debug");
vault_lit!(S_STACK, b"stack");

vault_lit!(S_DIV, b"div");
vault_lit!(S_SPAN, b"span");
vault_lit!(S_STYLE, b"style");
vault_lit!(S_CSS_TEXT, b"cssText");
vault_lit!(
    S_FLEX_CONTAINER_CSS,
    b"display:flex;width:37.5px;position:fixed;visibility:hidden;padding:0;border:0"
);
vault_lit!(S_FLEX_1_CSS, b"flex:1;min-width:0");
vault_lit!(S_FLEX_2_CSS, b"flex:2;min-width:0");
vault_lit!(S_APPEND_CHILD, b"appendChild");
vault_lit!(S_GET_BOUNDING_CLIENT_RECT, b"getBoundingClientRect");
vault_lit!(S_WIDTH, b"width");
vault_lit!(S_REMOVE, b"remove");

vault_lit!(
    S_WORKER_SCRIPT,
    b"onmessage=()=>{let r=\"\";try{const g=new OffscreenCanvas(4,4).getContext(\"webgl\"),d=g&&g.getExtension(\"WEBGL_debug_renderer_info\");r=d?\"\"+(g.getParameter(37446)||\"\"):\"\"}catch{}postMessage([navigator.hardwareConcurrency||0,navigator.platform||\"\",(navigator.languages||[]).join(\",\"),navigator.webdriver?1:0,r].join(\"|\"))}"
);
