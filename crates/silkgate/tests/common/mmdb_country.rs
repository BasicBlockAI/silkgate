//! Synthetic `MaxMind` DB v2 (`ip_version = 4`, `record_size = 24`) Country fixture builder
//! and polymorphic WASM Silent/Checkbox proof sealer for integration tests.

#![allow(dead_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use silkgate_proto::vm::{
    VmInputs, join_vm_program_words, seal_probe_telemetry, solve_checkbox_pow,
};
use silkgate_proto::wire::{CheckboxIntegrityFlags, CheckboxTelemetry, InputKind};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn encode_mmdb_string(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len < 29 {
        let len_u8 = u8::try_from(len).unwrap_or(0);
        out.push(0x40 | len_u8);
    } else {
        let extra = u8::try_from(len.saturating_sub(29)).unwrap_or(0);
        out.push(0x40 | 0x1d);
        out.push(extra);
    }
    out.extend_from_slice(bytes);
}

fn encode_mmdb_uint16(out: &mut Vec<u8>, val: u16) {
    if val == 0 {
        out.push(0xa0);
    } else if val <= 0x00ff {
        out.push(0xa1);
        out.push(u8::try_from(val).unwrap_or(0));
    } else {
        out.push(0xa2);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_mmdb_uint32(out: &mut Vec<u8>, val: u32) {
    let be = val.to_be_bytes();
    match be.iter().position(|&b| b != 0) {
        None => out.push(0xc0),
        Some(start) => {
            let slice = be.get(start..).unwrap_or(&[]);
            let len_u8 = u8::try_from(slice.len()).unwrap_or(0);
            out.push(0xc0 | len_u8);
            out.extend_from_slice(slice);
        }
    }
}

fn encode_mmdb_uint64(out: &mut Vec<u8>, val: u64) {
    let be = val.to_be_bytes();
    match be.iter().position(|&b| b != 0) {
        None => {
            out.push(0x00);
            out.push(2);
        }
        Some(start) => {
            let slice = be.get(start..).unwrap_or(&[]);
            let len_u8 = u8::try_from(slice.len()).unwrap_or(0);
            out.push(len_u8);
            out.push(2);
            out.extend_from_slice(slice);
        }
    }
}

#[derive(Clone, Copy)]
struct TrieNode {
    left: Option<NodeTarget>,
    right: Option<NodeTarget>,
}

#[derive(Clone, Copy)]
enum NodeTarget {
    Child(usize),
    DataOffset(u32),
}

/// Builds a minimal spec-compliant IPv4 `/8` `GeoLite2-Country` `.mmdb` image mapping `(first_octet, iso_code)`.
pub(crate) fn build_ipv4_slash8_country_mmdb(entries: &[(u8, &str)]) -> Vec<u8> {
    let mut nodes = vec![TrieNode {
        left: None,
        right: None,
    }];
    let mut data_section = Vec::new();

    for &(first_octet, iso_code) in entries {
        let mut encoded_record = Vec::new();
        encoded_record.push(0xe1);
        encode_mmdb_string(&mut encoded_record, "country");
        encoded_record.push(0xe1);
        encode_mmdb_string(&mut encoded_record, "iso_code");
        encode_mmdb_string(&mut encoded_record, iso_code);

        let data_offset = u32::try_from(data_section.len()).unwrap_or(0);
        data_section.extend_from_slice(&encoded_record);

        let mut current = 0_usize;
        for bit_pos in (0..8).rev() {
            let bit_is_one = ((first_octet >> bit_pos) & 1) == 1;
            if bit_pos == 0 {
                if let Some(node) = nodes.get_mut(current) {
                    if bit_is_one {
                        node.right = Some(NodeTarget::DataOffset(data_offset));
                    } else {
                        node.left = Some(NodeTarget::DataOffset(data_offset));
                    }
                }
            } else {
                let existing_child = nodes.get(current).and_then(|node| {
                    let slot = if bit_is_one { node.right } else { node.left };
                    match slot {
                        Some(NodeTarget::Child(idx)) => Some(idx),
                        _ => None,
                    }
                });
                let next_idx = if let Some(idx) = existing_child {
                    idx
                } else {
                    let new_idx = nodes.len();
                    nodes.push(TrieNode {
                        left: None,
                        right: None,
                    });
                    if let Some(node) = nodes.get_mut(current) {
                        if bit_is_one {
                            node.right = Some(NodeTarget::Child(new_idx));
                        } else {
                            node.left = Some(NodeTarget::Child(new_idx));
                        }
                    }
                    new_idx
                };
                current = next_idx;
            }
        }
    }

    let node_count = u32::try_from(nodes.len()).unwrap_or(0);
    let resolve_record = |target: Option<NodeTarget>| -> u32 {
        match target {
            None => node_count,
            Some(NodeTarget::Child(idx)) => u32::try_from(idx).unwrap_or(node_count),
            Some(NodeTarget::DataOffset(offset)) => node_count + 16 + offset,
        }
    };

    let mut image = Vec::new();
    for node in &nodes {
        let left_val = resolve_record(node.left).to_be_bytes();
        let right_val = resolve_record(node.right).to_be_bytes();
        image.extend_from_slice(left_val.get(1..4).unwrap_or(&[0, 0, 0]));
        image.extend_from_slice(right_val.get(1..4).unwrap_or(&[0, 0, 0]));
    }
    image.extend_from_slice(&[0_u8; 16]);
    image.extend_from_slice(&data_section);
    image.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    image.push(0xe9);
    encode_mmdb_string(&mut image, "binary_format_major_version");
    encode_mmdb_uint16(&mut image, 2);
    encode_mmdb_string(&mut image, "binary_format_minor_version");
    encode_mmdb_uint16(&mut image, 0);
    encode_mmdb_string(&mut image, "build_epoch");
    encode_mmdb_uint64(&mut image, 1_760_000_000);
    encode_mmdb_string(&mut image, "database_type");
    encode_mmdb_string(&mut image, "GeoLite2-Country");
    encode_mmdb_string(&mut image, "description");
    image.push(0xe1);
    encode_mmdb_string(&mut image, "en");
    encode_mmdb_string(&mut image, "SilkGate Country Policy E2E MMDB");
    encode_mmdb_string(&mut image, "ip_version");
    encode_mmdb_uint16(&mut image, 4);
    encode_mmdb_string(&mut image, "languages");
    image.push(0x01);
    image.push(4);
    encode_mmdb_string(&mut image, "en");
    encode_mmdb_string(&mut image, "node_count");
    encode_mmdb_uint32(&mut image, node_count);
    encode_mmdb_string(&mut image, "record_size");
    encode_mmdb_uint16(&mut image, 24);
    image
}

#[derive(Debug, Deserialize)]
pub(crate) struct BootPayload {
    pub(crate) token: String,
    pub(crate) level: u8,
    pub(crate) nonce_hex: String,
    pub(crate) mask_hex: String,
    pub(crate) map_hex: String,
    pub(crate) prog_lo_hex: String,
    pub(crate) prog_hi_hex: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyResponseJson {
    pub(crate) status: String,
    #[serde(rename = "challenge", default)]
    pub(crate) next: Option<BootPayload>,
}

pub(crate) fn parse_boot(html: &str) -> Result<BootPayload, Box<dyn Error + Send + Sync>> {
    let marker = "<script id=\"sg-boot\" type=\"application/json\">";
    let (_, after) = html.split_once(marker).ok_or("missing sg-boot script")?;
    let (json_part, _) = after
        .split_once("</script>")
        .ok_or("missing closing sg-boot tag")?;
    Ok(serde_json::from_str(json_part)?)
}

pub(crate) fn seal_boot_proof(
    boot: &BootPayload,
    solve_as_checkbox: bool,
    trajectory_hash: u64,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let nonce = u64::from_str_radix(&boot.nonce_hex, 16)?;
    let mask = u64::from_str_radix(&boot.mask_hex, 16)?;
    let map_u64 = u64::from_str_radix(&boot.map_hex, 16)?;
    let prog_lo = u64::from_str_radix(&boot.prog_lo_hex, 16)?;
    let prog_hi = u64::from_str_radix(&boot.prog_hi_hex, 16)?;
    let opcode_map = map_u64.to_le_bytes();
    let program = join_vm_program_words(prog_lo, prog_hi);

    let checkbox = solve_as_checkbox.then(|| CheckboxTelemetry {
        reaction_ms: 420,
        hold_ms: 72,
        hit_x_permille: 345,
        hit_y_permille: 580,
        coalesced_count: 6,
        approach_decel_score: 215,
        path_jitter_score: 82,
        integrity_flags: CheckboxIntegrityFlags::REQUIRED_BASE,
        pow_nonce: solve_checkbox_pow(nonce, &opcode_map),
        input_kind: InputKind::Mouse,
        trajectory_hash,
    });

    let sealed = seal_probe_telemetry(
        &opcode_map,
        &program,
        mask,
        VmInputs {
            nonce,
            probe_flags: 0,
            worker_xor_digest: 0,
            webgl_renderer_hash: 0xABCD_5678,
            webgl_float_packed: u32::from_be_bytes([3, 127, 127, 23]),
            layout_w1_milli_px: 12_500,
            layout_w2_milli_px: 25_000,
            checkbox,
        },
    );

    let mut hex_out = String::with_capacity(sealed.len() * 2);
    for &byte in &sealed {
        let _ = write!(hex_out, "{byte:02x}");
    }
    Ok(hex_out)
}

pub(crate) async fn spawn_echo_origin()
-> Result<(SocketAddr, watch::Sender<bool>), Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let path = req.uri().path();
                            let is_js = std::path::Path::new(path)
                                .extension()
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("js"));
                            let (mime, body) = if is_js {
                                ("application/javascript", format!("/* ORIGIN_JS:{path} */"))
                            } else {
                                ("text/html; charset=utf-8", format!("ORIGIN_OK:{path}"))
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, mime)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
                    });
                }
            }
        }
    });
    Ok((addr, shutdown_tx))
}

pub(crate) fn extract_pass_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .and_then(|pair| pair.strip_prefix("__sg_pass="))
        .map(str::to_owned)
}
