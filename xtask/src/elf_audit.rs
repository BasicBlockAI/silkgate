//! Post-link `ELF64` metadata scrubbing, section auditing, and embedded path/toolchain leak scanner.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Maximum stripped release binary size budget (`< 10 MB` / `< 10 MiB` blocker threshold).
pub(crate) const MAX_RELEASE_BINARY_BYTES: u64 = 10_000_000;

/// Forbidden byte sequences that must never remain inside a hardened release `silkgate` binary.
const FORBIDDEN_RELEASE_BINARY_LEAKS: &[&[u8]] = &[
    b"/home/ubuntu",
    b"/home/runner",
    b"/root/",
    b"/usr/local/cargo",
    b"/build/silkgate-workspace",
    b".cargo/registry",
    b".cargo/git",
    b"index.crates.io-",
    b"crates/silkgate",
    b"crates/silkgate-proto",
    b"crates/silkgate-wasm",
    b"proxy/fcrdns.rs",
    b"proxy/handlers.rs",
    b"proxy/upstream_tls.rs",
    b"core/challenge.rs",
    b"core/cookie.rs",
    b"admin/credentials.rs",
    b"tokio-1.",
    b"rustls-0.",
    b"hyper-1.",
    b"aws-lc-rs-1.",
    b"maxminddb-0.",
    b"hickory-resolver-0.",
    b"GCC: (",
    b"clang version ",
    b"rustc version ",
];

/// Resolves an LLVM binutil bundled with the active Rust toolchain (`llvm-tools`), falling back to `PATH`.
pub(crate) fn resolve_llvm_or_system_tool(llvm_name: &str, gnu_name: &str) -> PathBuf {
    if let Ok(output) = Command::new("rustc")
        .args(["--print", "target-libdir"])
        .output()
        && output.status.success()
        && let Ok(libdir) = std::str::from_utf8(&output.stdout)
        && let Some(parent) = Path::new(libdir.trim()).parent()
    {
        let bundled = parent.join("bin").join(llvm_name);
        if bundled.is_file() {
            return bundled;
        }
    }

    if Command::new(llvm_name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
    {
        return PathBuf::from(llvm_name);
    }

    PathBuf::from(gnu_name)
}

/// Strips non-essential `ELF` sections (`.comment`, `.note.gnu.build-id`) and symbol tables post-link.
pub(crate) fn scrub_elf_metadata_sections(bin_path: &Path) -> Result<(), Box<dyn Error>> {
    let head = fs::read(bin_path)?;
    if head.first_chunk::<4>() != Some(b"\x7fELF") {
        return Ok(());
    }

    let objcopy = resolve_llvm_or_system_tool("llvm-objcopy", "objcopy");
    let objcopy_status = Command::new(&objcopy)
        .args([
            "--remove-section=.comment",
            "--remove-section=.note.gnu.build-id",
        ])
        .arg(bin_path)
        .status()?;
    if !objcopy_status.success() {
        return Err(format!(
            "`{}` failed on `{}` with status {objcopy_status}",
            objcopy.display(),
            bin_path.display()
        )
        .into());
    }

    let strip = resolve_llvm_or_system_tool("llvm-strip", "strip");
    let strip_status = Command::new(&strip)
        .arg("--strip-all")
        .arg(bin_path)
        .status()?;
    if !strip_status.success() {
        return Err(format!(
            "`{}` failed on `{}` with status {strip_status}",
            strip.display(),
            bin_path.display()
        )
        .into());
    }
    Ok(())
}

/// Audits the final release binary for size budget, scrubbed `ELF64` sections, and zero embedded path/compiler leaks.
pub(crate) fn verify_hardened_release_binary(
    root: &Path,
    bin_path: &Path,
) -> Result<u64, Box<dyn Error>> {
    let bytes = fs::read(bin_path)?;
    verify_hardened_release_bytes(root, bin_path, &bytes)
}

pub(crate) fn verify_hardened_release_bytes(
    root: &Path,
    bin_path: &Path,
    bytes: &[u8],
) -> Result<u64, Box<dyn Error>> {
    let size = u64::try_from(bytes.len())?;
    if size > MAX_RELEASE_BINARY_BYTES {
        return Err(format!(
            "release binary `{}` exceeded 10 MB budget: {size} > {MAX_RELEASE_BINARY_BYTES} bytes",
            bin_path.display()
        )
        .into());
    }

    if bytes.first_chunk::<4>() == Some(b"\x7fELF") {
        assert_scrubbed_elf64_sections(bytes)?;
    }
    assert_zero_embedded_metadata_leaks(root, bytes)?;
    Ok(size)
}

fn read_le_u16(buffer: &[u8], offset: usize) -> Option<u16> {
    let slice = buffer.get(offset..offset.checked_add(2)?)?;
    let chunk: &[u8; 2] = slice.first_chunk::<2>()?;
    Some(u16::from_le_bytes(*chunk))
}

fn read_le_u32(buffer: &[u8], offset: usize) -> Option<u32> {
    let slice = buffer.get(offset..offset.checked_add(4)?)?;
    let chunk: &[u8; 4] = slice.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*chunk))
}

fn read_le_u64(buffer: &[u8], offset: usize) -> Option<u64> {
    let slice = buffer.get(offset..offset.checked_add(8)?)?;
    let chunk: &[u8; 8] = slice.first_chunk::<8>()?;
    Some(u64::from_le_bytes(*chunk))
}

pub(crate) fn assert_scrubbed_elf64_sections(bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    // Only parse little-endian 64-bit ELF (`EI_CLASS == 2`, `EI_DATA == 1`).
    if bytes.get(4).copied() != Some(2) || bytes.get(5).copied() != Some(1) {
        return Ok(());
    }

    let section_table_offset =
        usize::try_from(read_le_u64(bytes, 40).ok_or("truncated ELF64 e_shoff")?)?;
    let section_entry_size =
        usize::from(read_le_u16(bytes, 58).ok_or("truncated ELF64 e_shentsize")?);
    let section_count = usize::from(read_le_u16(bytes, 60).ok_or("truncated ELF64 e_shnum")?);
    let string_table_index =
        usize::from(read_le_u16(bytes, 62).ok_or("truncated ELF64 e_shstrndx")?);
    if section_table_offset == 0
        || section_count == 0
        || string_table_index >= section_count
        || section_entry_size < 64
    {
        return Ok(());
    }

    let string_header_offset = section_table_offset
        .checked_add(
            string_table_index
                .checked_mul(section_entry_size)
                .ok_or("ELF64 shstrndx overflow")?,
        )
        .ok_or("ELF64 shstrtab header offset overflow")?;
    let string_table_offset = usize::try_from(
        read_le_u64(bytes, string_header_offset.saturating_add(24))
            .ok_or("truncated shstrtab offset")?,
    )?;
    let string_table_len = usize::try_from(
        read_le_u64(bytes, string_header_offset.saturating_add(32))
            .ok_or("truncated shstrtab size")?,
    )?;
    let string_table_end = string_table_offset
        .checked_add(string_table_len)
        .ok_or("ELF64 shstrtab range overflow")?;
    let string_table = bytes
        .get(string_table_offset..string_table_end)
        .ok_or("ELF64 shstrtab out of bounds")?;

    for section_index in 0..section_count {
        let header_offset = section_table_offset
            .checked_add(
                section_index
                    .checked_mul(section_entry_size)
                    .ok_or("ELF64 section index overflow")?,
            )
            .ok_or("ELF64 section header offset overflow")?;
        let name_offset =
            usize::try_from(read_le_u32(bytes, header_offset).ok_or("truncated ELF64 sh_name")?)?;
        let Some(tail) = string_table.get(name_offset..) else {
            continue;
        };
        let nul_position = tail
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(tail.len());
        let Some(raw_name) = tail.get(..nul_position) else {
            continue;
        };
        let Ok(section_name) = std::str::from_utf8(raw_name) else {
            continue;
        };

        let is_forbidden_section = matches!(
            section_name,
            ".comment" | ".note.gnu.build-id" | ".symtab" | ".strtab"
        ) || section_name.starts_with(".debug_")
            || section_name.starts_with(".zdebug_");
        if is_forbidden_section {
            return Err(format!(
                "unstripped ELF metadata section `{section_name}` remained in release binary"
            )
            .into());
        }
    }
    Ok(())
}

pub(crate) fn assert_zero_embedded_metadata_leaks(
    root: &Path,
    bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    for &needle in FORBIDDEN_RELEASE_BINARY_LEAKS {
        if contains_subslice(bytes, needle) {
            let label = std::str::from_utf8(needle).unwrap_or("<binary>");
            return Err(
                format!("release binary leaked embedded build metadata/path `{label}`").into(),
            );
        }
    }

    let root_text = root.to_string_lossy();
    if root_text.len() >= 12 && contains_subslice(bytes, root_text.as_bytes()) {
        return Err(format!("release binary leaked workspace build path `{root_text}`").into());
    }

    if let Ok(home) = env::var("HOME")
        && home.len() >= 6
        && contains_subslice(bytes, home.as_bytes())
    {
        return Err(format!("release binary leaked builder HOME path `{home}`").into());
    }

    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_elf64_with_section(section_name: &str) -> Vec<u8> {
        let mut shstrtab = vec![0_u8];
        let shstrtab_name_off = u32::try_from(shstrtab.len()).unwrap_or(0);
        shstrtab.extend_from_slice(b".shstrtab\0");
        let custom_name_off = u32::try_from(shstrtab.len()).unwrap_or(0);
        shstrtab.extend_from_slice(section_name.as_bytes());
        shstrtab.push(0);

        let shstrtab_file_off = 64_usize;
        let shdr_off = shstrtab_file_off + shstrtab.len();
        let mut elf = vec![0_u8; shdr_off + 3 * 64];

        for (dest, &src) in elf.iter_mut().zip(b"\x7fELF\x02\x01\x01\x00") {
            *dest = src;
        }
        let shoff_bytes = u64::try_from(shdr_off).unwrap_or(0).to_le_bytes();
        if let Some(slot) = elf.get_mut(40..48) {
            slot.copy_from_slice(&shoff_bytes);
        }
        if let Some(slot) = elf.get_mut(58..60) {
            slot.copy_from_slice(&64_u16.to_le_bytes());
        }
        if let Some(slot) = elf.get_mut(60..62) {
            slot.copy_from_slice(&3_u16.to_le_bytes());
        }
        if let Some(slot) = elf.get_mut(62..64) {
            slot.copy_from_slice(&1_u16.to_le_bytes());
        }
        if let Some(slot) = elf.get_mut(shstrtab_file_off..shdr_off) {
            slot.copy_from_slice(&shstrtab);
        }

        let section1 = shdr_off + 64;
        if let Some(slot) = elf.get_mut(section1..section1 + 4) {
            slot.copy_from_slice(&shstrtab_name_off.to_le_bytes());
        }
        if let Some(slot) = elf.get_mut(section1 + 24..section1 + 32) {
            slot.copy_from_slice(&u64::try_from(shstrtab_file_off).unwrap_or(0).to_le_bytes());
        }
        if let Some(slot) = elf.get_mut(section1 + 32..section1 + 40) {
            slot.copy_from_slice(&u64::try_from(shstrtab.len()).unwrap_or(0).to_le_bytes());
        }

        let section2 = shdr_off + 128;
        if let Some(slot) = elf.get_mut(section2..section2 + 4) {
            slot.copy_from_slice(&custom_name_off.to_le_bytes());
        }
        elf
    }

    #[test]
    fn elf64_section_audit_rejects_comment_build_id_symtab_and_debug() {
        let clean = build_minimal_elf64_with_section(".rodata");
        assert!(assert_scrubbed_elf64_sections(&clean).is_ok());

        // Non-ELF64 / 32-bit or zero-section binaries skip ELF64 section parsing safely:
        assert!(assert_scrubbed_elf64_sections(b"\x7fELF\x01\x01").is_ok());
        assert!(assert_scrubbed_elf64_sections(&[0x7f, b'E', b'L', b'F', 2, 1]).is_err());

        let mut zero_sections = vec![0_u8; 64];
        for (dest, &src) in zero_sections.iter_mut().zip(b"\x7fELF\x02\x01\x01\x00") {
            *dest = src;
        }
        assert!(assert_scrubbed_elf64_sections(&zero_sections).is_ok());

        for forbidden in [
            ".comment",
            ".note.gnu.build-id",
            ".symtab",
            ".strtab",
            ".debug_info",
            ".zdebug_str",
        ] {
            let dirty = build_minimal_elf64_with_section(forbidden);
            assert!(
                assert_scrubbed_elf64_sections(&dirty).is_err(),
                "expected section `{forbidden}` to be rejected"
            );
        }
    }

    #[test]
    fn metadata_leak_scanner_and_budget_verifier_catch_paths_banners_and_bloat() {
        let fake_root = Path::new("/opt/custom-silkgate-build-root");
        let fake_bin = Path::new("silkgate");
        assert!(
            verify_hardened_release_bytes(fake_root, fake_bin, b"silkgate 0.1.0 clean").is_ok()
        );
        assert!(
            assert_zero_embedded_metadata_leaks(fake_root, b"xx/opt/custom-silkgate-build-root/yy")
                .is_err()
        );
        assert!(
            assert_zero_embedded_metadata_leaks(fake_root, b" crates/silkgate/src/main.rs ")
                .is_err()
        );
        assert!(
            assert_zero_embedded_metadata_leaks(fake_root, b"GCC: (Ubuntu 13.3.0) 13.3.0").is_err()
        );

        let clean_elf = build_minimal_elf64_with_section(".text");
        assert!(verify_hardened_release_bytes(fake_root, fake_bin, &clean_elf).is_ok());

        let resolved_tool = resolve_llvm_or_system_tool("llvm-objcopy", "objcopy");
        assert!(!resolved_tool.as_os_str().is_empty());
    }
}
