//! Hardened release binary CLI options and `rustc` path-prefix remapper.

use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Parsed CLI options for `cargo xtask release`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReleaseOptions {
    /// Optional Cargo target triple (e.g. `x86_64-unknown-linux-musl`).
    pub(crate) target: Option<String>,
    /// Reuse prebuilt `WASM` and frontend assets after still verifying their budgets and leak gates.
    pub(crate) skip_assets: bool,
}

/// Parses `cargo xtask release` CLI flags (`--target <TRIPLE>` / `--target=<TRIPLE>`, `--skip-assets`).
pub(crate) fn parse_release_args(args: &[String]) -> Result<ReleaseOptions, Box<dyn Error>> {
    let mut options = ReleaseOptions::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--skip-assets" {
            options.skip_assets = true;
        } else if arg == "--target" {
            let Some(triple) = iter.next() else {
                return Err("`--target` requires a target triple argument".into());
            };
            if triple.trim().is_empty() {
                return Err("`--target` triple cannot be empty".into());
            }
            options.target = Some(triple.clone());
        } else if let Some(triple) = arg.strip_prefix("--target=") {
            if triple.trim().is_empty() {
                return Err("`--target=` triple cannot be empty".into());
            }
            options.target = Some(triple.to_owned());
        } else {
            return Err(format!(
                "unknown `xtask release` option `{arg}` (expected `--target <TRIPLE>` or `--skip-assets`)"
            )
            .into());
        }
    }
    Ok(options)
}

/// Generates a content-addressed `rustc` `@path` response file remapping host, Cargo, and crate paths.
///
/// Rules are ordered from broadest prefix first to most specific prefix last because `rustc`
/// evaluates `--remap-path-prefix` in reverse order (last matching rule wins).
pub(crate) fn write_path_remap_args_file(root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    ensure_dependency_sources_unpacked(root)?;
    let mut rules = Vec::new();
    append_host_and_toolchain_remaps(root, &mut rules)?;
    append_dependency_crate_remaps(root, &mut rules)?;
    append_workspace_source_remaps(root, &mut rules)?;

    let mut content = String::new();
    for (from, to) in &rules {
        let _ = writeln!(content, "--remap-path-prefix={from}={to}");
    }

    let digest = fnv1a64(content.as_bytes());
    let target_dir = root.join("target");
    fs::create_dir_all(&target_dir)?;
    let args_path = target_dir.join(format!("silkgate-remap-{digest:016x}.args"));
    let needs_write = fs::read(&args_path).map_or(true, |existing| existing != content.as_bytes());
    if needs_write {
        fs::write(&args_path, content.as_bytes())?;
    }
    Ok(args_path)
}

/// Builds the `CARGO_ENCODED_RUSTFLAGS` value combining caller flags, `@remap.args`, and linker build-id stripping.
pub(crate) fn encoded_hardened_rustflags(
    remap_args_file: &Path,
    is_linux_elf_target: bool,
) -> String {
    compose_hardened_rustflags(
        env::var("CARGO_ENCODED_RUSTFLAGS").ok().as_deref(),
        env::var("RUSTFLAGS").ok().as_deref(),
        remap_args_file,
        is_linux_elf_target,
    )
}

fn compose_hardened_rustflags(
    existing_encoded: Option<&str>,
    existing_space_separated: Option<&str>,
    remap_args_file: &Path,
    is_linux_elf_target: bool,
) -> String {
    let mut parts = Vec::new();
    if let Some(encoded) = existing_encoded {
        if !encoded.is_empty() {
            parts.extend(
                encoded
                    .split('\x1f')
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned),
            );
        }
    } else if let Some(raw_flags) = existing_space_separated
        && !raw_flags.is_empty()
    {
        parts.extend(raw_flags.split_whitespace().map(str::to_owned));
    }

    parts.push(format!("@{}", remap_args_file.display()));
    if is_linux_elf_target {
        parts.push("-C".to_owned());
        parts.push("link-arg=-Wl,--build-id=none".to_owned());
    }
    parts.join("\x1f")
}

/// Resolves the compiled `silkgate` release binary path for the given optional target triple.
pub(crate) fn release_binary_path(root: &Path, target: Option<&str>) -> PathBuf {
    let is_windows = target.map_or(cfg!(windows), |triple| triple.contains("windows"));
    let binary_name = if is_windows {
        "silkgate.exe"
    } else {
        "silkgate"
    };
    match target {
        Some(triple) => root
            .join("target")
            .join(triple)
            .join("release")
            .join(binary_name),
        None => root.join("target").join("release").join(binary_name),
    }
}

fn ensure_dependency_sources_unpacked(root: &Path) -> Result<(), Box<dyn Error>> {
    let home = env::var("HOME").ok().filter(|value| !value.is_empty());
    if let Some(cargo_dir) = resolve_cargo_home(home.as_deref()) {
        let registry_src = cargo_dir.join("registry").join("src");
        let already_unpacked = sorted_subdirs(&registry_src)?
            .into_iter()
            .any(|index_dir| sorted_subdirs(&index_dir).is_ok_and(|packages| packages.len() > 16));
        if already_unpacked {
            return Ok(());
        }
    }

    let status = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(root)
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!(
            "`cargo metadata --locked` failed while unpacking dependency sources: {status}"
        )
        .into());
    }
    Ok(())
}

fn append_host_and_toolchain_remaps(
    root: &Path,
    rules: &mut Vec<(String, String)>,
) -> Result<(), Box<dyn Error>> {
    let home = env::var("HOME").ok().filter(|value| !value.is_empty());
    if let Some(home_dir) = &home {
        push_dir_and_exact_remap(rules, Path::new(home_dir), "");
    }

    let rustup_home = env::var("RUSTUP_HOME")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|dir| Path::new(dir).join(".rustup")));
    if let Some(rustup_dir) = &rustup_home {
        push_dir_and_exact_remap(rules, rustup_dir, "");
    }

    let cargo_home = resolve_cargo_home(home.as_deref());
    if let Some(cargo_dir) = &cargo_home {
        push_dir_and_exact_remap(rules, cargo_dir, "");
        push_dir_remap(rules, &cargo_dir.join("git").join("checkouts"), "");
        let registry_src = cargo_dir.join("registry").join("src");
        push_dir_remap(rules, &registry_src, "");
        for index_dir in sorted_subdirs(&registry_src)? {
            push_dir_remap(rules, &index_dir, "");
        }
    }

    push_dir_and_exact_remap(rules, root, "");
    if let Ok(canonical_root) = fs::canonicalize(root)
        && canonical_root != root
    {
        push_dir_and_exact_remap(rules, &canonical_root, "");
    }

    rules.push(("/rustc/".to_owned(), String::new()));
    if let Some(commit_hash) = query_rustc_commit_hash() {
        rules.push((format!("/rustc/{commit_hash}/"), String::new()));
        rules.push((format!("/rustc/{commit_hash}/library/"), String::new()));
    }
    Ok(())
}

fn append_dependency_crate_remaps(
    root: &Path,
    rules: &mut Vec<(String, String)>,
) -> Result<(), Box<dyn Error>> {
    let home = env::var("HOME").ok().filter(|value| !value.is_empty());
    let Some(cargo_dir) = resolve_cargo_home(home.as_deref()) else {
        return Ok(());
    };

    let git_checkouts = cargo_dir.join("git").join("checkouts");
    for repo_dir in sorted_subdirs(&git_checkouts)? {
        push_dir_remap(rules, &repo_dir, "");
        for rev_dir in sorted_subdirs(&repo_dir)? {
            push_dir_remap(rules, &rev_dir, "");
        }
    }

    let lock_path = root.join("Cargo.lock");
    if !lock_path.is_file() {
        return Ok(());
    }
    let lock_text = fs::read_to_string(&lock_path)?;
    let packages = parse_cargo_lock_packages(&lock_text);
    let registry_src = cargo_dir.join("registry").join("src");
    let mut dep_index = 0_usize;
    for index_dir in sorted_subdirs(&registry_src)? {
        for (name, version) in &packages {
            let package_dir = index_dir.join(format!("{name}-{version}"));
            if package_dir.is_dir() {
                let alias = format!("_{dep_index:x}/");
                dep_index = dep_index.saturating_add(1);
                push_dir_remap(rules, &package_dir, &alias);
                let package_src = package_dir.join("src");
                if package_src.is_dir() {
                    push_dir_remap(rules, &package_src, &alias);
                }
            }
        }
    }
    Ok(())
}

fn append_workspace_source_remaps(
    root: &Path,
    rules: &mut Vec<(String, String)>,
) -> Result<(), Box<dyn Error>> {
    rules.push(("crates/".to_owned(), String::new()));
    let crates_dir = root.join("crates");
    let mut rust_files = Vec::new();
    collect_rs_files_sorted(&crates_dir, &mut rust_files)?;

    let canonical_root = fs::canonicalize(root).ok();
    for (index, file) in rust_files.iter().enumerate() {
        let token = format!("~{index:x}");
        rules.push((file.display().to_string(), token.clone()));
        if let Some(canonical_base) = &canonical_root
            && let Ok(relative) = file.strip_prefix(root)
        {
            let canonical_file = canonical_base.join(relative);
            if canonical_file != *file {
                rules.push((canonical_file.display().to_string(), token.clone()));
            }
        }
        if let Ok(relative) = file.strip_prefix(root) {
            rules.push((relative.display().to_string(), token));
        }
    }
    Ok(())
}

fn resolve_cargo_home(home: Option<&str>) -> Option<PathBuf> {
    env::var("CARGO_HOME")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|dir| Path::new(dir).join(".cargo")))
}

fn push_dir_remap(rules: &mut Vec<(String, String)>, dir: &Path, replacement: &str) {
    let rendered = dir.display().to_string();
    let with_slash = if rendered.ends_with('/') || rendered.ends_with('\\') {
        rendered
    } else {
        format!("{rendered}{}", std::path::MAIN_SEPARATOR)
    };
    rules.push((with_slash, replacement.to_owned()));
}

fn push_dir_and_exact_remap(rules: &mut Vec<(String, String)>, dir: &Path, replacement: &str) {
    rules.push((dir.display().to_string(), replacement.to_owned()));
    push_dir_remap(rules, dir, replacement);
}

fn sorted_subdirs(parent: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    if !parent.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs = Vec::new();
    for entry in fs::read_dir(parent)? {
        let path = entry?.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn collect_rs_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        entries.push(entry?.path());
    }
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files_sorted(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn parse_cargo_lock_packages(lock_text: &str) -> BTreeSet<(String, String)> {
    let mut packages = BTreeSet::new();
    let mut current_name: Option<String> = None;
    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            current_name = None;
        } else if let Some(value) = parse_toml_quoted_value(line, "name") {
            current_name = Some(value.to_owned());
        } else if let Some(version) = parse_toml_quoted_value(line, "version")
            && let Some(name) = current_name.take()
        {
            packages.insert((name, version.to_owned()));
        }
    }
    packages
}

fn parse_toml_quoted_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

fn query_rustc_commit_hash() -> Option<String> {
    let output = Command::new("rustc").arg("-vV").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    for line in stdout.lines() {
        if let Some(hash) = line.strip_prefix("commit-hash:") {
            let trimmed = hash.trim();
            if !trimmed.is_empty() && trimmed != "unknown" {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_release_args_handles_target_and_skip_assets() -> Result<(), Box<dyn Error>> {
        let args = vec![
            "--target".to_owned(),
            "x86_64-unknown-linux-musl".to_owned(),
            "--skip-assets".to_owned(),
        ];
        let parsed = parse_release_args(&args)?;
        assert_eq!(
            parsed,
            ReleaseOptions {
                target: Some("x86_64-unknown-linux-musl".to_owned()),
                skip_assets: true,
            }
        );

        let eq_args = vec!["--target=aarch64-unknown-linux-musl".to_owned()];
        let eq_parsed = parse_release_args(&eq_args)?;
        assert_eq!(
            eq_parsed.target.as_deref(),
            Some("aarch64-unknown-linux-musl")
        );
        assert!(!eq_parsed.skip_assets);
        assert!(parse_release_args(&["--target".to_owned()]).is_err());
        assert!(parse_release_args(&["--target".to_owned(), "  ".to_owned()]).is_err());
        assert!(parse_release_args(&["--target=".to_owned()]).is_err());
        assert!(parse_release_args(&["--unknown".to_owned()]).is_err());
        Ok(())
    }

    #[test]
    fn parse_cargo_lock_extracts_name_and_version_pairs() {
        let sample = "\
[[package]]
name = \"tokio\"
version = \"1.54.1\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"

[[package]]
name = \"rustls\"
version = \"0.23.48\"
";
        let packages = parse_cargo_lock_packages(sample);
        assert!(packages.contains(&("tokio".to_owned(), "1.54.1".to_owned())));
        assert!(packages.contains(&("rustls".to_owned(), "0.23.48".to_owned())));
        assert_eq!(packages.len(), 2);
    }

    #[test]
    fn release_binary_path_and_rustflags_composition_cover_all_targets() {
        let root = Path::new("/workspace");
        assert_eq!(
            release_binary_path(root, None),
            PathBuf::from("/workspace/target/release/silkgate")
        );
        assert_eq!(
            release_binary_path(root, Some("x86_64-unknown-linux-musl")),
            PathBuf::from("/workspace/target/x86_64-unknown-linux-musl/release/silkgate")
        );
        assert_eq!(
            release_binary_path(root, Some("x86_64-pc-windows-msvc")),
            PathBuf::from("/workspace/target/x86_64-pc-windows-msvc/release/silkgate.exe")
        );

        let remap = Path::new("/tmp/remap.args");
        let linux_flags =
            compose_hardened_rustflags(None, Some("-C target-cpu=x86-64"), remap, true);
        assert!(linux_flags.contains("@/tmp/remap.args"));
        assert!(linux_flags.contains("link-arg=-Wl,--build-id=none"));

        let wasm_flags = compose_hardened_rustflags(Some("-C\x1fopt-level=z"), None, remap, false);
        assert!(wasm_flags.contains("-C\x1fopt-level=z\x1f@/tmp/remap.args"));
        assert!(!wasm_flags.contains("--build-id=none"));
        assert_ne!(fnv1a64(b"silkgate"), fnv1a64(b"silkgate-v2"));
    }
}
