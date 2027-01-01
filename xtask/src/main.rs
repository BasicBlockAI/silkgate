//! Single-command build, lint, frontend/WASM size budgets, hardened release packaging, coverage, and verification runner.

mod coverage;
mod elf_audit;
mod release;

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use crate::elf_audit::{
    MAX_RELEASE_BINARY_BYTES, scrub_elf_metadata_sections, verify_hardened_release_binary,
};
use crate::release::{
    ReleaseOptions, encoded_hardened_rustflags, parse_release_args, release_binary_path,
    write_path_remap_args_file,
};

/// Maximum stripped WASM probe size budget (`16 KiB`).
const MAX_WASM_PROBE_BYTES: u64 = 16 * 1024;

/// Maximum gzipped visitor challenge HTML+CSS+JS payload budget (`4 KiB`).
const MAX_CHALLENGE_GZIP_BYTES: usize = 4 * 1024;

/// Maximum gzipped dynamic API SDK (`sdk.js`) payload budget (`3 KiB`).
const MAX_SDK_GZIP_BYTES: usize = 3 * 1024;

/// Maximum total gzipped embedded Web Admin UI bundle budget (`140 KiB`).
const MAX_ADMIN_UI_GZIP_BYTES: usize = 140 * 1024;

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve workspace root".into())
}

fn run_step(root: &Path, label: &str, program: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
    run_step_with_env(root, label, program, args, &[])
}

fn run_step_with_env(
    root: &Path,
    label: &str,
    program: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<(), Box<dyn Error>> {
    println!("==> [xtask] {label}");
    let mut command = Command::new(program);
    command.args(args).current_dir(root);
    for &(key, value) in extra_env {
        command.env(key, value);
    }
    let status = command.status()?;
    if !status.success() {
        return Err(format!("step `{label}` failed with status {status}").into());
    }
    Ok(())
}

fn gzip_len_of_file(path: &Path) -> Result<usize, Box<dyn Error>> {
    let output = Command::new("gzip")
        .arg("-c")
        .arg(path)
        .stdout(Stdio::piped())
        .output()?;
    if !output.status.success() {
        return Err(format!("gzip failed on `{}`", path.display()).into());
    }
    Ok(output.stdout.len())
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn build_frontend_assets(root: &Path) -> Result<(), Box<dyn Error>> {
    let has_pnpm = Command::new("pnpm")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());

    if has_pnpm {
        run_step(
            root,
            "Build bilingual Web Admin UI & Challenge probe (TypeScript + Vite via pnpm)",
            "pnpm",
            &["--dir", "web/admin", "run", "build"],
        )
    } else {
        run_step(
            root,
            "Build bilingual Web Admin UI & Challenge probe (TypeScript + Vite via npm)",
            "npm",
            &["--prefix", "web/admin", "run", "build"],
        )
    }
}

fn check_frontend_asset_budgets(root: &Path) -> Result<(), Box<dyn Error>> {
    let challenge_path = root.join("web/challenge/index.html");
    let challenge_gzip = gzip_len_of_file(&challenge_path)?;
    println!(
        "==> [xtask] Challenge HTML gzipped size: {challenge_gzip} bytes (budget <= {MAX_CHALLENGE_GZIP_BYTES} bytes)"
    );
    if challenge_gzip > MAX_CHALLENGE_GZIP_BYTES {
        return Err(format!(
            "challenge HTML exceeded gzipped budget: {challenge_gzip} > {MAX_CHALLENGE_GZIP_BYTES}"
        )
        .into());
    }
    assert_zero_plaintext_leaks(&challenge_path)?;

    let sdk_path = root.join("web/challenge/sdk.js");
    let sdk_gzip = gzip_len_of_file(&sdk_path)?;
    println!(
        "==> [xtask] Dynamic API SDK (`sdk.js`) gzipped size: {sdk_gzip} bytes (budget <= {MAX_SDK_GZIP_BYTES} bytes)"
    );
    if sdk_gzip > MAX_SDK_GZIP_BYTES {
        return Err(
            format!("sdk.js exceeded gzipped budget: {sdk_gzip} > {MAX_SDK_GZIP_BYTES}").into(),
        );
    }
    assert_zero_plaintext_leaks(&sdk_path)?;

    let dist_dir = root.join("web/admin/dist");
    let mut dist_files = Vec::new();
    collect_files(&dist_dir, &mut dist_files)?;
    if dist_files.is_empty() {
        return Err("web/admin/dist contained zero compiled files".into());
    }

    let mut total_admin_gzip = 0_usize;
    for file in &dist_files {
        let item_gzip = if file.extension().and_then(|e| e.to_str()) == Some("gz") {
            usize::try_from(fs::metadata(file)?.len())?
        } else {
            gzip_len_of_file(file)?
        };
        total_admin_gzip = total_admin_gzip.saturating_add(item_gzip);
    }
    println!(
        "==> [xtask] Web Admin UI total gzipped size: {total_admin_gzip} bytes (budget <= {MAX_ADMIN_UI_GZIP_BYTES} bytes)"
    );
    if total_admin_gzip > MAX_ADMIN_UI_GZIP_BYTES {
        return Err(format!(
            "Web Admin UI exceeded gzipped budget: {total_admin_gzip} > {MAX_ADMIN_UI_GZIP_BYTES}"
        )
        .into());
    }
    Ok(())
}

fn verify_frontend_budgets(root: &Path) -> Result<(), Box<dyn Error>> {
    build_frontend_assets(root)?;
    check_frontend_asset_budgets(root)
}

/// Forbidden plaintext probe identifiers and toolchain paths that MUST NEVER appear in `.wasm` or `index.html`.
const FORBIDDEN_PLAINTEXT_PROBES: &[&[u8]] = &[
    b"webdriver",
    b"SwiftShader",
    b"llvmpipe",
    b"Software Rasterizer",
    b"WEBGL_debug_renderer_info",
    b"37.5px",
    b"probe_flags",
    b"hardwareConcurrency",
    b"[native code]",
    b"/rustc/",
];

fn assert_zero_plaintext_leaks(artifact: &Path) -> Result<(), Box<dyn Error>> {
    let bytes = fs::read(artifact)?;
    assert_zero_plaintext_probe_bytes(artifact, &bytes)
}

fn assert_zero_plaintext_probe_bytes(artifact: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    for &needle in FORBIDDEN_PLAINTEXT_PROBES {
        if bytes.windows(needle.len()).any(|window| window == needle) {
            let text = std::str::from_utf8(needle).unwrap_or("<binary>");
            return Err(format!(
                "anti-reversing leak: `{}` exposed plaintext probe literal `{text}`",
                artifact.display()
            )
            .into());
        }
    }
    Ok(())
}

fn verify_wasm_probe_file(wasm_path: &Path) -> Result<(), Box<dyn Error>> {
    let wasm_size = fs::metadata(wasm_path)?.len();
    println!(
        "==> [xtask] WASM probe size: {wasm_size} bytes (budget <= {MAX_WASM_PROBE_BYTES} bytes)"
    );
    if wasm_size > MAX_WASM_PROBE_BYTES {
        return Err(format!(
            "WASM probe exceeded budget: {wasm_size} bytes > {MAX_WASM_PROBE_BYTES} bytes"
        )
        .into());
    }
    assert_zero_plaintext_leaks(wasm_path)
}

fn build_hardened_wasm(root: &Path) -> Result<(), Box<dyn Error>> {
    let remap_args_file = write_path_remap_args_file(root)?;
    let encoded_flags = encoded_hardened_rustflags(&remap_args_file, false);
    run_step_with_env(
        root,
        "Build browser WASM micro-probe (wasm32-unknown-unknown, path-remapped)",
        "cargo",
        &[
            "build",
            "--package",
            "silkgate-wasm",
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "wasm-release",
        ],
        &[("CARGO_ENCODED_RUSTFLAGS", &encoded_flags)],
    )?;

    let wasm_path = root.join("target/wasm32-unknown-unknown/wasm-release/silkgate_wasm.wasm");
    verify_wasm_probe_file(&wasm_path)?;

    let asset_dir = root.join("crates/silkgate/assets");
    fs::create_dir_all(&asset_dir)?;
    fs::copy(&wasm_path, asset_dir.join("silkgate_wasm.wasm"))?;
    Ok(())
}

fn verify_all(root: &Path) -> Result<(), Box<dyn Error>> {
    build_hardened_wasm(root)?;
    verify_frontend_budgets(root)?;
    if !root
        .join("website/.vitepress/tests/console.test.mjs")
        .is_file()
    {
        return Err(
            "missing mandatory website test suite `website/.vitepress/tests/console.test.mjs`"
                .into(),
        );
    }
    if !root.join("website/node_modules").is_dir() {
        return Err(
            "missing `website/node_modules`; run `npm --prefix website ci` before `cargo xtask verify`"
                .into(),
        );
    }
    run_step(
        root,
        "Build official VitePress documentation & product website",
        "npm",
        &["--prefix", "website", "run", "build"],
    )?;
    run_step(
        root,
        "Run official website SSR & bilingual copy integrity suite",
        "node",
        &["--test", "website/.vitepress/tests/console.test.mjs"],
    )?;
    println!(
        "==> [xtask] Zero plaintext probe strings in index.html & silkgate_wasm.wasm verified."
    );

    run_step(
        root,
        "Check formatting (rustfmt)",
        "cargo",
        &["fmt", "--all", "--", "--check"],
    )?;

    run_step(
        root,
        "Run strict Clippy lints (-D warnings)",
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;

    run_step(
        root,
        "Run workspace architecture guard & unit/integration tests",
        "cargo",
        &["test", "--workspace"],
    )?;

    println!("==> [xtask] All SilkGate verification gates PASSED.");
    Ok(())
}

fn build_hardened_release(root: &Path, options: &ReleaseOptions) -> Result<(), Box<dyn Error>> {
    if options.skip_assets {
        let embedded_wasm = root.join("crates/silkgate/assets/silkgate_wasm.wasm");
        verify_wasm_probe_file(&embedded_wasm)?;
        check_frontend_asset_budgets(root)?;
    } else {
        build_hardened_wasm(root)?;
        verify_frontend_budgets(root)?;
    }

    let remap_args_file = write_path_remap_args_file(root)?;
    let is_linux_elf = options
        .target
        .as_deref()
        .map_or(cfg!(target_os = "linux"), |triple| triple.contains("linux"));
    let encoded_flags = encoded_hardened_rustflags(&remap_args_file, is_linux_elf);

    let mut cargo_args = vec![
        "build",
        "--release",
        "--package",
        "silkgate",
        "--bin",
        "silkgate",
    ];
    if let Some(triple) = options.target.as_deref() {
        cargo_args.push("--target");
        cargo_args.push(triple);
    }

    run_step_with_env(
        root,
        "Compile hardened release binary (path-remapped + symbols stripped)",
        "cargo",
        &cargo_args,
        &[("CARGO_ENCODED_RUSTFLAGS", &encoded_flags)],
    )?;

    let bin_path = release_binary_path(root, options.target.as_deref());
    println!(
        "==> [xtask] Scrubbing ELF metadata sections (.comment, .note.gnu.build-id) on `{}`",
        bin_path.display()
    );
    scrub_elf_metadata_sections(&bin_path)?;

    let size = verify_hardened_release_binary(root, &bin_path)?;
    println!(
        "==> [xtask] Hardened release binary verified: {} ({size} bytes <= {MAX_RELEASE_BINARY_BYTES} bytes, zero embedded path/toolchain leaks).",
        bin_path.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    let all_args: Vec<String> = env::args().skip(1).collect();
    let task = all_args.first().map(String::as_str);
    let rest = all_args.get(1..).unwrap_or(&[]);
    let root = match workspace_root() {
        Ok(resolved) => resolved,
        Err(err) => {
            eprintln!("xtask error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match task {
        Some("verify") | None => verify_all(&root),
        Some("build-wasm") => build_hardened_wasm(&root),
        Some("release") => {
            parse_release_args(rest).and_then(|options| build_hardened_release(&root, &options))
        }
        Some("coverage") => coverage::run_coverage(&root, rest),
        Some(other) => Err(format!(
            "unknown xtask command `{other}` (expected `verify`, `release`, `coverage`, or `build-wasm`)"
        )
        .into()),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_probe_scanner_rejects_every_forbidden_literal_and_allows_clean_bytes() {
        let artifact = Path::new("index.html");
        assert!(
            assert_zero_plaintext_probe_bytes(artifact, b"<html>clean challenge</html>").is_ok()
        );

        for &forbidden in FORBIDDEN_PLAINTEXT_PROBES {
            let mut dirty = b"prefix ".to_vec();
            dirty.extend_from_slice(forbidden);
            dirty.extend_from_slice(b" suffix");
            assert!(assert_zero_plaintext_probe_bytes(artifact, &dirty).is_err());
        }
    }

    #[test]
    fn workspace_root_and_wasm_verifier_work_on_real_assets() -> Result<(), Box<dyn Error>> {
        let root = workspace_root()?;
        assert!(root.join("Cargo.toml").is_file());
        let embedded_wasm = root.join("crates/silkgate/assets/silkgate_wasm.wasm");
        if embedded_wasm.is_file() {
            verify_wasm_probe_file(&embedded_wasm)?;
            assert!(gzip_len_of_file(&embedded_wasm)? > 0);
        }
        Ok(())
    }
}
