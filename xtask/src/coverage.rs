//! Source-based LLVM code coverage runner (`cargo xtask coverage [--min-lines <pct>]`) with RAII cleanup.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::elf_audit::resolve_llvm_or_system_tool;

/// Parsed CLI options for `cargo xtask coverage`.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct CoverageOptions {
    /// Optional minimum required `crates/*` line coverage percentage (`0.0..=100.0`).
    pub(crate) min_lines_pct: Option<f64>,
}

struct EphemeralDirGuard(PathBuf);

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Parses `cargo xtask coverage` arguments (`--min-lines <PCT>` or `--min-lines=<PCT>`).
pub(crate) fn parse_coverage_args(args: &[String]) -> Result<CoverageOptions, Box<dyn Error>> {
    let mut options = CoverageOptions::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let raw_value = if arg == "--min-lines" {
            Some(
                iter.next()
                    .ok_or("`--min-lines` requires a percentage argument (e.g. `95.0`)")?
                    .as_str(),
            )
        } else {
            arg.strip_prefix("--min-lines=")
        };

        if let Some(raw_pct) = raw_value {
            let parsed: f64 = raw_pct
                .parse()
                .map_err(|_| format!("invalid `--min-lines` percentage `{raw_pct}`"))?;
            if !(0.0..=100.0).contains(&parsed) {
                return Err(
                    format!("`--min-lines` must be between 0.0 and 100.0 (got {parsed})").into(),
                );
            }
            options.min_lines_pct = Some(parsed);
        } else {
            return Err(format!(
                "unknown `xtask coverage` option `{arg}` (expected `--min-lines <PCT>`)"
            )
            .into());
        }
    }
    Ok(options)
}

/// Extracts the `TOTAL` line-coverage percentage from an `llvm-cov report` stdout table.
pub(crate) fn parse_llvm_cov_total_line_pct(report_text: &str) -> Option<f64> {
    let total_line = report_text
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with("TOTAL"))?;
    let tokens: Vec<&str> = total_line.split_whitespace().collect();
    // Standard `llvm-cov report` columns:
    // 0:TOTAL 1:Regions 2:Missed 3:Cover% 4:Funcs 5:Missed 6:Exec% 7:Lines 8:Missed 9:Cover%
    let line_cover_token = tokens.get(9)?.trim_end_matches('%');
    line_cover_token.parse::<f64>().ok()
}

/// Runs `cargo test --workspace` with `-C instrument-coverage`, prints the `crates/*` coverage table,
/// cleans all temporary `.profraw` / `target` build files, and enforces `--min-lines` when requested.
pub(crate) fn run_coverage(root: &Path, args: &[String]) -> Result<(), Box<dyn Error>> {
    let options = parse_coverage_args(args)?;
    let profdata_bin = resolve_llvm_or_system_tool("llvm-profdata", "llvm-profdata");
    let cov_bin = resolve_llvm_or_system_tool("llvm-cov", "llvm-cov");

    if Command::new(&profdata_bin)
        .arg("--version")
        .output()
        .is_err()
        || Command::new(&cov_bin).arg("--version").output().is_err()
    {
        return Err(
            "LLVM coverage tools (`llvm-profdata` / `llvm-cov`) not found; install via `rustup component add llvm-tools-preview`"
                .into(),
        );
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let scratch_dir =
        env::temp_dir().join(format!("silkgate-llvm-cov-{}-{stamp}", std::process::id()));
    let profraw_dir = scratch_dir.join("profraw");
    let target_dir = scratch_dir.join("target");
    fs::create_dir_all(&profraw_dir)?;
    let _cleanup_guard = EphemeralDirGuard(scratch_dir.clone());

    println!("==> [xtask] Running workspace test suite with LLVM source-based coverage...");
    let profraw_pattern = profraw_dir.join("sg-%p-%m.profraw");
    let test_status = Command::new("cargo")
        .args(["test", "--workspace"])
        .current_dir(root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("RUSTFLAGS", "-C instrument-coverage")
        .env("LLVM_PROFILE_FILE", &profraw_pattern)
        .status()?;
    if !test_status.success() {
        return Err(format!("instrumented `cargo test --workspace` failed: {test_status}").into());
    }

    let mut profraw_files = Vec::new();
    for entry in fs::read_dir(&profraw_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("profraw") {
            profraw_files.push(path);
        }
    }
    if profraw_files.is_empty() {
        return Err("no `.profraw` profile files were emitted during test execution".into());
    }

    let merged_profdata = scratch_dir.join("merged.profdata");
    let merge_status = Command::new(&profdata_bin)
        .arg("merge")
        .arg("-sparse")
        .args(&profraw_files)
        .arg("-o")
        .arg(&merged_profdata)
        .status()?;
    if !merge_status.success() {
        return Err("`llvm-profdata merge` failed".into());
    }

    let deps_dir = target_dir.join("debug").join("deps");
    let mut object_args = Vec::new();
    for entry in fs::read_dir(&deps_dir)? {
        let path = entry?.path();
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_file()
            && !file_name.contains('.')
            && !file_name.starts_with("build_script_build-")
            && !file_name.starts_with("xtask-")
        {
            object_args.push("-object".to_owned());
            object_args.push(path.display().to_string());
        }
    }

    let report_output = Command::new(&cov_bin)
        .arg("report")
        .arg(format!("--instr-profile={}", merged_profdata.display()))
        .arg("--ignore-filename-regex=(/\\.cargo/|/rustc/|/tests/|tests_.*\\.rs|host_mock\\.rs|/xtask/)")
        .args(&object_args)
        .current_dir(root)
        .output()?;
    if !report_output.status.success() {
        return Err("`llvm-cov report` failed".into());
    }

    let report_text = String::from_utf8_lossy(&report_output.stdout);
    print!("{report_text}");

    let Some(total_lines_pct) = parse_llvm_cov_total_line_pct(&report_text) else {
        return Err("unable to parse TOTAL line coverage from `llvm-cov report`".into());
    };
    println!("==> [xtask] SilkGate `crates/*` line coverage: {total_lines_pct:.2}%");

    if let Some(min_pct) = options.min_lines_pct
        && total_lines_pct < min_pct
    {
        return Err(format!(
            "line coverage {total_lines_pct:.2}% is below required threshold {min_pct:.2}%"
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coverage_cli_flags_and_validates_bounds() -> Result<(), Box<dyn Error>> {
        assert_eq!(
            parse_coverage_args(&[])?,
            CoverageOptions {
                min_lines_pct: None
            }
        );
        assert_eq!(
            parse_coverage_args(&["--min-lines".to_owned(), "95.0".to_owned()])?,
            CoverageOptions {
                min_lines_pct: Some(95.0)
            }
        );
        assert_eq!(
            parse_coverage_args(&["--min-lines=92.5".to_owned()])?,
            CoverageOptions {
                min_lines_pct: Some(92.5)
            }
        );
        assert!(parse_coverage_args(&["--min-lines".to_owned()]).is_err());
        assert!(parse_coverage_args(&["--min-lines=105".to_owned()]).is_err());
        assert!(parse_coverage_args(&["--min-lines=-1".to_owned()]).is_err());
        assert!(parse_coverage_args(&["--min-lines=nan_val".to_owned()]).is_err());
        assert!(parse_coverage_args(&["--bogus".to_owned()]).is_err());
        Ok(())
    }

    #[test]
    fn extracts_total_line_coverage_from_llvm_cov_table() {
        let sample = "\
Filename                      Regions    Missed Regions     Cover   Functions  Missed Functions  Executed       Lines      Missed Lines     Cover    Branches   Missed Branches     Cover
-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
crates/silkgate/src/main.rs        32                 2    93.75%           3                 0   100.00%          19                 2    89.47%           0                 0         -
-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
TOTAL                           21606              2163    89.99%        1323               180    86.39%       14984              1448    95.34%           0                 0         -
";
        assert_eq!(parse_llvm_cov_total_line_pct(sample), Some(95.34));
        assert_eq!(parse_llvm_cov_total_line_pct("no total row"), None);
    }
}
