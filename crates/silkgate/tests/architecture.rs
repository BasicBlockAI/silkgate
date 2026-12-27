//! Automated workspace architecture guard enforcing module boundaries and `//!` docstrings.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn Error>>;

const FROZEN_WORKSPACE_CRATES: &[&str] = &[
    "crates/silkgate-proto",
    "crates/silkgate-wasm",
    "crates/silkgate",
    "xtask",
];

const FORBIDDEN_IN_CORE: &[&str] = &[
    "use hyper",
    "use rustls",
    "tokio::net",
    "crate::config",
    "crate::proxy",
    "crate::admin",
    "crate::cli",
];

/// Guardrail against egregious monolithic "God files" while leaving ample room for cohesive modules.
const MAX_PRODUCTION_LINES_PER_FILE: usize = 700;
/// Total line ceiling per `.rs` file (extract sprawling test suites to a sibling `tests.rs` past this).
const MAX_TOTAL_LINES_PER_FILE: usize = 1_000;

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "failed to resolve workspace root from CARGO_MANIFEST_DIR".into())
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn workspace_crates_match_frozen_dag() -> TestResult {
    let root = workspace_root()?;
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml"))?;
    let expected: BTreeSet<&str> = FROZEN_WORKSPACE_CRATES.iter().copied().collect();

    for member in &expected {
        let manifest = root.join(member).join("Cargo.toml");
        assert!(
            manifest.is_file(),
            "missing workspace crate manifest: {}",
            manifest.display()
        );
        assert!(
            cargo_toml.contains(member),
            "root Cargo.toml missing frozen member: {member}"
        );
    }
    Ok(())
}

#[test]
fn every_rust_file_starts_with_module_docstring() -> TestResult {
    let root = workspace_root()?;
    let mut files = Vec::new();
    for member in FROZEN_WORKSPACE_CRATES {
        collect_rs_files(&root.join(member), &mut files)?;
    }

    assert!(!files.is_empty(), "expected Rust source files in workspace");
    for file in files {
        let content = fs::read_to_string(&file)?;
        let first_line = content.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with("//! "),
            "file {} must start with a `//! ` module responsibility docstring",
            file.display()
        );
    }
    Ok(())
}

#[test]
fn core_domain_layer_never_imports_network_or_control_plane() -> TestResult {
    let root = workspace_root()?;
    let core_dir = root.join("crates/silkgate/src/core");
    let mut core_files = Vec::new();
    collect_rs_files(&core_dir, &mut core_files)?;

    for file in core_files {
        let content = fs::read_to_string(&file)?;
        for forbidden in FORBIDDEN_IN_CORE {
            assert!(
                !content.contains(forbidden),
                "core module {} violated DAG by referencing `{forbidden}`",
                file.display()
            );
        }
    }
    Ok(())
}

#[test]
fn rust_files_respect_modular_file_size_budgets() -> TestResult {
    let root = workspace_root()?;
    let mut files = Vec::new();
    for member in FROZEN_WORKSPACE_CRATES {
        collect_rs_files(&root.join(member), &mut files)?;
    }

    for file in files {
        let content = fs::read_to_string(&file)?;
        let total_lines = content.lines().count();
        let prod_lines = content
            .split("\n#[cfg(test)]")
            .next()
            .map_or(total_lines, |prod| prod.lines().count());

        assert!(
            prod_lines <= MAX_PRODUCTION_LINES_PER_FILE,
            "file {} has {prod_lines} production lines (limit <= {MAX_PRODUCTION_LINES_PER_FILE}); split into focused submodules",
            file.display()
        );
        assert!(
            total_lines <= MAX_TOTAL_LINES_PER_FILE,
            "file {} has {total_lines} total lines (limit <= {MAX_TOTAL_LINES_PER_FILE}); extract tests to a sibling `tests.rs` submodule",
            file.display()
        );
    }
    Ok(())
}
