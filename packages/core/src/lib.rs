//! Performance-critical core for TrustMesh.
//!
//! This crate owns the two hot paths that pure Python cannot make impressive on
//! their own:
//!   1. bulk IAM action and ARN wildcard matching (implemented here), and
//!   2. large-graph reachability (added in Phase 2).
//!
//! Every function exposed to Python has a pure-Python reference implementation
//! in `trustmesh.policy` with the same signature. A conformance test asserts the
//! two never disagree, so the native build is always optional.
//!
//! IAM wildcards use only `*` (any run of characters, including empty) and `?`
//! (exactly one character). Matching is case-insensitive for action strings,
//! matching AWS behavior. This module keeps the matcher allocation-free on the
//! hot path so it stays fast when called across tens of thousands of edges.

mod matcher;

use pyo3::prelude::*;

/// Return true if `pattern` (which may contain `*` and `?`) matches `text`.
///
/// Case-insensitive, to mirror IAM action comparison.
#[pyfunction]
fn wildcard_match(pattern: &str, text: &str) -> bool {
    matcher::wildcard_match_ci(pattern, text)
}

/// Return the subset of `candidates` matched by any pattern in `patterns`.
///
/// This is the bulk entry point the evaluator uses to expand an action set
/// against a service action catalog in one call, avoiding per-item Python
/// overhead.
#[pyfunction]
fn expand_matches(patterns: Vec<String>, candidates: Vec<String>) -> Vec<String> {
    candidates
        .into_iter()
        .filter(|candidate| {
            patterns
                .iter()
                .any(|pattern| matcher::wildcard_match_ci(pattern, candidate))
        })
        .collect()
}

#[pymodule]
fn trustmesh_core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(wildcard_match, module)?)?;
    module.add_function(wrap_pyfunction!(expand_matches, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
