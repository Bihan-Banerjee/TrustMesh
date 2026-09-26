//! Performance-critical core for TrustMesh.
//!
//! This crate owns the two hot paths that pure Python cannot make impressive on
//! their own:
//!   1. bulk IAM action and ARN wildcard matching (implemented here), and
//!   2. large-graph reachability (added in Phase 2).
//!
//! Every function exposed to Python has a pure-Python reference implementation
//! in `trustmesh.policy.matching` with the same signature. A conformance test
//! asserts the two never disagree, so the native build is always optional.

mod matcher;

use pyo3::prelude::*;

/// Return true if `pattern` (which may contain `*` and `?`) matches `text`.
///
/// `case_insensitive` selects action semantics (true) or ARN semantics (false).
#[pyfunction]
#[pyo3(signature = (pattern, text, case_insensitive=true))]
fn wildcard_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    matcher::wildcard_match(pattern, text, case_insensitive)
}

/// Return the subset of `candidates` matched by any pattern in `patterns`.
///
/// This is the bulk entry point the evaluator uses to expand an action set
/// against a service action catalog in one call, avoiding per-item Python
/// overhead. Order and duplicates of `candidates` are preserved.
#[pyfunction]
#[pyo3(signature = (patterns, candidates, case_insensitive=true))]
fn expand_matches(
    patterns: Vec<String>,
    candidates: Vec<String>,
    case_insensitive: bool,
) -> Vec<String> {
    candidates
        .into_iter()
        .filter(|candidate| {
            patterns
                .iter()
                .any(|pattern| matcher::wildcard_match(pattern, candidate, case_insensitive))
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
