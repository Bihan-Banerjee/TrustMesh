# trustmesh-core

The native (Rust, PyO3) matcher for [TrustMesh](https://github.com/Bihan-Banerjee/TrustMesh),
a graph-based cloud IAM privilege-escalation analyzer.

You do not need to install this package directly. Install it with TrustMesh:

```
pip install "trustmesh[native]"
```

TrustMesh works without it: every function here has a pure-Python reference
implementation, and a conformance test keeps the two identical. The native
matcher makes IAM action and ARN wildcard matching several times faster on large
environments. `trustmesh doctor` reports which backend is active.

One wheel per platform covers CPython 3.11 and later (it targets the stable ABI).

License: MIT.
