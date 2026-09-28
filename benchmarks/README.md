# Benchmarks

Two benchmarks, both writing `results.json` and (with the `bench` extra
installed) PNG charts.

```
pip install -e ".[bench]"
python benchmarks/run.py --quick                 # fast smoke run
python benchmarks/run.py --sizes 1000,10000,50000,100000
python benchmarks/run.py --matcher-ops 5000000
```

## What is measured

- matcher: native Rust matcher versus the pure-Python reference over N wildcard
  matches, reporting throughput and speedup. The native core and the reference
  are verified equivalent by a conformance property test, so this measures pure
  speed of the same behavior.
- scale: full analysis time (build plus reachability plus scoring) as a function
  of identity count, using the synthetic org generator.

## Notes on scaling

The generator keeps permissions sparse and the number of broad (admin)
principals constant, which mirrors real accounts and keeps graph construction
close to linear. Admin-equivalent principals are treated as terminal, so the
builder does not fan out from them. Reachability uses reverse BFS per sensitive
resource rather than a per-source closure, which is what keeps the analysis from
being quadratic in the number of principals.
