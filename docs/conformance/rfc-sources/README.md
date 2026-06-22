# RFC Source Snapshots

This folder contains local copies of RFC text used for citation and review.

These files are reference material only. Product conformance is tracked in
[`../rfc8693-token-exchange-matrix.csv`](../rfc8693-token-exchange-matrix.csv)
and validated by:

```bash
python3 scripts/check_rfc8693_matrix.py
python3 scripts/security_audit_loop.py
```

When citing an RFC in an issue or review, cite the RFC number and section. Avoid
claiming release readiness from citation text alone; behavior still needs a Rust
test, curl evidence, or real-tenant evidence depending on the claim.
