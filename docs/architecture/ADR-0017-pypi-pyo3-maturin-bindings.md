# ADR-0017: PyPI bindings via PyO3 and maturin

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

The repository has a clear Python consumer base, but no Python packaging surface yet.

Observed gaps:

- no `pyproject.toml`
- no `maturin` build configuration
- no `pyo3` binding crate
- no wheel build workflow
- no typed Python exception mapping

Issue #75 already frames the desired shape: a thin Python wrapper around the Rust core, not a second implementation.

## Decision

Provide a thin PyO3 + maturin wrapper as an additive distribution channel for Python callers, with Rust remaining the source of truth.

### Required package shape

1. Add a dedicated binding crate, separate from the HTTP server.
2. Expose an in-process exchange API.
3. Map Rust errors to typed Python exceptions.
4. Avoid bypassing Rust validation logic.
5. Keep configuration as explicit input, not hidden ambient state.

### Required release behavior

- build wheels for the supported platform matrix
- publish to TestPyPI before PyPI
- keep the Rust CLI and Docker paths unchanged
- document whether the package is importable-only or importable plus CLI helpers

### Current scope

- Python packaging is additive, not a replacement for the CLI or Docker path.
- The first release can be thin and synchronous.
- Async bindings are a later follow-up.
- Windows wheels are only in scope once Windows itself is a supported delivery target.

## Consequences

- Python consumers get an in-process option instead of shelling out or calling HTTP.
- The Rust core stays canonical.
- Packaging work is isolated from the protocol implementation.

## Validation

This ADR is satisfied when the repo contains a PyO3 binding crate, a `pyproject.toml`, a wheel build path, and import tests that exercise the Rust core through Python.

## Related work

- issue #75
- issue #95
- issue #209
