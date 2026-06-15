# ADR-0016: Windows release support

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

The repo does not currently ship a Windows CI job, a Windows artifact, or a Windows install path.

The existing delivery surface is Unix-first:

- release archives are produced for Linux and macOS
- the local Docker path assumes a Linux container runtime
- the Kubernetes path assumes Linux containers and cluster tooling
- the release docs and examples assume a Unix-like shell

Windows support is therefore not something the current repository can honestly claim yet.

## Decision

Do not claim Windows as a first-class release target until the repo can build, test, package, and verify on Windows in CI.

### Required proof before Windows becomes first-class

1. Windows CI jobs must run the relevant test and lint lanes.
2. The build must not depend on Unix shell features for core release steps.
3. A Windows artifact must exist, such as a native zip or installer.
4. Integrity verification must be defined for the Windows artifact.
5. Any platform-specific runtime limits must be documented.

### Current scope

- Source compatibility on Windows is a future concern, not a shipped promise.
- PyPI wheels should not silently imply Windows support unless the Windows path is proven.
- Docker and Kubernetes do not count as Windows support.

## Consequences

- The repo stays honest about the operating systems it actually ships for.
- Windows can be added later without changing the meaning of current release artifacts.
- Users on Windows will know whether they need WSL, source build, or a later native package.

## Validation

This ADR is satisfied when there is a Windows CI lane and a real Windows artifact story, or when the repo explicitly documents Windows as deferred.

## Related work

- issue #209
- issue #75
