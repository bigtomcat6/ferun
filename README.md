# Ferun

Ferun is an experimental project exploring a next-generation Rust build
toolchain for local development, AI coding agents, and CI runners. The intended
scope is to reduce physical disk use, reuse compatible build work, shorten build
latency, and support resource-aware CI workflows while staying compatible with
the native Cargo and rustc ecosystem.

## Status

**Bootstrap (v0.1.0).** This repository currently contains only the initial Rust
package: one library target and one binary target. It does not implement build
execution, caching, garbage collection, scheduling, remote storage, CI
integration, or any CLI commands. The binary only reports the package version.

No APIs, commands, repository layout, or milestones are stable. The project is at
a pre-PoC stage; future direction will be driven by experiments and measured
results, and no performance claims are made here.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
