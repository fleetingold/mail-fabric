# paste facade

This directory is not a fork of `paste`. It is a three-line compatibility
facade used through `[patch.crates-io]` in the crate root.

Why: `rustls-rustcrypto 0.1.0-pre.0` (latest crates.io release) imports
`paste::paste` at build time. Upstream `paste` is unmaintained
(RUSTSEC-2024-0436, no CVE). The advisory recommends `pastey` as a drop-in
replacement. Keeping the crate name `paste` lets the provider compile without
vendoring its source or changing its import path, while every macro expansion
comes from `pastey` and no `paste` implementation code is built.

Trade-off: `Cargo.lock` still contains a package named `paste`, but it is this
path package (no registry source or checksum), not the unmaintained registry
release. The OSV release gate only scans registry-sourced packages, so `pastey`
is scanned and the facade is not. Revisit when `rustls-rustcrypto` removes its
own `paste` dependency; then delete this directory and the `[patch]` block.
