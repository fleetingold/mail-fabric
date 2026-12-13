//! Local compatibility facade for the unmaintained `paste` crate.
//!
//! `rustls-rustcrypto 0.1.0-pre.0` imports `paste::paste` at build time to
//! generate algorithm boilerplate. Upstream `paste` is archived and carries
//! RUSTSEC-2024-0436 (unmaintained, no CVE). This workspace patches the
//! registry crate to this facade, which re-exports the maintained drop-in
//! successor `pastey`. No upstream `paste` source is compiled.
pub use pastey::paste;
