use serde::Serialize;

#[derive(Serialize)]
pub struct ImplInfo {
    pub id: &'static str,
    pub language: &'static str,
    pub version: &'static str,
    pub status: &'static str,
    pub build: &'static str,
}

#[derive(Serialize)]
pub struct Conformance {
    pub control: u32,
    pub tiers: Vec<&'static str>,
    pub pending: Vec<&'static str>,
}

#[derive(Serialize)]
pub struct Limits {
    pub max_frame_bytes: u64,
    pub max_body_bytes: u64,
}

#[derive(Serialize)]
pub struct Manifest {
    pub protocol: &'static str,
    #[serde(rename = "impl")]
    pub impl_info: ImplInfo,
    pub capabilities: Vec<&'static str>,
    pub conformance: Conformance,
    pub limits: Limits,
}

pub fn get() -> Manifest {
    Manifest {
        protocol: "mf/0",
        impl_info: ImplInfo {
            id: "rust",
            language: "rust",
            version: "0.1.0-alpha.2",
            status: "skeleton",
            build: "cargo build --release (Rust 1.75+); serde/serde_json",
        },
        capabilities: vec!["boundary-guard", "policy-v1"],
        conformance: Conformance {
            control: 0,
            tiers: vec!["L0-static", "L1-control"],
            pending: vec!["L2-behavior", "L3-interop", "L4-chaos"],
        },
        limits: Limits {
            max_frame_bytes: 1048576,
            max_body_bytes: 65536,
        },
    }
}
