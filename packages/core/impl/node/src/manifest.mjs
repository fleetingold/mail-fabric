export const IMPL_ID = "node";
export const IMPL_VERSION = "0.1.0-alpha.1";

export function getManifest() {
  return {
    protocol: "mf/0",
    impl: {
      id: IMPL_ID,
      language: "node",
      version: IMPL_VERSION,
      status: "skeleton",
      build: "node >= 20; zero runtime dependencies",
    },
    capabilities: ["boundary-guard", "policy/1"],
    conformance: {
      control: 0,
      tiers: ["L0-static", "L1-control"],
      pending: ["L2-behavior", "L3-interop", "L4-chaos"],
    },
    limits: {
      max_frame_bytes: 1048576,
      max_body_bytes: 65536,
    },
  };
}
