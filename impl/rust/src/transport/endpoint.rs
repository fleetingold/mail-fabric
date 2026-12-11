// Endpoint grammar lives with the frame codec so both sides share one parser.
pub use super::protocol::{
    canonical_endpoint_with_port, parse_endpoint, upgrade_tls_endpoint, Endpoint,
};
