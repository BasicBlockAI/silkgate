//! Re-exports pure ordered `[[routes]]` types and host/path matchers from [`crate::core::route_policy`].

pub(super) use crate::core::route_policy::default_routes;
pub use crate::core::route_policy::{
    ResolvedRoutePolicy, RouteGateLevel, RouteRule, canonicalize_host_pattern,
    host_pattern_matches, host_pattern_matches_rfc6125_single_label, normalize_request_host,
};
