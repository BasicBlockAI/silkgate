//! Re-exports pure ordered `[[routes]]` types and path matchers from [`crate::core::route_policy`].

pub(super) use crate::core::route_policy::default_routes;
pub use crate::core::route_policy::{ResolvedRoutePolicy, RouteGateLevel, RouteRule};
