//! HTTP header names shared by the grid filters.
//!
//! The consumer and provider filters form the two ends of one hop, so their
//! routing headers are protocol contract rather than private implementation
//! details.

/// Request header carrying the selected candidate's stable ID.
pub(crate) const CANDIDATE_HEADER: http::header::HeaderName =
    http::header::HeaderName::from_static("x-ai-routing-candidate");

/// Request header carrying the provider-hop request correlation ID.
pub(crate) const PROVIDER_HOP_REQUEST_ID_HEADER: http::header::HeaderName =
    http::header::HeaderName::from_static("x-ai-routing-request-id");

/// Request header carrying the serving overlay revision.
pub(crate) const OVERLAY_REVISION_HEADER: http::header::HeaderName =
    http::header::HeaderName::from_static("x-ai-routing-revision");

/// Response header carrying the site selected by Grid.
pub(crate) const ROUTE_SITE_HEADER: http::header::HeaderName = http::header::HeaderName::from_static("x-grid-site");

/// Response header carrying the cluster selected by Grid.
pub(crate) const ROUTE_BACKEND_HEADER: http::header::HeaderName =
    http::header::HeaderName::from_static("x-grid-backend");

/// Response header naming why this gateway refused a request with 503.
pub(crate) const REFUSAL_HEADER: http::header::HeaderName = http::header::HeaderName::from_static("x-grid-refusal");
