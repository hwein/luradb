//! API error mapping, shared response helpers, and trusted-proxy middleware.
//!
//! Errors from the domain/engine layer embed an HTTP status code as a numeric
//! prefix in the message string (e.g. "404 Not Found: …"). `ApiError` reads
//! that prefix and produces the appropriate HTTP response, including a
//! `Retry-After: 1` header for 429, `Retry-After: 5` for 507 and
//! `Cache-Control: no-store` for 428 responses.

use crate::control::resources::{WriteBlocked, RETRY_AFTER_SECS};
use crate::control::DomainError;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Unified API error that maps anyhow errors to HTTP responses.
/// Extra headers are boxed so the error stays small on every `Result` path.
pub struct ApiError(StatusCode, String, Option<Box<HeaderMap>>);

impl ApiError {
    pub(crate) fn new(status: StatusCode, message: impl Into<String>) -> Self {
        ApiError(status, message.into(), None)
    }

    /// Adds a header to the error response; the plain-text body stays as is.
    pub(crate) fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.2.get_or_insert_with(Default::default).insert(name, value);
        self
    }
}

impl From<WriteBlocked> for ApiError {
    fn from(e: WriteBlocked) -> Self {
        ApiError::new(StatusCode::INSUFFICIENT_STORAGE, e.to_string())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(blocked) = WriteBlocked::in_chain(&e) {
            return blocked.into();
        }
        let msg = e.to_string();
        let status = if msg.starts_with("507") {
            StatusCode::INSUFFICIENT_STORAGE
        } else if msg.starts_with("429") {
            StatusCode::TOO_MANY_REQUESTS
        } else if msg.starts_with("410") {
            StatusCode::GONE
        } else if msg.starts_with("409") {
            StatusCode::CONFLICT
        } else if msg.starts_with("404") {
            StatusCode::NOT_FOUND
        } else if msg.starts_with("413") {
            StatusCode::PAYLOAD_TOO_LARGE
        } else if msg.starts_with("400") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        ApiError::new(status, msg)
    }
}

impl From<DomainError> for ApiError {
    fn from(e: DomainError) -> Self {
        if let Some(blocked) = match &e { DomainError::Failed(cause) => WriteBlocked::in_chain(cause), _ => None } {
            return blocked.into();
        }
        let (status, prefix) = match &e {
            DomainError::InvalidName { .. } => (StatusCode::BAD_REQUEST, "400 Bad Request"),
            DomainError::Exists(_) | DomainError::Collides { .. } | DomainError::Recreated(_) => {
                (StatusCode::CONFLICT, "409 Conflict")
            }
            DomainError::Deleting(_) => (StatusCode::GONE, "410 Gone"),
            DomainError::NotFound(_) => (StatusCode::NOT_FOUND, "404 Not Found"),
            DomainError::Failed(_) => (StatusCode::INTERNAL_SERVER_ERROR, "500 Internal Server Error"),
            DomainError::Stopped => (StatusCode::SERVICE_UNAVAILABLE, "503 Service Unavailable"),
        };
        ApiError::new(status, format!("{prefix}: {e}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.0, self.1).into_response();
        if let Some(headers) = self.2 {
            resp.headers_mut().extend(*headers);
        }
        if self.0 == StatusCode::TOO_MANY_REQUESTS {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, "1".parse().unwrap());
        }
        if self.0 == StatusCode::INSUFFICIENT_STORAGE {
            resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(RETRY_AFTER_SECS));
        }
        // RFC 6585 section 3: a 428 must not be stored by a cache.
        if self.0 == StatusCode::PRECONDITION_REQUIRED {
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        resp
    }
}

/// The resolved real client IP address, set by [`proxy_fn`] on every request.
/// Downstream handlers and loggers can read this from request extensions.
#[derive(Clone, Debug)]
pub struct ClientIp(pub IpAddr);

/// A parsed CIDR range (network address + prefix length).
#[derive(Clone, Debug)]
pub struct ParsedCidr {
    ip: IpAddr,
    prefix_len: u8,
}

impl ParsedCidr {
    /// Parses a CIDR string like `"192.168.0.0/16"` or a plain IP (`"127.0.0.1"`).
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str.parse()?;
            let prefix_len: u8 = prefix_str.parse()?;
            Ok(Self { ip, prefix_len })
        } else {
            let ip: IpAddr = s.parse()?;
            let prefix_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self { ip, prefix_len })
        }
    }

    /// Returns `true` if `addr` falls within this CIDR range.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.ip, addr) {
            (IpAddr::V4(net), IpAddr::V4(check)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let shift = 32u32.saturating_sub(self.prefix_len as u32);
                (u32::from(net) >> shift) == (u32::from(check) >> shift)
            }
            (IpAddr::V6(net), IpAddr::V6(check)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let shift = 128u32.saturating_sub(self.prefix_len as u32);
                (u128::from(net) >> shift) == (u128::from(check) >> shift)
            }
            _ => false,
        }
    }
}

/// Parses a slice of CIDR strings into [`ParsedCidr`] values.
/// Called once at startup; any parse error aborts the server.
pub fn parse_cidrs(strings: &[String]) -> anyhow::Result<Vec<ParsedCidr>> {
    strings.iter().map(|s| ParsedCidr::parse(s)).collect()
}

/// Returns `true` for RFC-1918 private, loopback, and link-local addresses.
fn is_private_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10                                    // 10.0.0.0/8
            || (o[0] == 172 && (o[1] & 0xf0) == 16)     // 172.16.0.0/12
            || (o[0] == 192 && o[1] == 168)              // 192.168.0.0/16
            || (o[0] == 169 && o[1] == 254)              // 169.254.0.0/16
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xfe00) == 0xfc00  // fc00::/7 ULA
            || (seg[0] & 0xffc0) == 0xfe80  // fe80::/10 link-local
        }
    }
}

/// Extracts the real client IP from forwarded headers.
/// Tries `X-Real-IP` first, then scans `X-Forwarded-For` right-to-left
/// for the rightmost non-private IP. Falls back to `fallback`.
fn real_ip_from_headers(headers: &axum::http::HeaderMap, fallback: IpAddr) -> IpAddr {
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let entries: Vec<&str> = xff.split(',').collect();
        for part in entries.iter().rev() {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                if !is_private_ip(ip) {
                    return ip;
                }
            }
        }
    }

    fallback
}

/// Axum middleware (`from_fn_with_state`) that resolves the real client IP.
///
/// - Trusted peer → reads `X-Real-IP` / `X-Forwarded-For` headers.
/// - Untrusted peer or empty CIDR list → uses the direct connection IP.
/// - Sets [`ClientIp`] in request extensions for downstream use.
pub async fn proxy_fn(
    State(cidrs): State<Arc<Vec<ParsedCidr>>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    let client_ip = if !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(peer_ip)) {
        real_ip_from_headers(request.headers(), peer_ip)
    } else {
        peer_ip
    };

    tracing::debug!(client_ip = %client_ip, peer_ip = %peer_ip, "request");
    request.extensions_mut().insert(ClientIp(client_ip));
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    fn make_xff(ip: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_str(ip).unwrap());
        h
    }

    fn make_xri(ip: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_str(ip).unwrap());
        h
    }

    #[test]
    fn cidr_v4_exact() {
        let c = ParsedCidr::parse("127.0.0.1").unwrap();
        assert!(c.contains("127.0.0.1".parse().unwrap()));
        assert!(!c.contains("127.0.0.2".parse().unwrap()));
    }

    #[test]
    fn cidr_v4_range() {
        let c = ParsedCidr::parse("192.168.0.0/16").unwrap();
        assert!(c.contains("192.168.1.5".parse().unwrap()));
        assert!(!c.contains("192.169.0.1".parse().unwrap()));
    }

    #[test]
    fn cidr_v6_exact() {
        let c = ParsedCidr::parse("::1").unwrap();
        assert!(c.contains("::1".parse().unwrap()));
        assert!(!c.contains("::2".parse().unwrap()));
    }

    #[test]
    fn trusted_proxy_xff_gives_real_ip() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let cidrs = [ParsedCidr::parse("127.0.0.1").unwrap()];
        let headers = make_xff("1.2.3.4");

        let client_ip = if !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(peer)) {
            real_ip_from_headers(&headers, peer)
        } else {
            peer
        };

        assert_eq!(client_ip, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_proxy_xri_gives_real_ip() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let cidrs = [ParsedCidr::parse("127.0.0.1").unwrap()];
        let headers = make_xri("5.6.7.8");

        let client_ip = if !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(peer)) {
            real_ip_from_headers(&headers, peer)
        } else {
            peer
        };

        assert_eq!(client_ip, "5.6.7.8".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn non_trusted_proxy_xff_ignored() {
        let peer: IpAddr = "5.6.7.8".parse().unwrap();
        let cidrs = [ParsedCidr::parse("127.0.0.1").unwrap()];
        let headers = make_xff("1.2.3.4");

        let client_ip = if !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(peer)) {
            real_ip_from_headers(&headers, peer)
        } else {
            peer
        };

        assert_eq!(client_ip, peer);
    }

    #[test]
    fn empty_trusted_proxies_uses_peer_ip() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let cidrs: Vec<ParsedCidr> = vec![];
        let headers = make_xff("1.2.3.4");

        let client_ip = if !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(peer)) {
            real_ip_from_headers(&headers, peer)
        } else {
            peer
        };

        assert_eq!(client_ip, peer);
    }

    #[test]
    fn api_error_maps_400_prefix_to_bad_request() {
        let err = ApiError::from(anyhow::anyhow!("400 Bad Request: key must be valid UTF-8"));
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    // A write refused for want of disk space answers 507 with Retry-After: 5
    // and the refusal's text, behind added context too.
    #[tokio::test]
    async fn a_refused_write_maps_to_507_with_retry_after() {
        let resources = crate::control::resources::Resources::default();
        resources.block_for_test(false, false);
        let refused = anyhow::Error::from(resources.check_write().unwrap_err()).context("writing the batch");
        let resp = ApiError::from(refused).into_response();
        assert_eq!(resp.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(resp.headers()[header::RETRY_AFTER], "5");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body, "507 Insufficient Storage: write blocked: disk space below threshold, retry in 5 s");
    }

    #[test]
    fn a_stopped_control_plane_maps_to_service_unavailable() {
        let err = ApiError::from(DomainError::Stopped);
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "503 Service Unavailable: the control plane is not running");
    }
}
