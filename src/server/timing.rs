//! The time the server took for a request, from the arrival of its head to
//! the response head, as the `Server-Timing` header of the REST listeners.

use crate::auth::middleware::KeyAccepted;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use std::time::{Duration, Instant};

const SERVER_TIMING: HeaderName = HeaderName::from_static("server-timing");

/// When the head of a request arrived; an extension of every request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrival(pub(crate) Instant);

/// Which responses of a listener carry the header.
#[derive(Clone, Copy, Debug)]
pub enum ServerTiming {
    /// None, on the MCP listener: its tool results carry the time.
    Off,
    /// Those to a request with a valid key; the time of any other would tell
    /// an anonymous caller about the key check and the server's load.
    KeyAccepted,
    /// All, with auth off.
    All,
}

impl ServerTiming {
    /// For a REST listener.
    pub(crate) fn rest(auth_enabled: bool) -> Self {
        if auth_enabled {
            Self::KeyAccepted
        } else {
            Self::All
        }
    }

    pub(crate) fn add_to(self, response: &mut Response, elapsed: Duration) {
        let sent = match self {
            Self::Off => false,
            Self::KeyAccepted => response.extensions().get::<KeyAccepted>().is_some(),
            Self::All => true,
        };
        if !sent || response.status() == StatusCode::UNAUTHORIZED {
            return;
        }
        if let Ok(value) = HeaderValue::try_from(header_value(elapsed)) {
            response.headers_mut().insert(SERVER_TIMING, value);
        }
    }
}

/// Milliseconds with three decimals.
fn header_value(elapsed: Duration) -> String {
    let micros = elapsed.as_micros();
    format!("total;dur={}.{:03}", micros / 1000, micros % 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_timing_is_in_milliseconds_with_three_decimals() {
        assert_eq!(header_value(Duration::from_micros(1500)), "total;dur=1.500");
        assert_eq!(header_value(Duration::ZERO), "total;dur=0.000");
        assert_eq!(header_value(Duration::from_secs(2)), "total;dur=2000.000");
        assert_eq!(header_value(Duration::from_micros(12_007)), "total;dur=12.007");
    }

    // A key revoked between the key check and the handler still ends in 401.
    #[test]
    fn server_timing_never_goes_on_a_401() {
        let header = |timing: ServerTiming, status: StatusCode| {
            let mut response = Response::new(axum::body::Body::empty());
            *response.status_mut() = status;
            response.extensions_mut().insert(KeyAccepted);
            timing.add_to(&mut response, Duration::from_micros(1500));
            response.headers().get(SERVER_TIMING).cloned()
        };
        let expected = Some(HeaderValue::from_static("total;dur=1.500"));
        assert_eq!(header(ServerTiming::KeyAccepted, StatusCode::OK), expected);
        assert_eq!(header(ServerTiming::KeyAccepted, StatusCode::UNAUTHORIZED), None);
        assert_eq!(header(ServerTiming::Off, StatusCode::OK), None);
    }
}
