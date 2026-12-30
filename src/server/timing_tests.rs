//! `Server-Timing` on the listeners: which responses carry it.

use super::mcp_tests::{create_user, http, rest_call, with_admin, with_mcp, Client};
use super::tests::{exchange, get, with_tuned_server};
use super::*;
use std::os::unix::fs::MetadataExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// The values of the header in a lower-cased response head.
fn timings(head: &str) -> Vec<&str> {
    head.lines().filter_map(|line| line.strip_prefix("server-timing: ")).collect()
}

/// Exactly one header, `total;dur=<digits>.<three digits>`.
fn assert_timed(head: &str) {
    let values = timings(head);
    let [value] = values[..] else { panic!("not exactly one Server-Timing: {head}") };
    let (whole, decimals) = value.strip_prefix("total;dur=").and_then(|ms| ms.split_once('.')).expect(value);
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    assert!(digits(whole) && digits(decimals) && decimals.len() == 3, "{value}");
}

fn assert_untimed(head: &str) {
    assert!(timings(head).is_empty(), "{head}");
}

#[test]
fn server_timing_on_a_200_with_a_valid_key() {
    let admin_key = "lura_timing_200_admin";
    with_tuned_server(
        |cfg| {
            with_admin(cfg, admin_key);
            cfg.json.enabled = true;
        },
        |addr| async move {
            // The export is a stream.
            for path in ["/version", "/store-api/domains", "/store-api/json/default/export"] {
                let (status, head, _) = exchange(addr, &rest_call("GET", path, Some(admin_key), "")).await;
                assert_eq!(status, 200, "{path}");
                assert_timed(&head);
            }
        },
    );
}

#[test]
fn server_timing_on_a_404_with_a_valid_key() {
    let admin_key = "lura_timing_404_admin";
    with_tuned_server(
        |cfg| with_admin(cfg, admin_key),
        |addr| async move {
            for path in ["/store-api/kv/default/keys/missing", "/no-such-route"] {
                let (status, head, _) = exchange(addr, &rest_call("GET", path, Some(admin_key), "")).await;
                assert_eq!(status, 404, "{path}");
                assert_timed(&head);
            }
        },
    );
}

#[test]
fn server_timing_on_a_403_with_a_valid_key() {
    let admin_key = "lura_timing_403_admin";
    with_tuned_server(
        |cfg| with_admin(cfg, admin_key),
        |addr| async move {
            let key = create_user(addr, admin_key, "zoe").await;
            let (status, head, _) = exchange(addr, &rest_call("GET", "/store-api/config", Some(&key), "")).await;
            assert_eq!(status, 403);
            assert_timed(&head);
        },
    );
}

#[test]
fn server_timing_not_on_a_401() {
    with_tuned_server(
        |cfg| with_admin(cfg, "lura_timing_401_admin"),
        |addr| async move {
            for key in [None, Some("lura_not_a_key")] {
                let (status, head, _) = exchange(addr, &rest_call("GET", "/store-api/domains", key, "")).await;
                assert_eq!(status, 401);
                assert_untimed(&head);
            }
        },
    );
}

#[test]
fn server_timing_not_on_routes_without_a_key() {
    let admin_key = "lura_timing_open_admin";
    with_tuned_server(
        |cfg| {
            with_admin(cfg, admin_key);
            cfg.server.swagger_enabled = true;
        },
        |addr| async move {
            for path in ["/health", "/", "/test-ui/", "/api-docs/openapi.json"] {
                for key in [None, Some(admin_key)] {
                    let (status, head, _) = exchange(addr, &rest_call("GET", path, key, "")).await;
                    assert_eq!(status, 200, "{path}");
                    assert_untimed(&head);
                }
            }
        },
    );
}

#[test]
fn server_timing_on_every_response_with_auth_off() {
    with_tuned_server(
        |_| {},
        |addr| async move {
            for (path, expected) in [("/health", 200), ("/", 200), ("/store-api/domains", 200), ("/no-such-route", 404)] {
                let (status, head, _) = exchange(addr, &get(path)).await;
                assert_eq!(status, expected, "{path}");
                assert_timed(&head);
            }
        },
    );
}

/// The lower-cased response to `raw` over the Unix socket at `path`.
async fn over_unix_socket(path: &Path, raw: &str) -> String {
    let mut stream = UnixStream::connect(path).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).to_ascii_lowercase()
}

#[test]
fn server_timing_over_the_unix_socket_with_a_valid_key() {
    let admin_key = "lura_timing_uds_admin";
    let dir = tempfile::TempDir::new().unwrap();
    let sock = dir.path().join("luradb.sock");
    with_tuned_server(
        |cfg| {
            with_admin(cfg, admin_key);
            cfg.server.unix_socket_path = Some(sock.to_string_lossy().into_owned());
        },
        |_| async {
            let response = over_unix_socket(&sock, &rest_call("GET", "/version", Some(admin_key), "")).await;
            assert!(response.starts_with("http/1.1 200"), "{response}");
            assert_timed(&response);
            let response = over_unix_socket(&sock, &rest_call("GET", "/version", None, "")).await;
            assert!(response.starts_with("http/1.1 401"), "{response}");
            assert_untimed(&response);
        },
    );
}

#[test]
fn server_timing_over_the_unix_socket_for_a_trusted_uid() {
    let dir = tempfile::TempDir::new().unwrap();
    let sock = dir.path().join("luradb.sock");
    with_tuned_server(
        |cfg| {
            with_admin(cfg, "lura_timing_uid_admin");
            cfg.auth.trusted_uids = vec![std::fs::metadata(dir.path()).unwrap().uid()];
            cfg.server.unix_socket_path = Some(sock.to_string_lossy().into_owned());
        },
        |_| async {
            let response = over_unix_socket(&sock, &rest_call("GET", "/version", None, "")).await;
            assert!(response.starts_with("http/1.1 200"), "{response}");
            assert_timed(&response);
        },
    );
}

// With auth off, where every REST response carries it.
#[test]
fn server_timing_not_on_mcp_responses() {
    with_mcp(
        |_| {},
        |_, mcp| async move {
            let mut client = Client::new(mcp, None);
            let answer = client.initialize().await;
            assert_eq!(answer.status, 200);
            assert_untimed(&answer.head);
            let answer = client.call("whoami", json!({})).await;
            assert_eq!(answer.status, 200);
            assert_untimed(&answer.head);
        },
    );
}

#[test]
fn server_timing_not_on_the_oauth_routes() {
    with_mcp(
        |cfg| {
            with_admin(cfg, "lura_timing_oauth_admin");
            cfg.mcp.oauth_enabled = true;
            cfg.mcp.public_url = "http://localhost:3100".to_string();
        },
        |_, mcp| async move {
            let (status, head, _) = exchange(mcp, &http("GET", "/.well-known/oauth-protected-resource", &[], "")).await;
            assert_eq!(status, 200);
            assert_untimed(&head);
            let form = [("Content-Type", "application/x-www-form-urlencoded")];
            let body = "grant_type=refresh_token&refresh_token=unknown&client_id=unknown";
            let (status, head, _) = exchange(mcp, &http("POST", "/oauth/token", &form, body)).await;
            assert_eq!(status, 400);
            assert_untimed(&head);
        },
    );
}
