//! OAuth on the MCP listener, end to end: registration, sign-in with an API
//! key, code exchange with PKCE, refresh, revocation, written by hand as a
//! client and a browser send them.

use super::mcp_tests::{create_user, http, mcp_config, rest_call, rest_ok, with_admin, with_mcp, Client};
use super::tests::{exchange, request, then_shutdown};
use super::*;

const PUBLIC_URL: &str = "http://localhost:3100";
const REDIRECT: &str = "http://127.0.0.1:9000/callback";
const VERIFIER: &str = "a-pkce-verifier-with-enough-entropy-0123456789-clé";

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(name, value)| format!("{name}={}", encode(value))).collect::<Vec<_>>().join("&")
}

fn post_form(path: &str, body: &str, origin: Option<&str>) -> String {
    let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded")];
    if let Some(origin) = origin {
        headers.push(("Origin", origin));
    }
    http("POST", path, &headers, body)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| line.strip_prefix(&format!("{name}: "))).map(str::trim)
}

/// The value of the query parameter `name` in `url`.
fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let value = query.split('&').find_map(|pair| pair.strip_prefix(&format!("{name}=")))?;
    let mut bytes = Vec::new();
    let mut chars = value.as_bytes().iter();
    while let Some(&b) = chars.next() {
        if b == b'%' {
            let hex = [*chars.next()?, *chars.next()?];
            bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes).ok()
}

fn json_of(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(body)))
}

/// OAuth on, with an admin.
fn oauth_config(dir: &Path, admin_key: &str) -> LuraConfig {
    mcp_config(dir, |cfg| {
        with_admin(cfg, admin_key);
        cfg.mcp.oauth_enabled = true;
        cfg.mcp.public_url = PUBLIC_URL.to_string();
    })
}

fn with_oauth<F, Fut>(admin_key: &str, client: F)
where
    F: FnOnce(SocketAddr, SocketAddr) -> Fut,
    Fut: Future<Output = ()>,
{
    with_oauth_at(PUBLIC_URL, admin_key, client);
}

fn with_oauth_at<F, Fut>(public_url: &str, admin_key: &str, client: F)
where
    F: FnOnce(SocketAddr, SocketAddr) -> Fut,
    Fut: Future<Output = ()>,
{
    let dir = tempfile::TempDir::new().unwrap();
    let mut config = oauth_config(dir.path(), admin_key);
    config.mcp.public_url = public_url.to_string();
    let server = Server::start(Arc::new(config), &dir.path().join("luradb.toml")).unwrap();
    let (rest, mcp) = (server.http_addr.unwrap(), server.mcp_addr.unwrap());
    tokio::runtime::Runtime::new().unwrap().block_on(client(rest, mcp));
    server.shutdown().unwrap();
}

async fn register(mcp: SocketAddr) -> String {
    let body = json!({ "client_name": "Agent 🦒", "redirect_uris": [REDIRECT] }).to_string();
    let (status, body) = request(mcp, &http("POST", "/oauth/register", &[("Content-Type", "application/json")], &body)).await;
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    json_of(&body)["client_id"].as_str().unwrap().to_string()
}

fn authorize_params(client_id: &str, method: &str) -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
        ("redirect_uri", REDIRECT.to_string()),
        ("code_challenge", crate::auth::oauth::s256(VERIFIER)),
        ("code_challenge_method", method.to_string()),
        ("state", "xyz ✓".to_string()),
        ("resource", format!("{PUBLIC_URL}/mcp")),
    ]
}

fn as_pairs<'a>(params: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    params.iter().map(|(name, value)| (*name, value.as_str())).collect()
}

/// The sign-in page: status, head, HTML.
async fn sign_in_page(mcp: SocketAddr, params: &[(&'static str, String)]) -> (u16, String, String) {
    let target = format!("/oauth/authorize?{}", form(&as_pairs(params)));
    let (status, head, body) = exchange(mcp, &http("GET", &target, &[], "")).await;
    (status, head, String::from_utf8_lossy(&body).into_owned())
}

fn csrf_of(page: &str) -> String {
    let start = page.find("name=\"csrf\" value=\"").expect("csrf field") + "name=\"csrf\" value=\"".len();
    page[start..start + page[start..].find('"').unwrap()].to_string()
}

/// Submits the sign-in form: status, head, body.
async fn submit(mcp: SocketAddr, params: &[(&'static str, String)], extra: &[(&str, &str)]) -> (u16, String, String) {
    let mut pairs = as_pairs(params);
    pairs.extend_from_slice(extra);
    let (status, head, body) = exchange(mcp, &post_form("/oauth/authorize", &form(&pairs), Some(PUBLIC_URL))).await;
    (status, head, String::from_utf8_lossy(&body).into_owned())
}

/// Signs in with `api_key` and returns the code.
async fn sign_in(mcp: SocketAddr, client_id: &str, api_key: &str) -> String {
    let params = authorize_params(client_id, "S256");
    let (status, _, page) = sign_in_page(mcp, &params).await;
    assert_eq!(status, 200, "{page}");
    let csrf = csrf_of(&page);
    let (status, head, body) = submit(mcp, &params, &[("csrf", &csrf), ("api_key", api_key), ("decision", "allow")]).await;
    assert_eq!(status, 302, "{head}{body}");
    let location = header(&head, "location").unwrap();
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz ✓"));
    query_param(location, "code").expect("a code")
}

async fn token(mcp: SocketAddr, pairs: &[(&str, &str)]) -> (u16, Value) {
    let (status, body) = request(mcp, &post_form("/oauth/token", &form(pairs), None)).await;
    (status, json_of(&body))
}

async fn exchange_code(mcp: SocketAddr, client_id: &str, code: &str, verifier: &str) -> (u16, Value) {
    token(
        mcp,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id),
            ("code_verifier", verifier),
            ("resource", &format!("{PUBLIC_URL}/mcp")),
        ],
    )
    .await
}

async fn refresh(mcp: SocketAddr, client_id: &str, refresh_token: &str) -> (u16, Value) {
    token(mcp, &[("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", client_id)]).await
}

/// The `whoami` tool on a new session with `access_token`: HTTP status and
/// the user's name.
async fn whoami(mcp: SocketAddr, access_token: &str) -> (u16, Option<String>) {
    let mut client = Client::new(mcp, Some(access_token));
    let initialized = client.initialize().await;
    if initialized.status != 200 {
        return (initialized.status, None);
    }
    let answer = client.call("whoami", json!({})).await;
    let name = answer.message.as_ref().and_then(|m| m["result"]["structuredContent"]["name"].as_str().map(String::from));
    (answer.status, name)
}

#[test]
fn both_metadata_documents_describe_this_server() {
    with_oauth("lura_oauth_meta_admin", |_, mcp| async move {
        let (status, body) = request(mcp, &http("GET", "/.well-known/oauth-protected-resource", &[], "")).await;
        assert_eq!(status, 200);
        let resource = json_of(&body);
        assert_eq!(resource["resource"], json!(format!("{PUBLIC_URL}/mcp")));
        assert_eq!(resource["authorization_servers"], json!([PUBLIC_URL]));
        assert_eq!(resource["bearer_methods_supported"], json!(["header"]));

        let (status, body) = request(mcp, &http("GET", "/.well-known/oauth-authorization-server", &[], "")).await;
        assert_eq!(status, 200);
        let server = json_of(&body);
        assert_eq!(server["issuer"], json!(PUBLIC_URL));
        for (field, path) in [
            ("authorization_endpoint", "/oauth/authorize"),
            ("token_endpoint", "/oauth/token"),
            ("registration_endpoint", "/oauth/register"),
            ("revocation_endpoint", "/oauth/revoke"),
        ] {
            assert_eq!(server[field], json!(format!("{PUBLIC_URL}{path}")), "{field}");
        }
        assert_eq!(server["response_types_supported"], json!(["code"]));
        assert_eq!(server["grant_types_supported"], json!(["authorization_code", "refresh_token"]));
        assert_eq!(server["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(server["token_endpoint_auth_methods_supported"], json!(["none"]));
        assert_eq!(server["scopes_supported"], json!([]));

        // The challenge without a credential points there.
        let answer = Client::new(mcp, None).initialize().await;
        assert_eq!(answer.status, 401);
        let challenge = format!("resource_metadata=\"{PUBLIC_URL}/.well-known/oauth-protected-resource\"");
        assert!(header(&answer.head, "www-authenticate").unwrap().contains(&challenge), "{}", answer.head);
    });
}

async fn get(mcp: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    request(mcp, &http("GET", path, &[], "")).await
}

/// `path` answers 200 with the same body as `root`.
async fn assert_same_document(mcp: SocketAddr, path: &str, root: &str) {
    let (status, expected) = get(mcp, root).await;
    assert_eq!(status, 200, "{root}");
    let (status, body) = get(mcp, path).await;
    assert_eq!(status, 200, "{path}");
    assert_eq!(body, expected, "{path}");
}

/// `path` answers like an unknown route: 404 with an empty body, for GET
/// and POST.
async fn assert_not_found(mcp: SocketAddr, path: &str) {
    for method in ["GET", "POST"] {
        let (status, body) = request(mcp, &http(method, path, &[], "")).await;
        assert_eq!((status, String::from_utf8_lossy(&body).as_ref()), (404, ""), "{method} {path}");
    }
}

const AS_ROOT: &str = "/.well-known/oauth-authorization-server";
const PR_ROOT: &str = "/.well-known/oauth-protected-resource";

// RFC 8414 and RFC 9728 insert the well-known segment between the host and
// the path of the public URL; the root routes and the challenge stay.
#[test]
fn under_a_public_path_the_metadata_is_also_at_the_well_known_paths() {
    const PATHED: &str = "https://db.example.com/luradb";
    with_oauth_at(PATHED, "lura_oauth_pathed_admin", |_, mcp| async move {
        assert_same_document(mcp, "/.well-known/oauth-authorization-server/luradb", AS_ROOT).await;
        assert_same_document(mcp, "/.well-known/oauth-protected-resource/luradb/mcp", PR_ROOT).await;
        for path in ["/.well-known/oauth-authorization-server/luradb", "/.well-known/oauth-protected-resource/luradb/mcp"] {
            let (status, body) = request(mcp, &http("POST", path, &[], "")).await;
            assert_eq!((status, body.is_empty()), (404, true), "POST {path}");
        }
        let (_, body) = get(mcp, "/.well-known/oauth-authorization-server/luradb").await;
        assert_eq!(json_of(&body)["issuer"], json!(PATHED));

        assert_not_found(mcp, "/unknown").await;
        for path in [
            "/.well-known/oauth-authorization-server/other",
            "/.well-known/oauth-authorization-server/luradb/",
            "/.well-known/oauth-authorization-server/LuraDB",
            "/.well-known/oauth-protected-resource/luradb",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            assert_not_found(mcp, path).await;
        }

        let answer = Client::new(mcp, None).initialize().await;
        assert_eq!(answer.status, 401);
        let challenge = format!("resource_metadata=\"{PATHED}/.well-known/oauth-protected-resource\"");
        assert!(header(&answer.head, "www-authenticate").unwrap().contains(&challenge), "{}", answer.head);
    });
}

#[test]
fn without_a_public_path_the_resource_metadata_is_also_under_mcp() {
    with_oauth("lura_oauth_rootpath_admin", |_, mcp| async move {
        assert_same_document(mcp, "/.well-known/oauth-protected-resource/mcp", PR_ROOT).await;
        assert_not_found(mcp, "/.well-known/oauth-authorization-server/x").await;
    });
}

// The public path is compared as sent, never read as a route pattern.
#[test]
fn a_public_path_with_pattern_characters_matches_only_itself() {
    with_oauth_at("https://db.example.com/{x}/{*rest}", "lura_oauth_pattern_admin", |_, mcp| async move {
        assert_same_document(mcp, "/.well-known/oauth-authorization-server/{x}/{*rest}", AS_ROOT).await;
        assert_same_document(mcp, "/.well-known/oauth-protected-resource/{x}/{*rest}/mcp", PR_ROOT).await;
        for path in [
            "/.well-known/oauth-authorization-server/y/z",
            "/.well-known/oauth-authorization-server/%7Bx%7D/%7B*rest%7D",
            "/.well-known/oauth-protected-resource/y/z/mcp",
            "/.well-known/oauth-protected-resource/{x}/{*rest}",
        ] {
            assert_not_found(mcp, path).await;
        }
    });
}

#[test]
fn without_oauth_no_metadata_path_exists() {
    let tune = |cfg: &mut LuraConfig| {
        with_admin(cfg, "lura_oauth_nometa_admin");
        cfg.mcp.public_url = "https://db.example.com/luradb".to_string();
    };
    with_mcp(tune, |_, mcp| async move {
        for path in [
            AS_ROOT,
            PR_ROOT,
            "/.well-known/oauth-authorization-server/luradb",
            "/.well-known/oauth-protected-resource/luradb/mcp",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            assert_not_found(mcp, path).await;
        }
    });
}

#[test]
fn registration_takes_valid_redirect_uris_only() {
    with_oauth("lura_oauth_register_admin", |_, mcp| async move {
        assert_eq!(register(mcp).await.len(), 64);
        let body = json!({ "client_name": "x", "redirect_uris": ["http://evil.example.com/cb"] }).to_string();
        let (status, body) = request(mcp, &http("POST", "/oauth/register", &[("Content-Type", "application/json")], &body)).await;
        assert_eq!(status, 400);
        assert_eq!(json_of(&body)["error"], json!("invalid_redirect_uri"));
    });
}

// Every body that is not a JSON object gets the JSON error of RFC 7591 and
// costs nothing of the ten registrations an hour.
#[test]
fn a_body_that_is_no_json_object_gets_a_json_error() {
    with_oauth("lura_oauth_register_body_admin", |_, mcp| async move {
        let valid = json!({ "client_name": "Agent 🦒", "redirect_uris": [REDIRECT] }).to_string();
        let refused = |content_type: Option<&'static str>, body: &str| {
            let headers: Vec<_> = content_type.map(|value| ("Content-Type", value)).into_iter().collect();
            let raw = http("POST", "/oauth/register", &headers, body);
            async move {
                let (status, head, answer) = exchange(mcp, &raw).await;
                assert_eq!(status, 400, "{}", String::from_utf8_lossy(&answer));
                assert_eq!(header(&head, "content-type"), Some("application/json"));
                assert_eq!(header(&head, "cache-control"), Some("no-store"));
                let answer = json_of(&answer);
                assert_eq!(answer["error"], json!("invalid_client_metadata"));
                answer["error_description"].as_str().unwrap().to_string()
            }
        };
        for content_type in [Some("application/x-www-form-urlencoded"), Some("text/plain"), None] {
            let description = refused(content_type, &valid).await;
            assert!(description.contains("Content-Type"), "{content_type:?}: {description}");
        }
        refused(Some("application/json"), "{bad").await;
        assert_eq!(refused(Some("application/json"), "[1]").await, "the body must be a JSON object");
        for _ in 0..10 {
            register(mcp).await;
        }
    });
}

// Ten registrations per client IP an hour; behind a trusted proxy every
// client counts on its own, and a refused registration counts not at all.
#[test]
fn the_eleventh_registration_from_one_ip_is_refused() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut config = oauth_config(dir.path(), "lura_oauth_quota_admin");
    config.proxy.trusted_proxies = vec!["127.0.0.1".to_string()];
    let server = Server::start(Arc::new(config), &dir.path().join("luradb.toml")).unwrap();
    let mcp = server.mcp_addr.unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        for _ in 0..10 {
            register(mcp).await;
        }
        let post = |body: &Value, forwarded: Option<&str>| {
            let mut headers = vec![("Content-Type", "application/json")];
            headers.extend(forwarded.map(|ip| ("X-Forwarded-For", ip)));
            http("POST", "/oauth/register", &headers, &body.to_string())
        };
        let body = json!({ "client_name": "Agent 🦒", "redirect_uris": [REDIRECT] });
        let (status, head, answer) = exchange(mcp, &post(&body, None)).await;
        assert_eq!(status, 429, "{}", String::from_utf8_lossy(&answer));
        assert_eq!(
            json_of(&answer),
            json!({ "error": "temporarily_unavailable", "error_description": "too many registrations; try again later" })
        );
        let retry_after: u64 = header(&head, "retry-after").expect("Retry-After").parse().unwrap();
        assert!((1..=3600).contains(&retry_after), "{retry_after}");

        let too_many = json!({ "client_name": "Agent 🦒", "redirect_uris": vec![REDIRECT; 11] });
        let (status, answer) = request(mcp, &post(&too_many, None)).await;
        assert_eq!((status, json_of(&answer)["error"].clone()), (400, json!("invalid_redirect_uri")));

        let (status, answer) = request(mcp, &post(&body, Some("203.0.113.7"))).await;
        assert_eq!(status, 201, "{}", String::from_utf8_lossy(&answer));
    });
    server.shutdown().unwrap();
}

// The complete flow: register, sign in with an API key, exchange the code
// with its verifier, call a tool with the token; the token is no API key on
// the REST listener.
#[test]
fn the_code_flow_ends_in_a_tool_call_with_the_token() {
    let admin_key = "lura_oauth_flow_admin";
    with_oauth(admin_key, |rest, mcp| async move {
        let key = create_user(rest, admin_key, "zoe-agent").await;
        let client_id = register(mcp).await;
        let code = sign_in(mcp, &client_id, &key).await;
        let (status, tokens) = exchange_code(mcp, &client_id, &code, VERIFIER).await;
        assert_eq!(status, 200, "{tokens}");
        assert_eq!(tokens["token_type"], json!("Bearer"));
        assert_eq!(tokens["expires_in"], json!(3600));
        let access = tokens["access_token"].as_str().unwrap();
        assert!(access.starts_with("lura_at_") && tokens["refresh_token"].as_str().unwrap().starts_with("lura_rt_"));

        assert_eq!(whoami(mcp, access).await, (200, Some("zoe-agent".to_string())));
        let mut client = Client::new(mcp, Some(access));
        assert_eq!(client.initialize().await.status, 200);

        let (status, _) = request(rest, &rest_call("GET", "/store-api/auth/whoami", Some(access), "")).await;
        assert_eq!(status, 401, "an access token is no API key over REST");

        // A code works once.
        let (status, error) = exchange_code(mcp, &client_id, &code, VERIFIER).await;
        assert_eq!((status, error["error"].clone()), (400, json!("invalid_grant")));
    });
}

#[test]
fn plain_pkce_and_a_wrong_verifier_are_refused() {
    let admin_key = "lura_oauth_pkce_admin";
    with_oauth(admin_key, |_, mcp| async move {
        let client_id = register(mcp).await;
        let (status, head, _) = sign_in_page(mcp, &authorize_params(&client_id, "plain")).await;
        assert_eq!(status, 302);
        let location = header(&head, "location").unwrap();
        assert_eq!(query_param(location, "error").as_deref(), Some("invalid_request"), "{location}");
        assert_eq!(query_param(location, "state").as_deref(), Some("xyz ✓"));

        let code = sign_in(mcp, &client_id, admin_key).await;
        let (status, error) = exchange_code(mcp, &client_id, &code, "another-verifier-of-sufficient-length-000000").await;
        assert_eq!((status, error["error"].clone()), (400, json!("invalid_grant")));
    });
}

// Errors before the redirect URI is proven are shown, not redirected.
#[test]
fn an_unknown_client_or_redirect_uri_gets_an_error_page() {
    with_oauth("lura_oauth_page_admin", |_, mcp| async move {
        let client_id = register(mcp).await;
        let (status, head, _) = sign_in_page(mcp, &authorize_params("unknown", "S256")).await;
        assert_eq!(status, 400);
        assert!(header(&head, "location").is_none());
        let mut params = authorize_params(&client_id, "S256");
        params[2].1 = "http://127.0.0.1:9000/elsewhere".to_string();
        let (status, head, _) = sign_in_page(mcp, &params).await;
        assert_eq!(status, 400);
        assert!(header(&head, "location").is_none());

        let (status, head, page) = sign_in_page(mcp, &authorize_params(&client_id, "S256")).await;
        assert_eq!(status, 200);
        assert_eq!(header(&head, "content-security-policy"), Some("default-src 'none'; style-src 'self'; form-action 'self'"));
        assert_eq!(header(&head, "x-frame-options"), Some("deny"));
        assert!(page.contains("Agent 🦒") && page.contains("127.0.0.1:9000") && !page.contains("<script"), "{page}");
    });
}

#[test]
fn the_sign_in_form_needs_its_csrf_token_and_origin() {
    let admin_key = "lura_oauth_csrf_admin";
    with_oauth(admin_key, |_, mcp| async move {
        let client_id = register(mcp).await;
        let params = authorize_params(&client_id, "S256");
        let (_, _, page) = sign_in_page(mcp, &params).await;
        let csrf = csrf_of(&page);
        for extra in [vec![], vec![("csrf", "0".repeat(64))]] {
            let mut fields: Vec<(&str, &str)> = extra.iter().map(|(n, v)| (*n, v.as_str())).collect();
            fields.extend([("api_key", admin_key), ("decision", "allow")]);
            let (status, _, _) = submit(mcp, &params, &fields).await;
            assert_eq!(status, 400);
        }
        let mut pairs = as_pairs(&params);
        pairs.extend([("csrf", csrf.as_str()), ("api_key", admin_key), ("decision", "allow")]);
        for origin in [None, Some("http://evil.example.com")] {
            let (status, _) = request(mcp, &post_form("/oauth/authorize", &form(&pairs), origin)).await;
            assert_eq!(status, 403, "{origin:?}");
        }
        let (status, head, _) = submit(mcp, &params, &[("csrf", &csrf), ("api_key", admin_key), ("decision", "deny")]).await;
        assert_eq!(status, 302);
        assert_eq!(query_param(header(&head, "location").unwrap(), "error").as_deref(), Some("access_denied"));
    });
}

#[test]
fn five_wrong_api_keys_block_the_sign_in() {
    with_oauth("lura_oauth_limit_admin", |_, mcp| async move {
        let client_id = register(mcp).await;
        let params = authorize_params(&client_id, "S256");
        let (_, _, page) = sign_in_page(mcp, &params).await;
        let csrf = csrf_of(&page);
        for attempt in 1..=5 {
            let (status, _, page) = submit(mcp, &params, &[("csrf", &csrf), ("api_key", "lura_wrong"), ("decision", "allow")]).await;
            assert_eq!(status, 200, "attempt {attempt}");
            assert!(page.contains("The API key is not valid."), "{page}");
        }
        let (status, _, _) = submit(mcp, &params, &[("csrf", &csrf), ("api_key", "lura_wrong"), ("decision", "allow")]).await;
        assert_eq!(status, 429);
    });
}

#[test]
fn refreshing_rotates_and_reusing_an_old_refresh_token_revokes_the_grant() {
    let admin_key = "lura_oauth_refresh_admin";
    with_oauth(admin_key, |_, mcp| async move {
        let client_id = register(mcp).await;
        let code = sign_in(mcp, &client_id, admin_key).await;
        let (_, first) = exchange_code(mcp, &client_id, &code, VERIFIER).await;
        let first_refresh = first["refresh_token"].as_str().unwrap();
        let (status, second) = refresh(mcp, &client_id, first_refresh).await;
        assert_eq!(status, 200, "{second}");
        let second_access = second["access_token"].as_str().unwrap();
        assert_eq!(whoami(mcp, second_access).await.0, 200);

        let (status, error) = refresh(mcp, &client_id, first_refresh).await;
        assert_eq!((status, error["error"].clone()), (400, json!("invalid_grant")));
        assert_eq!(whoami(mcp, second_access).await.0, 401);
        assert_eq!(whoami(mcp, first["access_token"].as_str().unwrap()).await.0, 401);
        let (status, _) = refresh(mcp, &client_id, second["refresh_token"].as_str().unwrap()).await;
        assert_eq!(status, 400);
    });
}

#[test]
fn revoked_tokens_and_deleted_users_end_access() {
    let admin_key = "lura_oauth_revoke_admin";
    with_oauth(admin_key, |rest, mcp| async move {
        let key = create_user(rest, admin_key, "short-lived").await;
        let client_id = register(mcp).await;
        let code = sign_in(mcp, &client_id, &key).await;
        let (_, tokens) = exchange_code(mcp, &client_id, &code, VERIFIER).await;
        let access = tokens["access_token"].as_str().unwrap().to_string();
        let (status, _) = request(mcp, &post_form("/oauth/revoke", &form(&[("token", &access)]), None)).await;
        assert_eq!(status, 200);
        assert_eq!(whoami(mcp, &access).await.0, 401);

        let code = sign_in(mcp, &client_id, &key).await;
        let (_, tokens) = exchange_code(mcp, &client_id, &code, VERIFIER).await;
        let access = tokens["access_token"].as_str().unwrap().to_string();
        assert_eq!(whoami(mcp, &access).await.0, 200);
        rest_ok(rest, "DELETE", "/store-api/auth/users/short-lived", admin_key, "").await;
        let answer = Client::new(mcp, Some(&access)).call("whoami", json!({})).await;
        assert_eq!(answer.status, 401);
        assert!(header(&answer.head, "www-authenticate").unwrap().contains("error=\"invalid_token\""), "{}", answer.head);
    });
}

// Over the REST listener the internal OAuth routes do not exist, with or
// without a key.
#[test]
fn the_internal_oauth_routes_are_not_found_over_rest() {
    let admin_key = "lura_oauth_internal_admin";
    with_oauth(admin_key, |rest, _| async move {
        for key in [None, Some(admin_key)] {
            for (method, path) in [
                ("POST", "/store-api/auth/oauth/clients"),
                ("GET", "/store-api/auth/oauth/clients/x"),
                ("POST", "/store-api/auth/oauth/codes"),
                ("POST", "/store-api/auth/oauth/tokens"),
                ("POST", "/store-api/auth/oauth/revoke"),
            ] {
                let (status, _) = request(rest, &rest_call(method, path, key, "{}")).await;
                assert_eq!(status, 404, "{method} {path} {key:?}");
            }
        }
    });
}

#[test]
fn tokens_survive_a_restart() {
    let admin_key = "lura_oauth_restart_admin";
    let dir = tempfile::TempDir::new().unwrap();
    let start = || Server::start(Arc::new(oauth_config(dir.path(), admin_key)), &dir.path().join("luradb.toml")).unwrap();
    let client = tokio::runtime::Runtime::new().unwrap();

    let server = start();
    let mcp = server.mcp_addr.unwrap();
    let (client_id, tokens) = client.block_on(async {
        let client_id = register(mcp).await;
        let code = sign_in(mcp, &client_id, admin_key).await;
        let tokens = exchange_code(mcp, &client_id, &code, VERIFIER).await.1;
        (client_id, tokens)
    });
    server.shutdown().unwrap();

    let server = start();
    let mcp = server.mcp_addr.unwrap();
    then_shutdown(server, || {
        client.block_on(async {
            assert_eq!(whoami(mcp, tokens["access_token"].as_str().unwrap()).await, (200, Some(ADMIN_NAME.to_string())));
            let (status, _) = refresh(mcp, &client_id, tokens["refresh_token"].as_str().unwrap()).await;
            assert_eq!(status, 200);
        })
    });
}

// Tokens are bound to the public URL: after a restart under another one
// they count no more, and refreshing one revokes its grant.
#[test]
fn tokens_stop_working_once_the_public_url_changes() {
    let admin_key = "lura_oauth_moved_admin";
    let dir = tempfile::TempDir::new().unwrap();
    let client = tokio::runtime::Runtime::new().unwrap();

    let server = Server::start(Arc::new(oauth_config(dir.path(), admin_key)), &dir.path().join("luradb.toml")).unwrap();
    let mcp = server.mcp_addr.unwrap();
    let (client_id, tokens) = client.block_on(async {
        let client_id = register(mcp).await;
        let code = sign_in(mcp, &client_id, admin_key).await;
        let tokens = exchange_code(mcp, &client_id, &code, VERIFIER).await.1;
        (client_id, tokens)
    });
    server.shutdown().unwrap();

    let mut moved = oauth_config(dir.path(), admin_key);
    moved.mcp.public_url = "http://127.0.0.1:3100/".to_string();
    let server = Server::start(Arc::new(moved), &dir.path().join("luradb.toml")).unwrap();
    let mcp = server.mcp_addr.unwrap();
    client.block_on(async {
        assert_eq!(whoami(mcp, tokens["access_token"].as_str().unwrap()).await.0, 401);
        let (status, error) = refresh(mcp, &client_id, tokens["refresh_token"].as_str().unwrap()).await;
        assert_eq!((status, error["error"].clone()), (400, json!("invalid_grant")));
        assert_eq!(whoami(mcp, admin_key).await, (200, Some(ADMIN_NAME.to_string())));
    });
    server.shutdown().unwrap();
}

// Tokens outlive a restart, but not one with OAuth switched off; API keys
// keep working.
#[test]
fn tokens_stop_working_once_oauth_is_off() {
    let admin_key = "lura_oauth_off_admin";
    let dir = tempfile::TempDir::new().unwrap();
    let client = tokio::runtime::Runtime::new().unwrap();

    let server = Server::start(Arc::new(oauth_config(dir.path(), admin_key)), &dir.path().join("luradb.toml")).unwrap();
    let mcp = server.mcp_addr.unwrap();
    let tokens = client.block_on(async {
        let client_id = register(mcp).await;
        let code = sign_in(mcp, &client_id, admin_key).await;
        exchange_code(mcp, &client_id, &code, VERIFIER).await.1
    });
    server.shutdown().unwrap();

    let off = mcp_config(dir.path(), |cfg| with_admin(cfg, admin_key));
    let server = Server::start(Arc::new(off), &dir.path().join("luradb.toml")).unwrap();
    let mcp = server.mcp_addr.unwrap();
    client.block_on(async {
        let access = tokens["access_token"].as_str().unwrap();
        assert_eq!(whoami(mcp, access).await.0, 401);
        let answer = Client::new(mcp, Some(access)).call("whoami", json!({})).await;
        assert_eq!(answer.status, 401);
        assert_eq!(whoami(mcp, admin_key).await, (200, Some(ADMIN_NAME.to_string())));
    });
    server.shutdown().unwrap();
}

const ADMIN_NAME: &str = "admin";
