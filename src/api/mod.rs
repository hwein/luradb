//! API module — AppState, router assembly, and sub-module exports.

pub mod backup;
pub mod domains;
pub mod events;
pub mod json;
pub mod kv;
pub mod kvpair;
pub mod logs;
pub mod metrics;
pub mod middleware;
pub mod rel;
pub mod rel_browse;
pub mod rel_import;

#[cfg(test)]
mod body_limit_tests;

use crate::auth::{handlers::AuthState, middleware::auth_layer, AuthCache};
use crate::backup::BackupManager;
use crate::config::LuraConfig;
use crate::control::ControlPlane;
use crate::engines::json::JsonEngine;
use crate::engines::lsm::DomainRegistry;
use crate::engines::rel::RelEngine;
use crate::ipc::ShmManager;
use crate::metrics::MetricsStore;
use axum::{
    extract::DefaultBodyLimit,
    middleware::from_fn_with_state,
    routing::{delete, get, patch, post, put},
    Router,
};
use middleware::{proxy_fn, ParsedCidr};
use serde::Serialize;
use std::sync::Arc;
use utoipa::{openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme}, Modify, OpenApi, ToSchema};

struct BearerAuth;

impl Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "API key as configured in `luradb.toml` (admins), or as received on user creation / key rotation. Only required when `auth.enabled = true`.",
                    ))
                    .build(),
            ),
        );
    }
}

/// Declares 507 on every operation a shortage of disk space or memory
/// refuses: the writes the bridge answers itself, and the SQL route, whose
/// writes the engine refuses.
struct WriteBlockedResponses;

impl Modify for WriteBlockedResponses {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use axum::http::Method;
        use crate::bridge::{passes_write_block, route_class, RouteClass};
        for (path, item) in openapi.paths.paths.iter_mut() {
            let operations =
                [(Method::POST, &mut item.post), (Method::PUT, &mut item.put), (Method::PATCH, &mut item.patch), (Method::DELETE, &mut item.delete)];
            for (method, operation) in operations {
                let Some(operation) = operation else { continue };
                let refused = route_class(&method, path) == RouteClass::Write || path.ends_with("/sql");
                if refused && !passes_write_block(&method, path) {
                    operation.responses.responses.insert("507".to_string(), write_blocked_response().into());
                }
            }
        }
    }
}

/// The re-index route also accepts a request without a body;
/// `Option<ReindexRequest>` would advertise a JSON `null` body, which the
/// route refuses.
struct ReindexBodyOptional;

impl Modify for ReindexBodyOptional {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let operation = openapi
            .paths
            .paths
            .get_mut("/store-api/json/{domain}/reindex")
            .and_then(|item| item.post.as_mut());
        use utoipa::openapi::{RefOr, Required};
        if let Some(RefOr::T(body)) = operation.and_then(|operation| operation.request_body.as_mut()) {
            body.required = Some(Required::False);
        }
    }
}

fn write_blocked_response() -> utoipa::openapi::Response {
    use utoipa::openapi::{schema::{ObjectBuilder, Type}, ContentBuilder, HeaderBuilder, ResponseBuilder};
    ResponseBuilder::new()
        .description(
            "Insufficient Storage — disk space or memory runs short; the write was not applied. \
             Reads go on; retry after the seconds in Retry-After.",
        )
        .header("Retry-After", HeaderBuilder::new().schema(Some(ObjectBuilder::new().schema_type(Type::Integer))).build())
        .content("text/plain", ContentBuilder::new().schema(Some(ObjectBuilder::new().schema_type(Type::String))).build())
        .build()
}

/// API contract version (SemVer) — independent of the server version in Cargo.toml.
/// Breaking bumps the middle digit, anything else the last. Single source of
/// truth; the OpenAPI contract and GET /version both read from here.
pub const API_VERSION: &str = "0.38.0";

struct VersionInfo;

impl Modify for VersionInfo {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi.info.version = API_VERSION.to_string();
        openapi
            .info
            .extensions
            .get_or_insert_with(Default::default)
            .insert(
                "x-luradb-server-version".to_string(),
                serde_json::json!(env!("CARGO_PKG_VERSION")),
            );
    }
}

/// Shared application state injected into every Axum handler.
#[derive(Clone)]
pub struct AppState {
    pub registry: Arc<DomainRegistry>,
    pub auth_cache: Arc<AuthCache>,
    pub auth_enabled: bool,
    pub metrics: Arc<MetricsStore>,
    /// `None` when the JSON engine is disabled via `json.enabled = false`.
    pub json_engine: Option<Arc<JsonEngine>>,
    /// `None` when the relational engine is disabled via `rel.enabled = false`.
    pub rel_engine: Option<Arc<RelEngine>>,
    /// `None` when `shm.enabled = false`.
    pub shm_manager: Option<Arc<ShmManager>>,
    /// `None` when `backup.enabled = false` — routes stay
    /// registered either way; handlers answer 503 (plaintext `ApiError`).
    pub backup_manager: Option<Arc<BackupManager>>,
    /// `None` when `log.http_access = false` — routes stay
    /// registered either way; handlers answer 503 (plaintext `ApiError`).
    pub log_access: Option<logs::LogAccessState>,
    /// Runs domain creates and deletes and auth changes, lists the domains,
    /// and carries the global event stream behind `GET /store-api/events`.
    pub control: Arc<ControlPlane>,
    /// Effective configuration of the running process, backing
    /// `GET /store-api/config` — always present.
    pub config: Arc<LuraConfig>,
    /// Resolved config path (`resolve_config_path`) — always set, even when
    /// `config_file_loaded` is `false`.
    pub config_path: String,
    /// Whether a file actually existed at `config_path` at startup.
    pub config_file_loaded: bool,
}

/// Generic `{"count": N}` response, shared by JSON's `count_documents`, KV's
/// `count_keys`, and rel's `count_rows` — one schema
/// instead of three identical ones.
#[derive(Serialize, ToSchema)]
pub struct CountResponse {
    pub count: u64,
}

/// First path segments of the top-level routes below. Every new top-level
/// route must be added here so `server.swagger_url` cannot shadow it.
pub const RESERVED_TOP_LEVEL_SEGMENTS: [&str; 3] = ["store-api", "health", "version"];

/// Builds the full domain + KV + auth router with the given app state — the
/// routes only; the per-request layers come from [`frontend_layers`].
#[allow(clippy::let_and_return, reason = "the router coverage test finds the root routes by the `let router` binding")]
pub fn create_router(state: AppState) -> Router {
    let auth_state = AuthState {
        cache: Arc::clone(&state.auth_cache),
        control: Arc::clone(&state.control),
        auth_enabled: state.auth_enabled,
        config_admins: Arc::new(state.config.auth.admins.iter().map(|admin| admin.name.clone()).collect()),
    };

    let store_router = Router::new()
        // Effective configuration. No `{domain}` segment —
        // admin-only via the same extract_domain None-branch as /metrics.
        .route("/config", get(metrics::get_config))
        // Metrics (admin / domain user)
        .route("/metrics", get(metrics::get_metrics))
        .route("/metrics/domains/{name}", get(metrics::get_domain_metrics))
        // Domain management
        .route("/domains", post(domains::create_domain).get(domains::list_domains))
        .route("/domains/{name}", get(domains::get_domain).delete(domains::delete_domain))
        // KV operations (engine → domain → resource)
        .route(
            "/kv/{domain}/keys/{key}",
            put(kv::put_key).get(kv::get_key).delete(kv::delete_key),
        )
        .route("/kv/{domain}/keys/{key}/null", patch(kv::set_null))
        .route("/kv/{domain}/keys/{key}/meta", get(kv::get_key_meta))
        .route("/kv/{domain}/keys", get(kv::scan_keys).delete(kv::delete_keys_by_prefix))
        .route("/kv/{domain}/count", get(kv::count_keys))
        .route("/kv/{domain}/watch", get(kv::watch))
        // JSON document store (handlers answer 503 when the engine is disabled)
        .route(
            "/json/{domain}/documents",
            post(json::create_document).get(json::list_documents),
        )
        // Document counter: a level above the `documents` collection, so a document literally named `count` stays reachable.
        .route("/json/{domain}/count", get(json::count_documents))
        .route(
            "/json/{domain}/documents/{key}",
            put(json::put_document).get(json::get_document).delete(json::delete_document),
        )
        .route("/json/{domain}/indexes", post(json::create_index).get(json::list_indexes))
        .route("/json/{domain}/indexes/{field}", delete(json::delete_index))
        .route("/json/{domain}/search", post(json::search_documents))
        // Bulk imports exceed axum's 2 MB default body limit; when the JSON
        // engine is disabled the safe default stays (route answers 503).
        .route(
            "/json/{domain}/bulk",
            post(json::bulk_load).layer(DefaultBodyLimit::max(
                state
                    .json_engine
                    .as_ref()
                    .map_or(2 * 1024 * 1024, |e| e.bulk_body_limit_bytes()),
            )),
        )
        .route("/json/{domain}/export", get(json::export_documents))
        .route("/json/{domain}/reindex", post(json::trigger_reindex))
        .route("/json/{domain}/reindex/{task_id}", get(json::reindex_status))
        // Backup & Restore. Always registered — like the
        // JSON and relational engines, `backup.enabled = false` is a
        // handler-level 503, not a router-level absence, so on/off never
        // changes the contract's route surface.
        .route("/backups", post(backup::create_backup).get(backup::list_backups))
        .route("/backups/upload", post(backup::upload_backup))
        .route("/backups/{id}", get(backup::get_backup).delete(backup::delete_backup))
        .route("/backups/{id}/download", get(backup::download_backup))
        .route("/backups/{id}/restore", post(backup::restore_backup))
        .route("/restores/{id}", get(backup::get_restore_status))
        // Log Access. Always registered — like backup and
        // the JSON engine — so `log.http_access = false` stays a handler-level
        // 503, keeping 404 free for "wrong URL / old server".
        .route("/logs", get(logs::get_logs))
        .route("/logs/files", get(logs::list_files))
        // Global lifecycle/DDL event stream. No `{domain}`
        // segment — admin-only via the same path-shape rule as `/metrics`,
        // `/backups*` etc. (auth::middleware::extract_domain returns `None`).
        .route("/events", get(events::get_events))
        // Relational store (handlers answer 503 when the engine is disabled)
        .route("/rel/{domain}/sql", post(rel::execute_sql))
        // CSV/TSV file import: a body-size cap analogous
        // to the JSON bulk route above, sized from the engine config; when
        // the engine is disabled the default stays (route answers 503).
        .route(
            "/rel/{domain}/tables/from-file",
            post(rel_import::create_table_from_file).layer(DefaultBodyLimit::max(
                state.rel_engine.as_ref().map_or(64 * 1024 * 1024, |e| e.import_body_limit_bytes()),
            )),
        )
        // Browse/Row REST surface
        .route("/rel/{domain}/tables", get(rel_browse::list_tables))
        .route("/rel/{domain}/tables/{table}", get(rel_browse::get_table))
        .route("/rel/{domain}/views", get(rel_browse::list_views))
        .route(
            "/rel/{domain}/tables/{table}/rows",
            get(rel_browse::browse_rows).post(rel_browse::insert_row),
        )
        .route(
            "/rel/{domain}/tables/{table}/rows/{pk}",
            get(rel_browse::get_row).put(rel_browse::update_row).delete(rel_browse::delete_row),
        )
        // Object counter: a level above the `rows`
        // collection, not a static child of it — `/tables/count` still
        // matches `{table}`, so a table literally named `count` stays reachable.
        .route("/rel/{domain}/tables/{table}/count", get(rel_browse::count_rows))
        .with_state(state.clone());

    let auth_router = Router::new()
        .route("/auth/whoami", get(crate::auth::handlers::whoami))
        .route(
            "/auth/users",
            post(crate::auth::handlers::create_user).get(crate::auth::handlers::list_users),
        )
        .route("/auth/users/{name}", delete(crate::auth::handlers::delete_user))
        .route(
            "/auth/users/{name}/permissions",
            post(crate::auth::handlers::set_permission),
        )
        .route(
            "/auth/users/{name}/permissions/{domain}",
            delete(crate::auth::handlers::remove_permission),
        )
        .route(
            "/auth/users/{name}/rotate-key",
            post(crate::auth::handlers::rotate_key),
        )
        // OAuth state of the MCP listener, for its requests only.
        .route("/auth/oauth/clients", post(crate::auth::oauth::register_client))
        .route("/auth/oauth/clients/{id}", get(crate::auth::oauth::get_client))
        .route("/auth/oauth/codes", post(crate::auth::oauth::issue_code))
        .route("/auth/oauth/tokens", post(crate::auth::oauth::issue_token))
        .route("/auth/oauth/revoke", post(crate::auth::oauth::revoke))
        .with_state(auth_state);

    let router = Router::new()
        // Heartbeat at root (infra convention for load balancers / k8s probes)
        .route("/health", get(metrics::health).with_state(state.clone()))
        // Version handshake at root, next to /health — reads
        // only constants, no engine access, so no state needed.
        .route("/version", get(metrics::version))
        .nest("/store-api", store_router.merge(auth_router));

    router
}

/// Wraps `router` in the per-request layers that run on the frontend, ahead
/// of the engine bridge: trusted-proxy resolution and,
/// when `auth_cache` is set (auth enabled), auth. Neither calls an engine.
pub fn frontend_layers(
    router: Router,
    auth_cache: Option<Arc<AuthCache>>,
    trusted_cidrs: Arc<Vec<ParsedCidr>>,
) -> Router {
    let mut router = router;
    if let Some(cache) = auth_cache {
        router = router.layer(from_fn_with_state(cache, auth_layer));
    }
    // Proxy layer is outermost: runs first, sets ClientIp on every request.
    router.layer(from_fn_with_state(trusted_cidrs, proxy_fn))
}

/// [`create_router`] inside [`frontend_layers`] as one router, without the
/// bridge between them — the request path for router-level tests.
pub fn router_inline(state: AppState, trusted_cidrs: Arc<Vec<ParsedCidr>>) -> Router {
    let auth_cache = state.auth_enabled.then(|| Arc::clone(&state.auth_cache));
    frontend_layers(create_router(state), auth_cache, trusted_cidrs)
}

#[derive(OpenApi)]
#[openapi(
    paths(
        // Metrics / Heartbeat
        metrics::health,
        metrics::version,
        metrics::get_metrics,
        metrics::get_domain_metrics,
        // Effective configuration
        metrics::get_config,
        // Domain management
        domains::create_domain,
        domains::list_domains,
        domains::get_domain,
        domains::delete_domain,
        // KV operations
        kv::put_key,
        kv::get_key,
        kv::delete_key,
        kv::set_null,
        kv::get_key_meta,
        kv::scan_keys,
        kv::delete_keys_by_prefix,
        kv::count_keys,
        kv::watch,
        // JSON documents / search / bulk / re-index
        json::create_document,
        json::put_document,
        json::get_document,
        json::delete_document,
        json::list_documents,
        json::count_documents,
        json::create_index,
        json::list_indexes,
        json::delete_index,
        json::search_documents,
        json::bulk_load,
        json::export_documents,
        json::trigger_reindex,
        json::reindex_status,
        // Relational SQL
        rel::execute_sql,
        // Relational file import
        rel_import::create_table_from_file,
        // Relational Browse (catalog + rows)
        rel_browse::list_tables,
        rel_browse::get_table,
        rel_browse::list_views,
        rel_browse::browse_rows,
        rel_browse::get_row,
        rel_browse::count_rows,
        // Relational Rows (writes)
        rel_browse::insert_row,
        rel_browse::update_row,
        rel_browse::delete_row,
        // Auth / User management
        crate::auth::handlers::whoami,
        crate::auth::handlers::create_user,
        crate::auth::handlers::list_users,
        crate::auth::handlers::delete_user,
        crate::auth::handlers::set_permission,
        crate::auth::handlers::remove_permission,
        crate::auth::handlers::rotate_key,
        // Backup & Restore
        backup::create_backup,
        backup::list_backups,
        backup::get_backup,
        backup::download_backup,
        backup::delete_backup,
        backup::upload_backup,
        backup::restore_backup,
        backup::get_restore_status,
        // Log Access
        logs::get_logs,
        logs::list_files,
        // Global event stream
        events::get_events,
    ),
    modifiers(&BearerAuth, &VersionInfo, &WriteBlockedResponses, &ReindexBodyOptional),
    components(
        schemas(
            metrics::VersionResponse,
            crate::metrics::HeartbeatMetrics,
            crate::metrics::ShardHealth,
            domains::CreateDomainRequest,
            domains::DomainResponse,
            domains::ConditionalWritesSetting,
            kv::KeyMetaResponse,
            kv::KeyScanResponse,
            kv::BulkDeleteResponse,
            CountResponse,
            json::CreateIndexRequest,
            json::IndexResponse,
            json::SearchRequest,
            json::SearchResponse,
            json::ListParams,
            json::DocumentResponse,
            json::DocumentListResponse,
            json::BulkErrorEntry,
            json::BulkLoadResponse,
            json::ReindexRequest,
            json::ReindexAcceptedResponse,
            rel::SqlRequest,
            rel_import::CreateFromFileColumn,
            rel_import::CreateFromFileErrorEntry,
            rel_import::CreateFromFileResponse,
            rel_browse::TableSummary,
            rel_browse::TableLinks,
            rel_browse::TableDetail,
            rel_browse::ColumnInfo,
            rel_browse::IndexInfo,
            rel_browse::ViewSummary,
            rel_browse::RowsResponse,
            crate::auth::handlers::WhoamiResponse,
            crate::auth::handlers::CreateUserRequest,
            crate::auth::handlers::CreateUserResponse,
            crate::auth::handlers::UserListItem,
            crate::auth::handlers::PermissionItem,
            crate::auth::handlers::SetPermissionRequest,
            crate::auth::handlers::RotateKeyResponse,
            backup::CreateBackupRequest,
            backup::BackupAcceptedResponse,
            backup::BackupSummaryResponse,
            backup::RunningBackupInfo,
            backup::BackupListResponse,
            backup::BackupDetailResponse,
            backup::LsnCutResponse,
            backup::RestoreRequest,
            backup::RestoreAcceptedResponse,
            backup::RestoreErrorEntry,
            backup::RestoreStatusResponse,
            logs::LogQuery,
            logs::LogResponse,
            logs::LogFileInfo,
            logs::LogFilesResponse,
        )
    ),
    security(("bearer_auth" = [])),
    tags(
        (name = "Metrics", description = "Heartbeat and performance metrics"),
        (name = "Domains", description = "Domain lifecycle — create, list, get, delete; a domain holds data in all three engines"),
        (name = "Key-Value Store", description = "Domain-scoped key-value operations"),
        (name = "JSON Document Store", description = "Domain-scoped JSON document operations"),
        (name = "JSON Indexes", description = "Index management for JSON domains"),
        (name = "Relational Store", description = "Domain-scoped LuraSQL execution"),
        (name = "Relational Import", description = "CSV/TSV file upload -> new relational table with inferred schema"),
        (name = "Relational Browse", description = "Catalog and row browsing for relational domains"),
        (name = "Relational Rows", description = "Row-level writes on relational tables"),
        (name = "Auth", description = "User management and domain permissions — admins only, except GET /auth/whoami (any authenticated caller)"),
        (name = "Backup", description = "Logical backup & restore — admins only"),
        (name = "Logs", description = "Read-only log tail and file listing — admins only, opt-in via log.http_access"),
        (name = "Events", description = "Global lifecycle/DDL event stream (SSE) across the KV, JSON and relational engines — admins only"),
    ),
    info(
        title = "LuraDB API",
        description = "REST-native multi-model database — key-value, JSON document and relational (LuraSQL) \
            engines; every domain holds data in all three. \
            `version` is the API contract version (see API_VERSION), independent of the \
            server version; the latter is in the `x-luradb-server-version` extension. \
            Runtime check: GET /version. \
            Under overload, any endpoint may answer 503 Service Unavailable (text/plain) \
            with `Retry-After: 1`; the request was not processed and may be retried. \
            While disk space or memory runs short, writes answer 507 Insufficient Storage \
            (text/plain) with `Retry-After: 5` and are not applied; reads go on. \
            Every response to a request with a valid API key or from a trusted Unix-socket peer \
            (`auth.trusted_uids`), and with `auth.enabled = false` every response, carries \
            `Server-Timing: total;dur=<milliseconds>` with three decimals: the time \
            the server took from receiving the request head to the response head. It includes \
            receiving the request body; for a streamed response it ends where the stream begins. \
            With auth on, routes that check no key, such as GET /health, never carry it. \
            A response to a request head the server could not read (400, 414, 431) never carries it. \
            An MCP tool result carries the time from the same start to the result in \
            `_meta` as `org.luradb/duration-us`, in whole microseconds."
    )
)]
pub struct ApiDoc;

#[cfg(test)]
mod contract_tests {
    use super::*;
    use utoipa::OpenApi;

    #[test]
    fn contract_file_is_up_to_date() {
        let generated = format!("{}\n", ApiDoc::openapi().to_pretty_json().unwrap());
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/api/openapi.json");
        let committed = std::fs::read_to_string(path).expect(
            "api/openapi.json missing — generate with: cargo run -- --dump-openapi > api/openapi.json",
        );
        assert_eq!(
            generated, committed,
            "api/openapi.json is stale. Regenerate: \
             cargo run -- --dump-openapi > api/openapi.json — and check whether info.version \
             needs a bump."
        );
    }

    #[test]
    fn operation_ids_are_unique() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut seen = std::collections::BTreeMap::new();
        let mut duplicates = Vec::new();
        for (path, item) in doc["paths"].as_object().expect("contract without paths") {
            for (method, operation) in item.as_object().expect("path item is not an object") {
                let Some(id) = operation["operationId"].as_str() else { continue };
                if let Some(first) = seen.insert(id.to_string(), format!("{method} {path}")) {
                    duplicates.push(format!("{id}: {first} and {method} {path}"));
                }
            }
        }
        assert!(duplicates.is_empty(), "duplicate operationIds: {duplicates:#?}");
    }

    // One domain API for all engines: exactly four operations carry the
    // `Domains` tag, and no engine has domain routes of its own.
    #[test]
    fn the_contract_has_exactly_four_domain_operations() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut domain_operations = Vec::new();
        for (path, item) in doc["paths"].as_object().unwrap() {
            assert!(!path.starts_with("/store-api/json/domains"), "{path}");
            assert!(!path.starts_with("/store-api/rel/domains"), "{path}");
            for (method, operation) in item.as_object().unwrap() {
                if operation["tags"].as_array().is_some_and(|tags| tags.contains(&serde_json::json!("Domains"))) {
                    domain_operations.push((operation["operationId"].as_str().unwrap().to_string(), format!("{method} {path}")));
                }
            }
        }
        domain_operations.sort();
        assert_eq!(
            domain_operations,
            [
                ("create_domain".to_string(), "post /store-api/domains".to_string()),
                ("delete_domain".to_string(), "delete /store-api/domains/{name}".to_string()),
                ("get_domain".to_string(), "get /store-api/domains/{name}".to_string()),
                ("list_domains".to_string(), "get /store-api/domains".to_string()),
            ]
        );
    }

    #[test]
    fn contract_carries_server_version_extension() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert_eq!(
            json["info"]["x-luradb-server-version"],
            serde_json::json!(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn contract_version_is_api_version_and_semver() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert_eq!(json["info"]["version"], serde_json::json!(API_VERSION));

        let segments: Vec<&str> = API_VERSION.split('.').collect();
        assert_eq!(segments.len(), 3, "API_VERSION must be SemVer (X.Y.Z): {API_VERSION}");
        for segment in segments {
            assert!(
                !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit()),
                "SemVer segment is not purely numeric: {segment}"
            );
        }
    }

    #[test]
    fn reindex_request_is_optional_and_refuses_unknown_keys() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert_eq!(
            json["components"]["schemas"]["ReindexRequest"]["additionalProperties"],
            serde_json::json!(false)
        );
        let body = &json["paths"]["/store-api/json/{domain}/reindex"]["post"]["requestBody"];
        assert_eq!(body["required"], serde_json::json!(false), "{body}");
    }

    #[test]
    fn contract_contains_version_path_with_bearer_security() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let security = &json["paths"]["/version"]["get"]["security"];
        let requirements = security.as_array().expect("/version GET has a security array");
        assert!(
            requirements
                .iter()
                .any(|req| req.as_object().is_some_and(|o| o.contains_key("bearer_auth"))),
            "/version must carry bearer_auth security, was: {security}"
        );
    }

    // DocumentResponse schema shape: _key/_version are
    // fixed required properties, everything else is an open additionalProperties map.
    #[test]
    fn document_response_schema_is_well_formed() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schema = &json["components"]["schemas"]["DocumentResponse"];
        assert_eq!(
            schema["required"],
            serde_json::json!(["_key", "_version"]),
            "schema: {schema}"
        );
        assert_eq!(schema["properties"]["_key"]["type"], serde_json::json!("string"), "{schema}");
        assert_eq!(schema["properties"]["_version"]["type"], serde_json::json!("integer"), "{schema}");
        let additional = &schema["additionalProperties"];
        assert!(!additional.is_null(), "additionalProperties must be present: {schema}");
        assert_ne!(additional, &serde_json::json!(false), "additionalProperties must not be false: {schema}");
    }

    // DocumentResponse wiring: the four document-CRUD
    // responses that carry a body reference the new schema.
    #[test]
    fn document_response_wired_to_all_four_responses() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let checks = [
            ("/store-api/json/{domain}/documents", "post", "201"),
            ("/store-api/json/{domain}/documents/{key}", "put", "200"),
            ("/store-api/json/{domain}/documents/{key}", "put", "201"),
            ("/store-api/json/{domain}/documents/{key}", "get", "200"),
        ];
        for (path, method, status) in checks {
            let response = &json["paths"][path][method]["responses"][status];
            let schema_ref = &response["content"]["application/json"]["schema"]["$ref"];
            assert_eq!(
                schema_ref,
                &serde_json::json!("#/components/schemas/DocumentResponse"),
                "{method} {path} -> {status}: {response}"
            );
        }
    }

    // 410 coverage: every document-side JSON
    // endpoint whose engine call reaches `require_active` documents a 410
    // response. reindex_status (task-map lookup only, no domain-state check)
    // is deliberately excluded.
    #[test]
    fn json_document_endpoints_document_410_gone() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let checks = [
            ("/store-api/json/{domain}/documents", "post"),
            ("/store-api/json/{domain}/documents/{key}", "put"),
            ("/store-api/json/{domain}/documents/{key}", "get"),
            ("/store-api/json/{domain}/documents/{key}", "delete"),
            ("/store-api/json/{domain}/documents", "get"),
            ("/store-api/json/{domain}/count", "get"),
            ("/store-api/json/{domain}/search", "post"),
            ("/store-api/json/{domain}/indexes", "post"),
            ("/store-api/json/{domain}/indexes", "get"),
            ("/store-api/json/{domain}/indexes/{field}", "delete"),
            ("/store-api/json/{domain}/bulk", "post"),
            ("/store-api/json/{domain}/export", "get"),
            ("/store-api/json/{domain}/reindex", "post"),
        ];
        for (path, method) in checks {
            let response = &json["paths"][path][method]["responses"]["410"];
            assert!(!response.is_null(), "{method} {path}: missing 410 response");
        }
        let status_responses =
            &json["paths"]["/store-api/json/{domain}/reindex/{task_id}"]["get"]["responses"];
        assert!(status_responses["410"].is_null(), "reindex_status must not document 410");
    }

    // Header parameters: PUT and DELETE of the
    // document route carry If-Match; PUT additionally keeps the
    // existing If-None-Match parameter.
    #[test]
    fn document_route_carries_if_match_header_parameter() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let has_header = |path: &str, method: &str, name: &str| {
            json["paths"][path][method]["parameters"]
                .as_array()
                .expect("parameters array")
                .iter()
                .any(|p| p["name"] == serde_json::json!(name) && p["in"] == serde_json::json!("header"))
        };
        let doc_path = "/store-api/json/{domain}/documents/{key}";
        assert!(has_header(doc_path, "put", "If-Match"), "PUT must carry If-Match");
        assert!(has_header(doc_path, "put", "If-None-Match"), "PUT must still carry If-None-Match");
        assert!(has_header(doc_path, "delete", "If-Match"), "DELETE must carry If-Match");
    }

    // List/search typing: both `documents` fields
    // reference DocumentResponse instead of the former Vec<Object> placeholder.
    #[test]
    fn document_list_and_search_responses_reference_document_response_items() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for schema in ["DocumentListResponse", "SearchResponse"] {
            let items_ref =
                &json["components"]["schemas"][schema]["properties"]["documents"]["items"]["$ref"];
            assert_eq!(
                items_ref,
                &serde_json::json!("#/components/schemas/DocumentResponse"),
                "{schema}.documents.items: {items_ref}"
            );
        }
    }

    // Test 4 (contract): the writes a shortage of disk space or memory
    // refuses declare 507 with Retry-After, the SQL route included; reads,
    // the searches, sign-in and keys, and backup deletion do not.
    #[test]
    fn refused_writes_declare_507_and_the_rest_do_not() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let response = |path: &str, method: &str| json["paths"][path][method]["responses"]["507"].clone();
        for (path, method) in [
            ("/store-api/kv/{domain}/keys/{key}", "put"),
            ("/store-api/kv/{domain}/keys/{key}", "delete"),
            ("/store-api/domains", "post"),
            ("/store-api/rel/{domain}/sql", "post"),
            ("/store-api/backups", "post"),
            ("/store-api/backups/{id}/restore", "post"),
        ] {
            let declared = response(path, method);
            assert!(declared["headers"]["Retry-After"].is_object(), "{method} {path}: {declared}");
            assert_eq!(declared["content"]["text/plain"]["schema"]["type"], "string", "{method} {path}");
        }
        for (path, method) in [
            ("/store-api/kv/{domain}/keys/{key}", "get"),
            ("/store-api/json/{domain}/search", "post"),
            ("/store-api/auth/users", "post"),
            ("/store-api/backups/{id}", "delete"),
            ("/health", "get"),
        ] {
            assert!(response(path, method).is_null(), "{method} {path}");
        }
    }

    // ETag response header: GET …/documents/{key}'s
    // 200 declares the header used for a subsequent If-Match / If-None-Match.
    #[test]
    fn get_document_200_declares_etag_header() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let header = &json["paths"]["/store-api/json/{domain}/documents/{key}"]["get"]["responses"]
            ["200"]["headers"]["ETag"];
        assert!(!header.is_null(), "GET …/documents/{{key}} 200 must declare an ETag header: {header}");
    }

    // Error-body typing sample (schema half): a 4xx
    // response of json.rs declares its body as a plain string. The matching
    // reality check (an actual roundtrip) lives in json::tests.
    #[test]
    fn json_error_response_sample_declares_text_plain_string_body() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schema = &json["paths"]["/store-api/json/{domain}/documents/{key}"]["get"]["responses"]
            ["404"]["content"]["text/plain"]["schema"];
        assert_eq!(schema["type"], serde_json::json!("string"), "{schema}");
    }

    /// Every documented response with status >= 400, anywhere in the API,
    /// must declare a `text/plain` string body — otherwise a codegen client
    /// sees `content?: never` on that error, a contract lie. No exception
    /// list as a starting state; the one exception below is justified, not
    /// a loophole. Covers json.rs too.
    #[test]
    fn every_4xx_5xx_response_declares_text_plain_string_body() {
        const HTTP_METHODS: [&str; 8] =
            ["get", "post", "put", "delete", "patch", "head", "options", "trace"];
        // metrics::get_domain_metrics returns a bare `Result<_, StatusCode>`
        // (see the handler in metrics.rs), not `ApiError` — its 404 is a
        // real empty body, not a plaintext one. Reality over schema:
        // documented without a body instead of faking one. The
        // only entry here; a new one needs the same proof (a handler path
        // that provably never carries a body).
        const NO_BODY_EXCEPTIONS: &[(&str, &str, &str)] =
            &[("/store-api/metrics/domains/{name}", "get", "404")];
        // GET /health answers 503 with its full JSON report when a data shard
        // stays silent, so a probe still reads which one; it declares that
        // body instead.
        const JSON_BODY_EXCEPTIONS: &[(&str, &str, &str)] = &[("/health", "get", "503")];

        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let paths = json["paths"].as_object().expect("contract without paths");
        for (path, item) in paths {
            let methods = item.as_object().expect("path item is not an object");
            for (method, op) in methods {
                if !HTTP_METHODS.contains(&method.as_str()) {
                    continue;
                }
                let Some(responses) = op["responses"].as_object() else { continue };
                for (status, response) in responses {
                    let Ok(code) = status.parse::<u16>() else { continue };
                    if code < 400 {
                        continue;
                    }
                    let route = (path.as_str(), method.as_str(), status.as_str());
                    if NO_BODY_EXCEPTIONS.contains(&route) {
                        continue;
                    }
                    if JSON_BODY_EXCEPTIONS.contains(&route) {
                        assert!(
                            response["content"]["application/json"].is_object(),
                            "{method} {path} -> {status}: missing JSON body: {response}"
                        );
                        continue;
                    }
                    let schema_type = &response["content"]["text/plain"]["schema"]["type"];
                    assert_eq!(
                        schema_type,
                        &serde_json::json!("string"),
                        "{method} {path} -> {status}: missing text/plain string body: {response}"
                    );
                }
            }
        }
    }

    #[test]
    fn body_routes_declare_413_for_the_size_limit() {
        let json = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let declared = |path: &str, method: &str| json["paths"][path][method]["responses"]["413"].clone();
        for (path, method) in [
            ("/store-api/json/{domain}/documents/{key}", "put"),
            ("/store-api/json/{domain}/documents", "post"),
            ("/store-api/json/{domain}/indexes", "post"),
            ("/store-api/json/{domain}/search", "post"),
            ("/store-api/json/{domain}/reindex", "post"),
            ("/store-api/json/{domain}/bulk", "post"),
            ("/store-api/backups", "post"),
            ("/store-api/backups/{id}/restore", "post"),
            ("/store-api/rel/{domain}/tables/{table}/rows", "post"),
            ("/store-api/rel/{domain}/tables/{table}/rows/{pk}", "put"),
            ("/store-api/auth/users", "post"),
            ("/store-api/kv/{domain}/keys/{key}", "put"),
            ("/store-api/rel/{domain}/sql", "post"),
            ("/store-api/domains", "post"),
            ("/store-api/auth/users/{name}/permissions", "post"),
        ] {
            let response = declared(path, method);
            let description = response["description"].as_str().unwrap_or_default();
            assert!(description.contains("2 MiB"), "{method} {path}: {response}");
        }
        assert!(!declared("/store-api/rel/{domain}/tables/from-file", "post").is_null());
    }
}

#[cfg(test)]
mod router_coverage_tests {
    use super::*;
    use std::collections::BTreeSet;
    use utoipa::OpenApi;

    const HTTP_METHODS: [&str; 8] =
        ["get", "post", "put", "delete", "patch", "head", "options", "trace"];

    /// Strips `//` comments (string literals are kept, including `\"` escapes),
    /// so that commented-out routes and comment text don't fool the parser.
    fn without_comments(src: &str) -> String {
        let mut out = String::with_capacity(src.len());
        let mut chars = src.chars().peekable();
        let mut in_string = false;
        while let Some(c) = chars.next() {
            if in_string {
                out.push(c);
                match c {
                    '\\' => {
                        if let Some(d) = chars.next() {
                            out.push(d);
                        }
                    }
                    '"' => in_string = false,
                    _ => {}
                }
            } else if c == '"' {
                in_string = true;
                out.push(c);
            } else if c == '/' && chars.peek() == Some(&'/') {
                for d in chars.by_ref() {
                    if d == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Comment-free source text of `create_router` — from the signature to the
    /// closing brace in column 0 (rustfmt invariant).
    fn create_router_source() -> String {
        let src = without_comments(include_str!("mod.rs"));
        let start = src.find("fn create_router").expect("fn create_router not found");
        let end = src[start..]
            .find("\n}")
            .expect("end of create_router function not found");
        src[start..start + end].to_string()
    }

    /// Byte index of the closing parenthesis of the already-opened call.
    fn paren_end(src: &str) -> usize {
        let mut depth = 1u32;
        let mut in_string = false;
        for (i, c) in src.char_indices() {
            match c {
                '"' => in_string = !in_string,
                '(' if !in_string => depth += 1,
                ')' if !in_string => {
                    depth -= 1;
                    if depth == 0 {
                        return i;
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced parentheses in create_router");
    }

    /// HTTP method calls (`get(…)`, `.post(…)`, …) in a `.route` argument list.
    fn http_methods(args: &str) -> Vec<String> {
        let bytes = args.as_bytes();
        let mut found = Vec::new();
        let mut in_string = false;
        let mut i = 0;
        while i < bytes.len() {
            if in_string {
                in_string = bytes[i] != b'"';
                i += 1;
            } else if bytes[i] == b'"' {
                in_string = true;
                i += 1;
            } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &args[start..i];
                if HTTP_METHODS.contains(&word) && bytes.get(i) == Some(&b'(') {
                    found.push(word.to_string());
                }
            } else {
                i += 1;
            }
        }
        found
    }

    /// All `.route("<path>", …)` registrations of a source-text section,
    /// as (method, prefix+path) pairs.
    fn route_pairs(section: &str, prefix: &str) -> BTreeSet<(String, String)> {
        let mut pairs = BTreeSet::new();
        let mut rest = section;
        while let Some(pos) = rest.find(".route(") {
            rest = &rest[pos + ".route(".len()..];
            let args = &rest[..paren_end(rest)];
            let path_start = args.find('"').expect(".route without a path literal") + 1;
            let path_end = path_start + args[path_start..].find('"').expect("path literal not terminated");
            let path = format!("{prefix}{}", &args[path_start..path_end]);
            let methods = http_methods(args);
            assert!(!methods.is_empty(), "no HTTP method detected in .route({path:?}, …)");
            for method in methods {
                pairs.insert((method, path.clone()));
            }
            rest = &rest[args.len()..];
        }
        pairs
    }

    /// (method, path) pairs of the contract definition. Deliberately `ApiDoc::openapi()`
    /// instead of `api/openapi.json`: the drift gate above keeps the definition and the
    /// file identical, so a stale file turns exactly one test red instead of two.
    fn contract_pairs() -> BTreeSet<(String, String)> {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut pairs = BTreeSet::new();
        for (path, item) in doc["paths"].as_object().expect("contract without paths") {
            for method in item.as_object().expect("path item is not an object").keys() {
                if HTTP_METHODS.contains(&method.as_str()) {
                    pairs.insert((method.clone(), path.clone()));
                }
            }
        }
        pairs
    }

    /// (method, path) pairs registered in `create_router`, parsed from its
    /// source text: axum offers no router introspection.
    fn registered_routes() -> BTreeSet<(String, String)> {
        let body = create_router_source();

        // Guard the structural assumptions: fail loudly on a create_router
        // refactor instead of silently mis-parsing.
        assert_eq!(body.matches(".nest(").count(), 1, "nesting changed — adjust the parser");
        assert!(body.contains(".nest(\"/store-api\""), "nest prefix changed — adjust the parser");
        for bypass in [".route_service(", ".nest_service(", ".fallback("] {
            assert!(!body.contains(bypass), "{bypass} registers routes past the parser");
        }
        for (i, _) in body.match_indices(".merge(") {
            let arg = &body[i + ".merge(".len()..];
            let arg = &arg[..arg.find(')').expect(".merge without a closing parenthesis")];
            assert!(
                body.contains(&format!("let {arg} = Router::new()"))
                    || body.contains(&format!("let mut {arg} = Router::new()")),
                ".merge({arg}): not a locally built router — the parser won't see its routes"
            );
        }

        let root_at = body
            .find("let router = Router::new()")
            .expect("root router marker not found — adjust the parser");
        let (nested, root) = body.split_at(root_at);
        let mut registered = route_pairs(nested, "/store-api");
        registered.extend(route_pairs(root, ""));
        assert!(!registered.is_empty(), "parser found no .route registrations");
        registered
    }

    /// Routes only the MCP listener reaches (404 for everyone else); they
    /// are no part of the REST contract.
    const INTERNAL_ROUTES: &[(&str, &str)] = &[
        ("post", "/store-api/auth/oauth/clients"),
        ("get", "/store-api/auth/oauth/clients/{id}"),
        ("post", "/store-api/auth/oauth/codes"),
        ("post", "/store-api/auth/oauth/tokens"),
        ("post", "/store-api/auth/oauth/revoke"),
    ];

    /// The drift gate only guarantees definition == file; a route registered in
    /// `create_router` without a `paths(...)` entry would be silently missing on
    /// both sides. Swagger's runtime routes and the hello route
    /// (`server::build_router`) are deliberately not part of the contract and
    /// live outside `create_router`.
    #[test]
    fn every_registered_route_matches_contract_exactly() {
        let mut registered = registered_routes();
        for (method, path) in INTERNAL_ROUTES {
            assert!(registered.remove(&(method.to_string(), path.to_string())), "{method} {path} is not registered");
        }
        let contract = contract_pairs();
        let not_in_contract: Vec<_> = registered.difference(&contract).collect();
        let not_registered: Vec<_> = contract.difference(&registered).collect();
        assert!(
            not_in_contract.is_empty() && not_registered.is_empty(),
            "Router registration and OpenAPI contract diverge.\n\
             Registered but missing from the contract — add a #[utoipa::path] + paths(...) entry: {not_in_contract:?}\n\
             In the contract but not registered — stale paths(...) entry or missing .route(): {not_registered:?}"
        );
    }

    /// Point reads served on the frontend thread that holds the connection.
    /// Each handler answers without a scan; a route that scans or streams
    /// belongs in `READ_ROUTES`.
    const INLINE_ROUTES: &[(&str, &str)] = &[
        ("get", "/health"),
        ("get", "/version"),
        ("get", "/store-api/kv/{domain}/keys/{key}"),
        ("get", "/store-api/json/{domain}/documents/{key}"),
        ("get", "/store-api/rel/{domain}/tables/{table}/rows/{pk}"),
    ];

    /// Routes served by the reader pool. Each handler was
    /// checked for engine writes; one that writes belongs in `WRITE_ROUTES`.
    const READ_ROUTES: &[(&str, &str)] = &[
        ("get", "/store-api/config"),
        ("get", "/store-api/metrics"),
        ("get", "/store-api/metrics/domains/{name}"),
        ("get", "/store-api/domains"),
        ("get", "/store-api/domains/{name}"),
        ("get", "/store-api/kv/{domain}/keys/{key}/meta"),
        ("get", "/store-api/kv/{domain}/keys"),
        ("get", "/store-api/kv/{domain}/count"),
        ("get", "/store-api/kv/{domain}/watch"),
        ("get", "/store-api/json/{domain}/documents"),
        ("get", "/store-api/json/{domain}/count"),
        ("get", "/store-api/json/{domain}/indexes"),
        ("post", "/store-api/json/{domain}/search"),
        ("get", "/store-api/json/{domain}/export"),
        ("get", "/store-api/json/{domain}/reindex/{task_id}"),
        ("get", "/store-api/backups"),
        ("get", "/store-api/backups/{id}"),
        ("get", "/store-api/backups/{id}/download"),
        ("get", "/store-api/restores/{id}"),
        ("get", "/store-api/logs"),
        ("get", "/store-api/logs/files"),
        ("get", "/store-api/events"),
        ("post", "/store-api/rel/{domain}/sql"),
        ("get", "/store-api/rel/{domain}/tables"),
        ("get", "/store-api/rel/{domain}/tables/{table}"),
        ("get", "/store-api/rel/{domain}/views"),
        ("get", "/store-api/rel/{domain}/tables/{table}/rows"),
        ("get", "/store-api/rel/{domain}/tables/{table}/count"),
        ("get", "/store-api/auth/whoami"),
        ("get", "/store-api/auth/users"),
        ("get", "/store-api/auth/oauth/clients/{id}"),
    ];

    /// Routes served by the engine thread.
    const WRITE_ROUTES: &[(&str, &str)] = &[
        ("post", "/store-api/domains"),
        ("delete", "/store-api/domains/{name}"),
        ("put", "/store-api/kv/{domain}/keys/{key}"),
        ("delete", "/store-api/kv/{domain}/keys/{key}"),
        ("patch", "/store-api/kv/{domain}/keys/{key}/null"),
        ("delete", "/store-api/kv/{domain}/keys"),
        ("post", "/store-api/json/{domain}/documents"),
        ("put", "/store-api/json/{domain}/documents/{key}"),
        ("delete", "/store-api/json/{domain}/documents/{key}"),
        ("post", "/store-api/json/{domain}/indexes"),
        ("delete", "/store-api/json/{domain}/indexes/{field}"),
        ("post", "/store-api/json/{domain}/bulk"),
        ("post", "/store-api/json/{domain}/reindex"),
        ("post", "/store-api/backups"),
        ("post", "/store-api/backups/upload"),
        ("delete", "/store-api/backups/{id}"),
        ("post", "/store-api/backups/{id}/restore"),
        ("post", "/store-api/rel/{domain}/tables/from-file"),
        ("post", "/store-api/rel/{domain}/tables/{table}/rows"),
        ("put", "/store-api/rel/{domain}/tables/{table}/rows/{pk}"),
        ("delete", "/store-api/rel/{domain}/tables/{table}/rows/{pk}"),
        ("post", "/store-api/auth/users"),
        ("delete", "/store-api/auth/users/{name}"),
        ("post", "/store-api/auth/users/{name}/permissions"),
        ("delete", "/store-api/auth/users/{name}/permissions/{domain}"),
        ("post", "/store-api/auth/users/{name}/rotate-key"),
        ("post", "/store-api/auth/oauth/clients"),
        ("post", "/store-api/auth/oauth/codes"),
        ("post", "/store-api/auth/oauth/tokens"),
        ("post", "/store-api/auth/oauth/revoke"),
    ];

    // Every registered route sits in exactly one of the three lists above, and
    // `route_class` sends it where its list says — a new route without a
    // reviewed class fails here.
    #[test]
    fn every_registered_route_has_a_reviewed_class() {
        use crate::bridge::{route_class, RouteClass};

        let listed = |list: &[(&str, &str)]| -> BTreeSet<(String, String)> {
            list.iter().map(|(method, path)| (method.to_string(), path.to_string())).collect()
        };
        let (inline, reads, writes) = (listed(INLINE_ROUTES), listed(READ_ROUTES), listed(WRITE_ROUTES));
        let pairs = [
            ("inline and read", &inline, &reads),
            ("inline and write", &inline, &writes),
            ("read and write", &reads, &writes),
        ];
        for (lists, a, b) in pairs {
            assert!(a.is_disjoint(b), "listed as {lists}: {:?}", a.intersection(b));
        }

        let registered = registered_routes();
        let all: BTreeSet<_> = inline.iter().chain(&reads).chain(&writes).cloned().collect();
        let unlisted: Vec<_> = registered.difference(&all).collect();
        let stale: Vec<_> = all.difference(&registered).collect();
        assert!(
            unlisted.is_empty() && stale.is_empty(),
            "Route classes and router diverge.\n\
             Registered but in no list — check the handler for engine writes, then list it: {unlisted:?}\n\
             Listed but not registered: {stale:?}"
        );

        for (method, path) in &registered {
            let route = (method.clone(), path.clone());
            let expected = if inline.contains(&route) {
                RouteClass::ReadInline
            } else if reads.contains(&route) {
                RouteClass::Read
            } else {
                RouteClass::Write
            };
            // A concrete request path: every `{param}` segment gets a sample value.
            let concrete = path
                .split('/')
                .map(|seg| if seg.starts_with('{') { "x" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            let method = axum::http::Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
            assert_eq!(route_class(&method, &concrete), expected, "{method} {path}");
        }
    }
}
