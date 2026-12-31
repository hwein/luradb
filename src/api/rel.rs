//! `/sql` REST handler + `RelStoreError` → HTTP mapping.
//!
//! POST /store-api/rel/{domain}/sql — executes exactly one LuraSQL statement
//! (200 | 400 | 404 | 409 | 410 | 413 | 429 | 503).

use crate::api::{middleware::ApiError, AppState};
use crate::auth::middleware::{enforce_sql_level, AuthOutcome, AuthUser};
use crate::auth::AccessLevel;
use crate::bridge::EngineForward;
use crate::control::Engine;
use crate::engines::rel::{
    scalar_to_json, ColumnType, DmlResult, LinkAuth, RelEngine, RelStoreError, SqlOutcome, StatementClass,
};
use axum::{
    body::Bytes,
    extract::{Extension, FromRequest, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use utoipa::ToSchema;

impl From<RelStoreError> for ApiError {
    fn from(e: RelStoreError) -> Self {
        if let Some(blocked) = match &e {
            RelStoreError::StorageError(cause) => crate::control::resources::WriteBlocked::in_chain(cause),
            _ => None,
        } {
            return blocked.into();
        }
        let status = match &e {
            // 400 — frontend/DDL/DML/SELECT/JOIN/expand input errors.
            RelStoreError::StatementTooLong { .. }
            | RelStoreError::EmptyStatement
            | RelStoreError::MultipleStatements
            | RelStoreError::Syntax { .. }
            | RelStoreError::NullComparison { .. }
            | RelStoreError::ParameterCountMismatch { .. }
            | RelStoreError::InvalidSchema(_)
            | RelStoreError::TypeMismatch { .. }
            | RelStoreError::LimitExceeded { .. }
            | RelStoreError::InvalidIdentifier(_)
            | RelStoreError::NotWritable { .. }
            | RelStoreError::NotNull { .. }
            | RelStoreError::PrimaryKeyImmutable { .. }
            | RelStoreError::TextTooLong { .. }
            | RelStoreError::RowTooLarge { .. }
            | RelStoreError::KeyTooLong { .. }
            | RelStoreError::SortBufferExceeded { .. }
            | RelStoreError::LikeBudgetExceeded { .. }
            | RelStoreError::JoinDepthExceeded { .. }
            | RelStoreError::UnindexedJoin { .. }
            | RelStoreError::UnindexedJoinScanExceeded { .. }
            | RelStoreError::AmbiguousColumn { .. }
            | RelStoreError::InvalidExpand(_) => StatusCode::BAD_REQUEST,
            // 404 — domain/table/column/index/object not found.
            RelStoreError::DomainNotFound(_)
            | RelStoreError::TableNotFound { .. }
            | RelStoreError::ColumnNotFound { .. }
            | RelStoreError::IndexNotFound { .. }
            | RelStoreError::ObjectNotFound { .. } => StatusCode::NOT_FOUND,
            // 409 — name collisions, uniqueness/link/dependency conflicts.
            RelStoreError::DomainAlreadyExists(_)
            | RelStoreError::TableAlreadyExists { .. }
            | RelStoreError::ColumnAlreadyExists { .. }
            | RelStoreError::IndexAlreadyExists { .. }
            | RelStoreError::IndexBuildConflict { .. }
            | RelStoreError::ColumnIndexedOrPrimaryKey { .. }
            | RelStoreError::DuplicateKey { .. }
            | RelStoreError::UniqueViolation { .. }
            | RelStoreError::LinkTargetMissing { .. }
            | RelStoreError::SequenceExhausted { .. }
            | RelStoreError::ObjectAlreadyExists { .. }
            | RelStoreError::ViewDependencyConflict { .. }
            | RelStoreError::TableReferenced { .. }
            | RelStoreError::CrossEngineTargetUnavailable { .. }
            | RelStoreError::CrossEngineLinkMissing { .. } => StatusCode::CONFLICT,
            // 403 — missing read access to a cross-engine link's target domain,
            // rejected before the existence check that would otherwise 409.
            RelStoreError::CrossEngineForbidden { .. } => StatusCode::FORBIDDEN,
            // 410 — domain marked for deletion (a background purge follows).
            RelStoreError::DomainDeleting(_) => StatusCode::GONE,
            // 429 — per-domain request budget exhausted.
            RelStoreError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            // 500 — practically-unreachable resource exhaustion, or a wrapped
            // serialization/storage error (any otherwise unclassified
            // variant).
            RelStoreError::IdSpaceExhausted(_)
            | RelStoreError::SerializationError(_)
            | RelStoreError::StorageError(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError::new(status, e.to_string())
    }
}

/// Resolves the rel engine or fails with 503 when `rel.enabled = false`.
pub(crate) fn rel_engine(state: &AppState) -> Result<&Arc<RelEngine>, ApiError> {
    state.rel_engine.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "503 Service Unavailable: relational engine is disabled (rel.enabled = false)",
        )
    })
}

/// Builds the cross-engine `LinkAuth` for one rel request:
/// auth disabled, or an admin/trusted-peer `AuthOutcome::Full`, gets
/// unrestricted access. A Scoped user needs `read` on the key-value or JSON
/// engine of the same-named domain, or on the whole domain, as the middleware
/// does for those engines. Fail-closed (both
/// `false`) if auth is on but the outcome/user extension is unexpectedly
/// missing — a middleware bug must never grant silent access.
pub(crate) async fn compute_link_auth(
    state: &AppState,
    outcome: Option<AuthOutcome>,
    user: Option<&AuthUser>,
    domain: &str,
) -> LinkAuth {
    if !state.auth_enabled {
        return LinkAuth::full();
    }
    match outcome {
        Some(AuthOutcome::Full) => LinkAuth::full(),
        Some(AuthOutcome::Scoped(_)) => {
            let Some(AuthUser(name)) = user else {
                return LinkAuth { kv_read: false, json_read: false };
            };
            let reads = |engine| async move {
                state.auth_cache.effective(name, domain, Some(engine)).await.is_some_and(|l| l >= AccessLevel::Read)
            };
            LinkAuth { kv_read: reads(Engine::Kv).await, json_read: reads(Engine::Json).await }
        }
        None => LinkAuth { kv_read: false, json_read: false },
    }
}

#[derive(Deserialize, ToSchema)]
pub struct SqlRequest {
    /// Exactly one LuraSQL statement (more → 400 `MultipleStatements`).
    pub sql: String,
    /// Positional parameters (JSON array), bound to the `?` placeholders.
    /// Omitted ⇒ empty array.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub params: Vec<Value>,
    /// REFERENCES columns to resolve into embedded objects, or `["*"]` for
    /// all of them. Only valid for SELECT; non-empty on DML/DDL → 400.
    #[serde(default)]
    pub expand: Vec<String>,
}

/// Canonical wire type name (`ColumnType` → `columns[i].type`).
/// `pub(super)`: reused by the catalog-browse DTOs (`rel_browse.rs`).
pub(super) fn column_type_name(t: ColumnType) -> &'static str {
    match t {
        ColumnType::Integer => "INTEGER",
        ColumnType::Real => "REAL",
        ColumnType::Text => "TEXT",
        ColumnType::Boolean => "BOOLEAN",
        ColumnType::Timestamp => "TIMESTAMP",
        ColumnType::KvRef => "KVREF",
        ColumnType::JsonRef => "JSONREF",
    }
}

/// Builds the `200 OK` body for a statement's `SqlOutcome`, in the response
/// shape its class dictates: DDL `{"ok":true}`; DML
/// `{"affected","last_pk"}`; SELECT `{"columns","rows","row_count",
/// "limit_applied","expanded"?}` — rows as **arrays** (not objects), since
/// same-named columns from a JOIN (`l.id`/`r.id`) would collide as object keys.
fn build_response(outcome: SqlOutcome) -> Value {
    match outcome {
        SqlOutcome::Ddl => json!({ "ok": true }),
        SqlOutcome::Dml(r) => dml_result_json(&r),
        SqlOutcome::Select { result, expanded } => {
            let columns: Vec<Value> = result
                .columns
                .iter()
                .map(|(name, ty)| json!({ "name": name, "type": column_type_name(*ty) }))
                .collect();
            let rows: Vec<Value> = result
                .rows
                .iter()
                .map(|row| Value::Array(row.iter().map(scalar_to_json).collect()))
                .collect();
            let mut body = json!({
                "columns": columns,
                "row_count": result.rows.len(),
                "limit_applied": result.limit_applied,
                "rows": rows,
            });
            // Present only when at least one column was actually resolved.
            if let Some(expanded) = expanded {
                let expanded_obj: serde_json::Map<String, Value> =
                    expanded.into_iter().map(|(name, values)| (name, Value::Array(values))).collect();
                body.as_object_mut()
                    .expect("body is always a JSON object")
                    .insert("expanded".to_string(), Value::Object(expanded_obj));
            }
            body
        }
    }
}

/// Wire form of a `DmlResult`: `{"affected","last_pk"}`. `pub(super)`:
/// reused as-is by the row-write handlers (`rel_browse.rs`) for
/// POST/PUT/DELETE responses.
pub(super) fn dml_result_json(r: &DmlResult) -> Value {
    json!({
        "affected": r.affected,
        "last_pk": r.last_pk.as_ref().map(scalar_to_json).unwrap_or(Value::Null),
    })
}

#[utoipa::path(
    post,
    path = "/store-api/rel/{domain}/sql",
    params(("domain" = String, Path, description = "Relational domain")),
    request_body = SqlRequest,
    responses(
        (status = 200, description = "Statement result. Shape depends on the statement class — \
            DDL: {\"ok\":true}; INSERT/UPDATE/DELETE: {\"affected\",\"last_pk\"}; SELECT: \
            {\"columns\":[{\"name\",\"type\"}],\"rows\":[[...]],\"row_count\",\"limit_applied\",\
            \"expanded\"?}. `rows` are arrays (not objects) so same-named JOIN columns don't collide.",
            body = Object),
        (status = 400, description = "Syntax, type, parameter-count, or expand error, or a view whose stored definition is not a valid view body", body = String, content_type = "text/plain"),
        (status = 403, description = "Access level too low for this statement", body = String, content_type = "text/plain"),
        (status = 404, description = "Domain, table, column, or index not found", body = String, content_type = "text/plain"),
        (status = 409, description = "Conflict — duplicate key, unique violation, name collision, DROP TABLE of a table that another table references, CREATE INDEX on a table that changed during the build, …", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 413, description = "Response exceeds max_response_bytes, or the request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 429, description = "Per-domain request budget exceeded", body = String, content_type = "text/plain"),
        (status = 503, description = "Relational engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Relational Store"
)]
/// Executes exactly one LuraSQL statement against `domain` and returns its
/// typed result. `expand` resolves REFERENCES columns of a SELECT into
/// embedded objects (or `"*"` for every REFERENCES column).
/// INTEGER and REAL values compare by their exact value.
pub async fn execute_sql(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    auth_outcome: Option<Extension<AuthOutcome>>,
    auth_user: Option<Extension<AuthUser>>,
    engine_thread: Option<Extension<EngineForward>>,
    headers: HeaderMap,
    raw: Bytes,
) -> Result<Response, ApiError> {
    // The `Json` extractor over a body kept whole: a write statement on the
    // reader pool travels on to the engine thread as it came.
    let mut req = axum::extract::Request::new(axum::body::Body::from(raw.clone()));
    *req.headers_mut() = headers;
    let Json(body) = Json::<SqlRequest>::from_request(req, &state)
        .await
        .map_err(|rejection| ApiError::new(rejection.status(), rejection.body_text()))?;
    let engine = rel_engine(&state)?;

    // Auth seam: classify (parse-only) then enforce the exact
    // statement-class level *before* execute_sql runs it — this is the real
    // authorization, since the middleware only demanded Read for `/sql`.
    // Doubles the parse (classify + execute_sql's own); accepted
    // — a write statement from the reader pool is parsed once here and twice
    // on the engine thread.
    let class = engine.classify(&body.sql)?;
    // On the reader pool, a write statement runs on the engine thread, which
    // handles the whole request again.
    if class != StatementClass::Read {
        if let Some(Extension(forward)) = engine_thread {
            return Ok(forward.send(raw).await);
        }
    }
    let outcome = auth_outcome.map(|Extension(o)| o);
    let required = match class {
        StatementClass::Read => AccessLevel::Read,
        StatementClass::Write => AccessLevel::Write,
        StatementClass::Ddl => AccessLevel::Ddl,
    };
    enforce_sql_level(state.auth_enabled, outcome, required)
        .map_err(|resp| ApiError::new(resp.status(), "Forbidden"))?;

    // The caller's cross-engine KV/JSON read rights, gating expand
    // masking and cross-engine write validation inside `execute_sql` itself.
    let user = auth_user.map(|Extension(u)| u);
    let link_auth = compute_link_auth(&state, outcome, user.as_ref(), &domain).await;

    let outcome = engine.execute_sql(&domain, &body.sql, &body.params, &body.expand, link_auth).await?;
    let response = build_response(outcome);

    // 413: a handler-side check after serialization, not an
    // `RelStoreError` variant — mirrors other handler-side `ApiError::new`
    // cases (json.rs).
    let size = serde_json::to_vec(&response)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .len();
    if size > engine.max_response_bytes() {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "413 Payload Too Large: response exceeds max_response_bytes; reduce LIMIT",
        ));
    }
    Ok(Json(response).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelStoreConfig;
    use crate::core::wal::WriteAheadLog;
    use crate::engines::lsm::domain::{DomainConfig, DomainRegistry};
    use crate::engines::lsm::engine::LsmStorageEngine;
    use crate::engines::lsm::rate_limiter::DomainQuota;
    use crate::storage::{file_manager::FileManager, manifest::ManifestManager, vlog::VLog};
    use axum::body::to_bytes;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use tower::util::ServiceExt;

    /// `rel_config = None` ⇒ `rel.enabled = false`; `Some(cfg)` ⇒ enabled
    /// with `cfg`'s limits (paths are always freshly assigned into a temp dir).
    /// `auth_enabled` toggles the auth middleware layer (auth tests need it on).
    async fn make_state(rel_config: Option<RelStoreConfig>, auth_enabled: bool) -> (AppState, tempfile::TempDir) {
        make_tuned_state(rel_config, auth_enabled, DomainQuota::default(), |_| {}).await
    }

    /// [`make_state`], with `quota` as the engine's per-domain rate limit and
    /// `tune` overriding the engine's fixed limits before anything else holds
    /// the engine.
    async fn make_tuned_state(
        rel_config: Option<RelStoreConfig>,
        auth_enabled: bool,
        quota: DomainQuota,
        tune: impl FnOnce(&mut RelEngine),
    ) -> (AppState, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let kv_dir = dir.path().join("kv");
        std::fs::create_dir_all(&kv_dir).unwrap();
        let wal_path = kv_dir.join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = kv_dir.join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(&kv_dir).await.unwrap());
        let mm = Arc::new(ManifestManager::new(&kv_dir));
        let engine = Arc::new(
            LsmStorageEngine::new(
                wal, wal_path, vlog, vlog_path, fm, mm,
                crate::engines::lsm::engine::LsmEngineOptions::default(),
            )
            .await
            .unwrap(),
        );
        let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
        let registry = Arc::new(
            DomainRegistry::recover(Arc::clone(&engine), DomainConfig::default(), Arc::clone(&metrics))
                .await
                .unwrap(),
        );
        let rel_engine = match rel_config {
            None => None,
            Some(cfg) => {
                let cfg = RelStoreConfig {
                    wal_path: dir.path().join("rel.wal").to_string_lossy().into_owned(),
                    vlog_path: dir.path().join("rel.vlog").to_string_lossy().into_owned(),
                    sstable_dir: dir.path().join("rel_sst").to_string_lossy().into_owned(),
                    ..cfg
                };
                // KV wired (same instance AppState uses), JSON disabled in this
                // harness — enough for KVREF DDL/expand; JSONREF is covered by
                // the tests in cross_engine.rs.
                let resolver = crate::engines::rel::CrossEngineResolver::new(
                    Some(Arc::clone(&registry)),
                    None,
                    Arc::clone(&metrics),
                );
                let wal = WriteAheadLog::new(&cfg.wal_path).await.unwrap();
                let mut engine = RelEngine::bootstrap_with_wal(&cfg, quota, wal, Arc::clone(&metrics), resolver)
                    .await
                    .unwrap();
                tune(Arc::get_mut(&mut engine).unwrap());
                Some(engine)
            }
        };
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(256, 1024));
        let (control, auth_cache) =
            crate::control::testing::start(dir.path(), Arc::clone(&registry), None, rel_engine.clone(), bus).await;
        let state = AppState {
            registry,
            auth_cache,
            auth_enabled,
            metrics,
            json_engine: None,
            rel_engine,
            shm_manager: None,
            backup_manager: None,
            log_access: None,
            control,
            config: Arc::new(crate::config::LuraConfig::default()),
            config_path: "test.toml".to_string(),
            config_file_loaded: false,
        };
        (state, dir)
    }

    async fn make_app(rel_config: Option<RelStoreConfig>) -> (axum::Router, tempfile::TempDir) {
        let (state, dir) = make_state(rel_config, false).await;
        (crate::api::router_inline(state, Arc::new(vec![])), dir)
    }

    /// The default rel config, enabled.
    async fn make_default_app() -> (axum::Router, tempfile::TempDir) {
        make_app(Some(RelStoreConfig::default())).await
    }

    /// The default rel config, with `tune` overriding the engine's fixed limits.
    async fn make_tuned_app(tune: impl FnOnce(&mut RelEngine)) -> (axum::Router, tempfile::TempDir) {
        let (state, dir) = make_tuned_state(Some(RelStoreConfig::default()), false, DomainQuota::default(), tune).await;
        (crate::api::router_inline(state, Arc::new(vec![])), dir)
    }

    /// The default rel config with `quota` as the per-domain rate limit; table
    /// `t` exists in `default` (created without drawing the budget).
    async fn make_quota_app(quota: DomainQuota) -> (axum::Router, tempfile::TempDir) {
        let (state, dir) = make_tuned_state(Some(RelStoreConfig::default()), false, quota, |_| {}).await;
        let engine = state.rel_engine.clone().unwrap();
        engine.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
        (crate::api::router_inline(state, Arc::new(vec![])), dir)
    }

    async fn request(app: &axum::Router, method: Method, uri: &str, body: Option<&str>) -> (StatusCode, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        let req = if let Some(b) = body {
            builder = builder.header("content-type", "application/json");
            builder.body(Body::from(b.to_string())).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).to_string())
    }

    async fn sql(app: &axum::Router, domain: &str, body: &str) -> (StatusCode, Value) {
        let (status, text) = request(app, Method::POST, &format!("/store-api/rel/{domain}/sql"), Some(body)).await;
        let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"_raw": text}));
        (status, value)
    }

    // A real 404 (unknown domain)
    // carries a non-empty plaintext body — schema and reality agree.
    #[test]
    fn test_missing_domain_404_has_nonempty_plaintext_body() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            let req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/rel/ghost/sql")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            let content_type =
                resp.headers().get(axum::http::header::CONTENT_TYPE).unwrap().to_str().unwrap().to_string();
            assert!(content_type.starts_with("text/plain"), "{content_type}");
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body = String::from_utf8_lossy(&bytes);
            assert!(!body.is_empty(), "404 body must not be empty");
            assert!(serde_json::from_str::<Value>(&body).is_err(), "body must be plain text, not JSON: {body}");
        })
    }

    // 1. A created domain takes SQL in its relational part, the name
    //    `domains` too.
    #[test]
    fn test_a_created_domain_takes_sql() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            for name in ["shop", "domains"] {
                let req = json!({ "name": name }).to_string();
                let (status, body) = request(&app, Method::POST, "/store-api/domains", Some(&req)).await;
                assert_eq!(status, StatusCode::CREATED, "{body}");
                let (status, body) = sql(&app, name, r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;
                assert_eq!(status, StatusCode::OK, "{name}: {body}");
            }
        })
    }

    // 2. Domain delete: DELETE → 202; SQL against the deleted domain → 410
    //    (require_active); a second DELETE → 410.
    #[test]
    fn test_domain_delete_then_410() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            request(&app, Method::POST, "/store-api/domains", Some(r#"{"name": "gone"}"#)).await;

            let (status, _) = request(&app, Method::DELETE, "/store-api/domains/gone", None).await;
            assert_eq!(status, StatusCode::ACCEPTED);

            let (status, body) = sql(&app, "gone", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;
            assert_eq!(status, StatusCode::GONE, "{body}");

            // A repeated DELETE of an already-deleting domain is also 410.
            let (status, _) = request(&app, Method::DELETE, "/store-api/domains/gone", None).await;
            assert_eq!(status, StatusCode::GONE);
        })
    }

    // 3. DDL: CREATE TABLE -> 200 {"ok":true}; unknown domain -> 404;
    //    Deleting domain -> 410.
    #[test]
    fn test_ddl_response_and_errors() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            let (status, body) =
                sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({"ok": true}));

            let (status, _) = sql(&app, "ghost", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            request(&app, Method::POST, "/store-api/domains", Some(r#"{"name": "d1"}"#)).await;
            request(&app, Method::DELETE, "/store-api/domains/d1", None).await;
            let (status, _) = sql(&app, "d1", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;
            assert_eq!(status, StatusCode::GONE);
        })
    }

    // 4. DML response forms: single-row INSERT -> affected/last_pk; multi-row
    //    -> last_pk null; UPDATE/DELETE -> affected; PK collision -> 409;
    //    NOT NULL violation -> 400.
    #[test]
    fn test_dml_response_forms() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)"}"#).await;

            let (status, body) = sql(&app, "default", r#"{"sql": "INSERT INTO t (name) VALUES ('a')"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({"affected": 1, "last_pk": 1}));

            let (status, body) =
                sql(&app, "default", r#"{"sql": "INSERT INTO t (name) VALUES ('b'), ('c')"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({"affected": 2, "last_pk": null}));

            let (status, body) =
                sql(&app, "default", r#"{"sql": "UPDATE t SET name = 'z' WHERE id = 1"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["affected"], json!(1));

            let (status, body) = sql(&app, "default", r#"{"sql": "DELETE FROM t WHERE id = 1"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["affected"], json!(1));

            let (status, _) =
                sql(&app, "default", r#"{"sql": "INSERT INTO t (id, name) VALUES (2, 'dup')"}"#).await;
            assert_eq!(status, StatusCode::CONFLICT);

            let (status, _) = sql(&app, "default", r#"{"sql": "INSERT INTO t (id) VALUES (99)"}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        })
    }

    // 5. SELECT response shape: canonical types; rows as arrays; row_count /
    //    limit_applied; same-named JOIN columns yield two entries.
    #[test]
    fn test_select_response_shape() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE l (id INTEGER PRIMARY KEY, name TEXT)"}"#).await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE r (id INTEGER PRIMARY KEY, note TEXT)"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO l VALUES (1, 'a')"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO r VALUES (1, 'x')"}"#).await;

            let (status, body) = sql(&app, "default", r#"{"sql": "SELECT * FROM l"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                body["columns"],
                json!([{"name": "id", "type": "INTEGER"}, {"name": "name", "type": "TEXT"}])
            );
            assert_eq!(body["rows"], json!([[1, "a"]]));
            assert_eq!(body["row_count"], json!(1));
            assert_eq!(body["limit_applied"], json!(false));

            let (status, body) =
                sql(&app, "default", r#"{"sql": "SELECT l.id, r.id FROM l LEFT JOIN r ON l.id = r.id"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["columns"], json!([{"name": "id", "type": "INTEGER"}, {"name": "id", "type": "INTEGER"}]));
            assert_eq!(body["rows"], json!([[1, 1]]));
        })
    }

    // 6. params: positional binding; wrong count -> 400; NULL comparison ->
    //    400; TIMESTAMP as ISO string and as millis store the same value.
    #[test]
    fn test_params_binding() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER, ts TIMESTAMP)"}"#)
                .await;

            let (status, body) =
                sql(&app, "default", r#"{"sql": "INSERT INTO t (id, v) VALUES (?, ?)", "params": [1, 42]}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) =
                sql(&app, "default", r#"{"sql": "SELECT v FROM t WHERE id = ?", "params": [1]}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["rows"], json!([[42]]));

            let (status, _) =
                sql(&app, "default", r#"{"sql": "SELECT v FROM t WHERE id = ?", "params": []}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT v FROM t WHERE v = ?", "params": [null]}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            sql(&app, "default", r#"{"sql": "INSERT INTO t (id, ts) VALUES (2, '2024-01-01T00:00:00Z')"}"#).await;
            sql(
                &app,
                "default",
                r#"{"sql": "INSERT INTO t (id, ts) VALUES (3, ?)", "params": [1704067200000]}"#,
            )
            .await;
            let (_, body) = sql(&app, "default", r#"{"sql": "SELECT ts FROM t WHERE id = 2 OR id = 3 ORDER BY id"}"#).await;
            assert_eq!(body["rows"][0], body["rows"][1], "ISO string and millis must store the same value");
        })
    }

    // 7. TIMESTAMP output: ISO-8601 UTC string with Z; roundtrip stable;
    //    NULL -> null.
    #[test]
    fn test_timestamp_output_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO t VALUES (1, '2024-03-05T12:30:45.500Z')"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO t VALUES (2, NULL)"}"#).await;

            let (status, body) = sql(&app, "default", r#"{"sql": "SELECT ts FROM t WHERE id = 1"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let first = body["rows"][0][0].as_str().unwrap().to_string();
            assert_eq!(first, "2024-03-05T12:30:45.500Z");

            // Roundtrip: feed the emitted string back in as a param, expect the
            // exact same output again.
            let (_, body2) = sql(
                &app,
                "default",
                &format!(r#"{{"sql": "SELECT ts FROM t WHERE ts = ?", "params": ["{first}"]}}"#),
            )
            .await;
            assert_eq!(body2["rows"][0][0], json!(first));

            let (_, body_null) = sql(&app, "default", r#"{"sql": "SELECT ts FROM t WHERE id = 2"}"#).await;
            assert_eq!(body_null["rows"][0][0], Value::Null);
        })
    }

    // 8. COUNT(*): one column {"name":"count","type":"INTEGER"}, one row [n].
    #[test]
    fn test_count_star_response() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO t VALUES (1), (2), (3)"}"#).await;

            let (status, body) = sql(&app, "default", r#"{"sql": "SELECT COUNT(*) FROM t"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["columns"], json!([{"name": "count", "type": "INTEGER"}]));
            assert_eq!(body["rows"], json!([[3]]));
        })
    }

    /// `orders.customer_id` REFERENCES `customers`: INSERT validates the link
    /// target exists, so a "dangling link" row can only be created
    /// by inserting against a *real* row and deleting it afterwards — not by
    /// inserting a bad id directly (that fails the INSERT itself, tolerant
    /// links are about deletes, not constraint bypass).
    async fn setup_orders(app: &axum::Router) {
        sql(app, "default", r#"{"sql": "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT)"}"#).await;
        sql(
            app,
            "default",
            r#"{"sql": "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers, payload KVREF)"}"#,
        )
        .await;
        sql(app, "default", r#"{"sql": "INSERT INTO customers VALUES (7, 'alice'), (99, 'ghost')"}"#).await;
        // payload (KVREF) is NULL here: cross-engine writes are now validated
        // and no KV keys are seeded in this harness — real KVREF
        // resolution is covered by the tests in cross_engine.rs.
        let (status, body) = sql(
            app,
            "default",
            r#"{"sql": "INSERT INTO orders VALUES (1, 7, NULL), (2, NULL, NULL), (3, 99, NULL)"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "setup insert must succeed: {body}");
        // No FK-based delete restriction — this leaves order 3's
        // customer_id=99 as a genuine hanging link.
        let (status, body) = sql(app, "default", r#"{"sql": "DELETE FROM customers WHERE id = 99"}"#).await;
        assert_eq!(status, StatusCode::OK, "setup delete must succeed: {body}");
    }

    // 9. expand REFERENCES point lookup: resolved object; NULL link -> null;
    //    dangling link (target row missing) -> null.
    #[test]
    fn test_expand_references_point_lookup() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            setup_orders(&app).await;

            let (status, body) = sql(
                &app,
                "default",
                r#"{"sql": "SELECT * FROM orders ORDER BY id", "expand": ["customer_id"]}"#,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let expanded = &body["expanded"]["customer_id"];
            assert_eq!(expanded[0], json!({"id": 7, "name": "alice"}));
            assert_eq!(expanded[1], Value::Null, "NULL link");
            assert_eq!(expanded[2], Value::Null, "dangling link (customer 999 doesn't exist)");
        })
    }

    // 10. expand "*": resolves every projected link column — REFERENCES *and*
    //     KVREF/JSONREF (no longer skipped). payload is NULL on all
    //     rows here, so it resolves to null entries.
    #[test]
    fn test_expand_wildcard() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            setup_orders(&app).await;

            let (status, body) =
                sql(&app, "default", r#"{"sql": "SELECT * FROM orders ORDER BY id", "expand": ["*"]}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["expanded"]["customer_id"][0], json!({"id": 7, "name": "alice"}));
            assert_eq!(
                body["expanded"]["payload"], json!([null, null, null]),
                "KVREF column is now resolved by wildcard: {body}"
            );
        })
    }

    // 11. expand KVREF explicitly named now resolves — no
    //     longer a 400 CrossEngineExpand.
    #[test]
    fn test_expand_cross_engine_explicit_resolves() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            setup_orders(&app).await;

            let (status, body) =
                sql(&app, "default", r#"{"sql": "SELECT * FROM orders ORDER BY id", "expand": ["payload"]}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["expanded"]["payload"], json!([null, null, null]), "{body}");
        })
    }

    // 12. expand validation: unknown/non-projected column -> 400; non-link
    //     column -> 400; expand on DML -> 400.
    #[test]
    fn test_expand_validation_errors() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            setup_orders(&app).await;

            let (status, _) =
                sql(&app, "default", r#"{"sql": "SELECT id FROM orders", "expand": ["customer_id"]}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "customer_id isn't projected here");

            let (status, _) =
                sql(&app, "default", r#"{"sql": "SELECT * FROM orders", "expand": ["nope"]}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT * FROM orders", "expand": ["id"]}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "id is not a REFERENCES column");

            let (status, _) = sql(
                &app,
                "default",
                r#"{"sql": "INSERT INTO customers VALUES (1, 'x')", "expand": ["id"]}"#,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "expand is only valid for SELECT");
            // The rejected INSERT must not have committed regardless (checked
            // *before* dispatch/execution, not after — a client seeing 400 must
            // not have unknowingly written data).
            let (_, count_body) = sql(&app, "default", r#"{"sql": "SELECT COUNT(*) FROM customers WHERE id = 1"}"#).await;
            assert_eq!(count_body["rows"], json!([[0]]), "expand-on-DML must reject before executing, not after");
        })
    }

    // 13. max_join_depth accounting: JOINs + expand columns over the limit ->
    //     400 JoinDepthExceeded.
    #[test]
    fn test_expand_max_join_depth() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_tuned_app(|rel| rel.set_max_join_depth(1)).await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE b (id INTEGER PRIMARY KEY)"}"#).await;
            sql(
                &app,
                "default",
                r#"{"sql": "CREATE TABLE a (id INTEGER PRIMARY KEY, b_id INTEGER REFERENCES b)"}"#,
            )
            .await;
            sql(&app, "default", r#"{"sql": "INSERT INTO b VALUES (1)"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO a VALUES (1, 1)"}"#).await;

            // The join alone is within max_join_depth=1.
            let (status, body) =
                sql(&app, "default", r#"{"sql": "SELECT a.id, a.b_id FROM a LEFT JOIN b ON a.b_id = b.id"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");

            // +1 expand column pushes 1 (join) + 1 (expand) = 2 over max=1.
            let (status, body) = sql(
                &app,
                "default",
                r#"{"sql": "SELECT a.id, a.b_id FROM a LEFT JOIN b ON a.b_id = b.id", "expand": ["b_id"]}"#,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        })
    }

    // 14. max_response_bytes: a response (incl. expanded) over the cap -> 413
    //     with a LIMIT hint.
    #[test]
    fn test_max_response_bytes_413() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_tuned_app(|rel| rel.set_max_response_bytes(40)).await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)"}"#).await;
            sql(&app, "default", r#"{"sql": "INSERT INTO t VALUES (1, 'a reasonably long text value')"}"#).await;

            let (status, body) = sql(&app, "default", r#"{"sql": "SELECT * FROM t"}"#).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
            let msg = body["_raw"].as_str().unwrap_or_default();
            assert!(msg.to_lowercase().contains("limit"), "{msg}");
        })
    }

    // 15. Rate limit: draining the domain's write budget -> 429 with
    //     Retry-After; SELECT draws the read bucket, DML/DDL the write
    //     bucket (separate — one draining does not affect the other);
    //     record_rate_limit_rejection increments.
    #[test]
    fn test_rate_limit_429() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(RelStoreConfig::default()), false).await;
            let engine = state.rel_engine.clone().unwrap();
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#).await;

            // Drain the write bucket and lock its refill (default 500 write
            // IOPS) via drain_for_test — deterministically 429 regardless of
            // scheduler/CPU load, and still needs no new config knob (one is
            // deliberately ruled out).
            engine.drain_domain_budget_for_test("default", true);

            // A SELECT (read bucket) must still go through — separate buckets.
            let (status, body) = sql(&app, "default", r#"{"sql": "SELECT * FROM t"}"#).await;
            assert_eq!(status, StatusCode::OK, "read bucket must be unaffected by a drained write bucket: {body}");

            let req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/rel/default/sql")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"sql": "INSERT INTO t VALUES (1)"}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(resp.headers().get("retry-after").unwrap(), "1");

            // Now drain read too, confirming SELECT gets rejected on its own bucket.
            engine.drain_domain_budget_for_test("default", false);
            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT * FROM t"}"#).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        })
    }

    // 15b. The quota handed to the engine at startup applies to relational
    //      domains: a zero write quota rejects DML at once (SELECT stays
    //      open), a zero read quota rejects SELECT (DML stays open). A zero
    //      bucket never refills, so the outcome does not depend on timing.
    #[test]
    fn test_rate_limit_write_quota_from_startup() {
        crate::core::engine_runtime::block_on(async {
            let quota = DomainQuota { write_iops: 0, ..DomainQuota::default() };
            let (app, _dir) = make_quota_app(quota).await;
            let (status, _) = sql(&app, "default", r#"{"sql": "INSERT INTO t VALUES (1)"}"#).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            let (status, body) = sql(&app, "default", r#"{"sql": "SELECT * FROM t"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        })
    }

    #[test]
    fn test_rate_limit_read_quota_from_startup() {
        crate::core::engine_runtime::block_on(async {
            let quota = DomainQuota { read_iops: 0, ..DomainQuota::default() };
            let (app, _dir) = make_quota_app(quota).await;
            let (status, body) = sql(&app, "default", r#"{"sql": "INSERT INTO t VALUES (1)"}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT * FROM t"}"#).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        })
    }

    // 16. Error mapping: one case per status class via /sql and the domain
    //     endpoints.
    #[test]
    fn test_error_mapping_status_classes() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            // 400
            let (status, _) = sql(&app, "default", r#"{"sql": ""}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            // 404
            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT * FROM ghost_table"}"#).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            // 409
            sql(&app, "default", r#"{"sql": "CREATE TABLE dup (id INTEGER PRIMARY KEY)"}"#).await;
            let (status, _) = sql(&app, "default", r#"{"sql": "CREATE TABLE dup (id INTEGER PRIMARY KEY)"}"#).await;
            assert_eq!(status, StatusCode::CONFLICT);
            // 410
            request(&app, Method::POST, "/store-api/domains", Some(r#"{"name": "d410"}"#)).await;
            request(&app, Method::DELETE, "/store-api/domains/d410", None).await;
            let (status, _) = sql(&app, "d410", r#"{"sql": "CREATE TABLE x (id INTEGER PRIMARY KEY)"}"#).await;
            assert_eq!(status, StatusCode::GONE);
            // 413 and 429 are covered by their own dedicated tests (need custom config/state).
        })
    }

    // 17. Disabled engine: the rel routes stay registered and answer 503.
    #[test]
    fn test_disabled_engine_returns_503() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(None).await;
            let (status, body) = request(&app, Method::GET, "/store-api/rel/default/tables", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(body.contains("relational engine is disabled (rel.enabled = false)"), "{body}");
            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT 1"}"#).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        })
    }

    // 18. Exactly one statement: "...;..." -> 400 MultipleStatements; empty
    //     sql -> 400 EmptyStatement.
    #[test]
    fn test_exactly_one_statement() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            let (status, _) = sql(
                &app,
                "default",
                r#"{"sql": "CREATE TABLE a (id INTEGER PRIMARY KEY); CREATE TABLE b (id INTEGER PRIMARY KEY)"}"#,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            let (status, _) = sql(&app, "default", r#"{"sql": ""}"#).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        })
    }

    #[test]
    fn test_unsupported_select_constructs_return_400_with_reason() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            run_sql(&app, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            for (stmt, reason) in [
                ("SELECT DISTINCT id FROM t", "DISTINCT is not supported by LuraSQL"),
                ("SELECT * FROM t INNER JOIN u ON t.id = u.id", "only LEFT JOIN is supported; INNER JOIN is not"),
            ] {
                let (status, text) = run_sql(&app, stmt).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{stmt}");
                assert!(text.contains(reason), "{stmt}: {text}");
            }
        })
    }

    async fn run_sql(app: &axum::Router, stmt: &str) -> (StatusCode, String) {
        let (status, body) = sql(app, "default", &json!({ "sql": stmt }).to_string()).await;
        (status, body["_raw"].as_str().unwrap_or_default().to_string())
    }

    async fn assert_all_ok(app: &axum::Router, stmts: &[&str]) {
        for stmt in stmts {
            let (status, text) = run_sql(app, stmt).await;
            assert_eq!(status, StatusCode::OK, "{stmt}: {text}");
        }
    }

    // A REAL value against an INTEGER column or the primary key is a
    // comparison like any other, not a type error.
    #[test]
    fn exact_int_real_bind_real_against_integer_pk_runs() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            assert_all_ok(
                &app,
                &["CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER)", "INSERT INTO t VALUES (1, 9007199254740993)"],
            )
            .await;
            for (condition, rows) in [("n = 9007199254740992.0", json!([])), ("id = 1.0", json!([[1]]))] {
                let body = json!({ "sql": format!("SELECT id FROM t WHERE {condition}") }).to_string();
                let (status, answer) = sql(&app, "default", &body).await;
                assert_eq!(status, StatusCode::OK, "{condition}: {answer}");
                assert_eq!(answer["rows"], rows, "{condition}");
            }
        })
    }

    #[test]
    fn view_body_rest_statuses_and_texts() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(RelStoreConfig::default()), false).await;
            let rel = Arc::clone(state.rel_engine.as_ref().unwrap());
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            assert_all_ok(
                &app,
                &["CREATE TABLE t (id INTEGER PRIMARY KEY)", "CREATE TABLE t2 (id INTEGER PRIMARY KEY)"],
            )
            .await;
            rel.create_view("default", "v", "DELETE FROM t").await.unwrap();

            let (status, text) = run_sql(&app, "SELECT * FROM v").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
            assert_eq!(
                text,
                "invalid schema: stored definition of view 'v' is not a valid view body; drop the view and create it again"
            );
            assert_all_ok(&app, &["DROP TABLE t2", "DROP VIEW v"]).await;
        })
    }

    #[test]
    fn test_clause_words_work_as_table_column_and_index_names() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            assert_all_ok(
                &app,
                &[
                    "CREATE TABLE cross (id INTEGER PRIMARY KEY, group TEXT, full TEXT, right INTEGER)",
                    "INSERT INTO cross (id, group, full, right) VALUES (1, 'g', 'f', 0)",
                    "SELECT group, full FROM cross",
                    "SELECT c.group FROM cross c",
                    "UPDATE cross SET right = 1 WHERE id = 1",
                    "ALTER TABLE cross RENAME COLUMN full TO full2",
                    "CREATE INDEX union ON cross (group)",
                    "DROP INDEX union",
                    "DROP TABLE cross",
                ],
            )
            .await;
        })
    }

    #[test]
    fn test_clause_words_stay_aliases_in_queries_and_views() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            assert_all_ok(
                &app,
                &[
                    "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)",
                    "CREATE TABLE u (uid INTEGER PRIMARY KEY, b INTEGER)",
                    "INSERT INTO t (id, a) VALUES (1, 1)",
                    "INSERT INTO u (uid, b) VALUES (1, 2)",
                ],
            )
            .await;
            for (i, select) in [
                "SELECT * FROM t full LEFT JOIN u ON full.id = u.uid",
                "SELECT * FROM t LEFT JOIN u having ON t.id = having.uid",
                "SELECT a having FROM t",
                "SELECT * FROM t having WHERE a = 1",
                "SELECT * FROM t group",
                "SELECT * FROM t union",
                "SELECT distinct.a FROM t distinct",
            ]
            .into_iter()
            .enumerate()
            {
                let view = format!("v{i}");
                assert_all_ok(&app, &[select, &format!("CREATE VIEW {view} AS {select}"), &format!("SELECT * FROM {view}")])
                    .await;
            }
        })
    }

    #[test]
    fn test_unsupported_constructs_are_rejected_with_reason() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            assert_all_ok(
                &app,
                &[
                    "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)",
                    "CREATE TABLE u (id INTEGER PRIMARY KEY)",
                    "CREATE TABLE g (id INTEGER PRIMARY KEY, distinct INTEGER, a INTEGER)",
                ],
            )
            .await;
            for (stmt, reason) in [
                ("SELECT * FROM t FULL JOIN u ON t.id = u.id", "only LEFT JOIN is supported; FULL JOIN is not"),
                ("SELECT * FROM t GROUP BY a", "GROUP BY is not supported by LuraSQL"),
                ("SELECT * FROM t UNION SELECT * FROM u", "UNION is not supported by LuraSQL"),
                ("SELECT * FROM t UNION ALL SELECT * FROM u", "UNION is not supported by LuraSQL"),
                ("SELECT * FROM t HAVING a = 1", "HAVING is not supported by LuraSQL"),
                ("SELECT DISTINCT * FROM t", "DISTINCT is not supported by LuraSQL"),
                ("SELECT DISTINCT t.a FROM t", "DISTINCT is not supported by LuraSQL"),
                ("SELECT DISTINCT a AS x FROM t", "DISTINCT is not supported by LuraSQL"),
                ("SELECT DISTINCT a FROM t", "DISTINCT is not supported by LuraSQL"),
                ("CREATE VIEW dv AS SELECT DISTINCT a FROM t", "DISTINCT is not supported by LuraSQL"),
            ] {
                let (status, text) = run_sql(&app, stmt).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{stmt}: {text}");
                assert!(text.contains(reason), "{stmt}: {text}");
            }
            // A real column named `distinct` is still read as before.
            assert_all_ok(&app, &["SELECT distinct a FROM g"]).await;
            // Without an alias or with a qualifier there is no DISTINCT to report:
            // the missing column stays a 404.
            for stmt in ["SELECT distinct FROM t", "SELECT t.distinct a FROM t"] {
                let (status, text) = run_sql(&app, stmt).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{stmt}: {text}");
            }
        })
    }

    #[test]
    fn test_view_over_clause_word_column_does_not_block_ddl() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            assert_all_ok(
                &app,
                &[
                    "CREATE TABLE g (id INTEGER PRIMARY KEY, group TEXT)",
                    "CREATE TABLE x (id INTEGER PRIMARY KEY)",
                    "CREATE VIEW v AS SELECT group FROM g",
                    "SELECT * FROM v",
                    "DROP TABLE x",
                ],
            )
            .await;
        })
    }

    // Middleware auth over real rel routes. A Read grant
    // passes a SELECT via /sql (the middleware's /sql exception only demands
    // Read) but the handler's enforce_sql_level still blocks DDL — that's the
    // actual authorization. A Read grant is
    // rejected on the path-based row-write route; no permission -> 403;
    // Admin/TrustedPeer bypass both checks via AuthOutcome::Full.
    #[test]
    fn test_auth_rel_domain_scoping() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::{hash_api_key, AccessLevel, DomainPermission, UserRecord, UserRole};

            let (state, _dir) = make_state(Some(RelStoreConfig::default()), true).await;
            let cache = Arc::clone(&state.auth_cache);
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let send = |method: Method, uri: &str, body: Option<&str>, bearer: &str| {
                let mut builder = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", format!("Bearer {bearer}"));
                let req = if let Some(b) = body {
                    builder = builder.header("content-type", "application/json");
                    builder.body(Body::from(b.to_string())).unwrap()
                } else {
                    builder.body(Body::empty()).unwrap()
                };
                app.clone().oneshot(req)
            };

            // Admin sets up the domain and a table (worker below won't have DDL).
            let admin_key = "lura_test_admin_key";
            cache
                .upsert_user(UserRecord {
                    name: "boss".to_string(),
                    api_key_hash: hash_api_key(admin_key),
                    role: UserRole::Admin,
                    created_at: 0,
                })
                .await
                .unwrap();
            let resp = send(Method::POST, "/store-api/domains", Some(r#"{"name": "shop"}"#), admin_key)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY)"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // Regular user, Read-only grant on the rel domain (namespace "rel:shop").
            let user_key = "lura_test_user_key";
            cache
                .upsert_user(UserRecord {
                    name: "worker".to_string(),
                    api_key_hash: hash_api_key(user_key),
                    role: UserRole::User,
                    created_at: 0,
                })
                .await
                .unwrap();
            cache
                .set_permission(DomainPermission {
                    username: "worker".to_string(),
                    domain: "rel:shop".to_string(),
                    access: AccessLevel::Read,
                })
                .await
                .unwrap();

            // SELECT via /sql: middleware's /sql exception requires only Read,
            // and the handler's enforce_sql_level(Read >= Read) passes too.
            let resp = send(Method::POST, "/store-api/rel/shop/sql", Some(r#"{"sql": "SELECT * FROM t"}"#), user_key)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // Path-based row write needs Write; a Read grant isn't enough.
            let resp = send(Method::POST, "/store-api/rel/shop/tables/t/rows", Some(r#"{"id": 1}"#), user_key)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // DDL via /sql: middleware passes (Read minimum), but enforce_sql_level
            // requires Ddl > granted Read -> 403. This is the real authorization.
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "CREATE TABLE t2 (id INTEGER PRIMARY KEY)"}"#),
                user_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // No rel permission at all -> 403.
            let outsider_key = "lura_test_outsider_key";
            cache
                .upsert_user(UserRecord {
                    name: "outsider".to_string(),
                    api_key_hash: hash_api_key(outsider_key),
                    role: UserRole::User,
                    created_at: 0,
                })
                .await
                .unwrap();
            let resp = send(Method::POST, "/store-api/rel/shop/sql", Some(r#"{"sql": "SELECT * FROM t"}"#), outsider_key)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // Admin bypasses both checks (AuthOutcome::Full), even for DDL.
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "CREATE TABLE t3 (id INTEGER PRIMARY KEY)"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // TrustedPeer bypasses too (Full) — insert the marker directly, since
            // there's no UDS listener in this harness (json.rs pattern).
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/rel/shop/sql")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"sql": "CREATE TABLE t4 (id INTEGER PRIMARY KEY)"}"#))
                .unwrap();
            req.extensions_mut().insert(crate::auth::middleware::TrustedPeer);
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        })
    }

    // set_permission accepts access="ddl" and engine="rel"
    // for a domain that doesn't exist yet via the explicit ?allow_missing=true
    // opt-in; an invalid access value still -> 400; remove_permission with
    // ?engine=rel removes it.
    #[test]
    fn test_auth_handlers_rel_ddl_permission() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::{hash_api_key, AccessLevel, UserRecord, UserRole};

            let (state, _dir) = make_state(Some(RelStoreConfig::default()), true).await;
            let cache = Arc::clone(&state.auth_cache);
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let admin_key = "lura_test_admin_key";
            cache
                .upsert_user(UserRecord {
                    name: "boss".to_string(),
                    api_key_hash: hash_api_key(admin_key),
                    role: UserRole::Admin,
                    created_at: 0,
                })
                .await
                .unwrap();
            cache
                .upsert_user(UserRecord {
                    name: "worker".to_string(),
                    api_key_hash: hash_api_key("lura_test_worker_key"),
                    role: UserRole::User,
                    created_at: 0,
                })
                .await
                .unwrap();

            let send = |method: Method, uri: &str, body: Option<&str>, bearer: &str| {
                let mut builder = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", format!("Bearer {bearer}"));
                let req = if let Some(b) = body {
                    builder = builder.header("content-type", "application/json");
                    builder.body(Body::from(b.to_string())).unwrap()
                } else {
                    builder.body(Body::empty()).unwrap()
                };
                app.clone().oneshot(req)
            };

            // Invalid access value -> 400 (domain check skipped via allow_missing,
            // so this exercises access-value validation specifically).
            let resp = send(
                Method::POST,
                "/store-api/auth/users/worker/permissions?allow_missing=true",
                Some(r#"{"domain": "shop", "access": "xxx", "engine": "rel"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

            // "ddl" + "rel", domain doesn't exist yet -> 200 via allow_missing=true
            // (pre-provisioning; without it this would now 404).
            let resp = send(
                Method::POST,
                "/store-api/auth/users/worker/permissions?allow_missing=true",
                Some(r#"{"domain": "shop", "access": "ddl", "engine": "rel"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(cache.effective("worker", "shop", Some(Engine::Rel)).await, Some(AccessLevel::Ddl));

            let resp = send(
                Method::DELETE,
                "/store-api/auth/users/worker/permissions/shop?engine=rel",
                None,
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT);
            assert_eq!(cache.effective("worker", "shop", None).await, None);
        })
    }

    // Cross-engine LinkAuth via HTTP. A worker with rel:shop
    // Read+Write but no KV grant on "shop" gets expand masked to null and
    // INSERT-with-link forbidden — identically for an existing and a missing
    // key (oracle-proof). Granting KV Read on "shop" (the bare KV namespace,
    // not "rel:shop") unmasks expand and lets the INSERT through. Admin is
    // unaffected throughout.
    #[test]
    fn test_link_auth_cross_engine_http() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::{hash_api_key, AccessLevel, DomainPermission, UserRecord, UserRole};

            let (state, _dir) = make_state(Some(RelStoreConfig::default()), true).await;
            let cache = Arc::clone(&state.auth_cache);
            let kv_registry = Arc::clone(&state.registry);
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let send = |method: Method, uri: &str, body: Option<&str>, bearer: &str| {
                let mut builder = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", format!("Bearer {bearer}"));
                let req = if let Some(b) = body {
                    builder = builder.header("content-type", "application/json");
                    builder.body(Body::from(b.to_string())).unwrap()
                } else {
                    builder.body(Body::empty()).unwrap()
                };
                app.clone().oneshot(req)
            };

            let admin_key = "lura_test_admin_key";
            cache
                .upsert_user(UserRecord {
                    name: "boss".to_string(),
                    api_key_hash: hash_api_key(admin_key),
                    role: UserRole::Admin,
                    created_at: 0,
                })
                .await
                .unwrap();
            let resp = send(Method::POST, "/store-api/domains", Some(r#"{"name": "shop"}"#), admin_key)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            // The key-value part of "shop" (bare namespace), seeded directly
            // through the registry with an existing key.
            kv_registry.store("shop").await.unwrap().put(b"realkey", b"realvalue").await.unwrap();
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY, payload KVREF)"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "INSERT INTO t VALUES (1, 'realkey')"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // Worker: rel:shop Read+Write, no KV grant on "shop" yet.
            let user_key = "lura_test_worker_key";
            cache
                .upsert_user(UserRecord {
                    name: "worker".to_string(),
                    api_key_hash: hash_api_key(user_key),
                    role: UserRole::User,
                    created_at: 0,
                })
                .await
                .unwrap();
            cache
                .set_permission(DomainPermission {
                    username: "worker".to_string(),
                    domain: "rel:shop".to_string(),
                    access: AccessLevel::Write,
                })
                .await
                .unwrap();

            // Expand without a KV grant: masked to null, same as a gone target
            // domain (indistinguishable, no read-side oracle).
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "SELECT * FROM t WHERE id = 1", "expand": ["payload"]}"#),
                user_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
            assert_eq!(body["expanded"]["payload"], json!([null]), "no KV grant -> masked, {body}");

            // INSERT with a link, no KV grant: 403 for both an existing and a
            // missing key — identical status either way (oracle-proof).
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "INSERT INTO t VALUES (2, 'realkey')"}"#),
                user_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "existing key, no KV read grant");

            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "INSERT INTO t VALUES (3, 'ghost-key')"}"#),
                user_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "missing key -> same 403 as an existing key");

            // Grant KV Read on "shop" (bare KV namespace, not "rel:shop"): expand
            // now resolves, and the previously-forbidden INSERT succeeds.
            cache
                .set_permission(DomainPermission {
                    username: "worker".to_string(),
                    domain: "shop".to_string(),
                    access: AccessLevel::Read,
                })
                .await
                .unwrap();

            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "SELECT * FROM t WHERE id = 1", "expand": ["payload"]}"#),
                user_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
            assert_eq!(
                body["expanded"]["payload"],
                json!([{"exists": true, "value": "realvalue", "encoding": "utf8"}]),
                "KV read granted -> resolves, {body}"
            );

            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "INSERT INTO t VALUES (2, 'realkey')"}"#),
                user_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "KV read granted -> INSERT with a link succeeds");

            // Admin is unaffected throughout: still gets the ordinary
            // existence-based 409, never a blanket 403.
            let resp = send(
                Method::POST,
                "/store-api/rel/shop/sql",
                Some(r#"{"sql": "INSERT INTO t VALUES (4, 'another-ghost')"}"#),
                admin_key,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::CONFLICT, "admin keeps the ordinary CrossEngineLinkMissing 409");
        })
    }

    // Links read the target engine with `read` on it or on the whole domain:
    // a grant on the domain covers key-value and JSON links, one on the JSON
    // engine only JSON links.
    #[test]
    fn link_auth_follows_the_domain_grant_and_the_engine_grants() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::AccessLevel;

            let (state, _dir) = make_state(Some(RelStoreConfig::default()), true).await;
            let cache = Arc::clone(&state.auth_cache);
            cache.change_permission("whole", "shop", None, Some(AccessLevel::Read)).await.unwrap();
            cache.change_permission("doc", "shop", Some(Engine::Rel), Some(AccessLevel::Write)).await.unwrap();
            cache.change_permission("doc", "shop", Some(Engine::Json), Some(AccessLevel::Read)).await.unwrap();
            cache.change_permission("table", "shop", Some(Engine::Rel), Some(AccessLevel::Ddl)).await.unwrap();
            for (user, expected) in [("whole", (true, true)), ("doc", (false, true)), ("table", (false, false))] {
                let user = AuthUser(user.to_string());
                let outcome = Some(AuthOutcome::Scoped(AccessLevel::Read));
                let auth = compute_link_auth(&state, outcome, Some(&user), "shop").await;
                assert_eq!((auth.kv_read, auth.json_read), expected, "{}", user.0);
            }
        })
    }

    // A pathologically self-similar LIKE pattern over /sql
    // aborts with 400 LikeBudgetExceeded instead of pinning a CPU core. A
    // short inline pattern is enough once the matched cell is large (same
    // large-cell-via-param construction as the E2E test in
    // eval.rs), keeping the SQL statement itself well under
    // max_statement_len.
    #[test]
    fn test_like_budget_exceeded_400() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            sql(&app, "default", r#"{"sql": "CREATE TABLE t (id INTEGER PRIMARY KEY, txt TEXT)"}"#).await;
            let big = "a".repeat(60_000);
            let insert = format!(r#"{{"sql": "INSERT INTO t VALUES (1, ?)", "params": ["{big}"]}}"#);
            let (status, body) = sql(&app, "default", &insert).await;
            assert_eq!(status, StatusCode::OK, "{body}");

            // '%' + 200 'a's + 'b' (202 bytes) against the 60,000-'a' cell never
            // matches (no 'b' in the text), so the matcher retries the 200-char
            // literal at every position in the cell — well past the step budget
            // for a pattern this size.
            let pattern = format!("%{}b", "a".repeat(200));
            let select = format!(r#"{{"sql": "SELECT id FROM t WHERE txt LIKE '{pattern}'"}}"#);
            let (status, body) = sql(&app, "default", &select).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let msg = body["_raw"].as_str().unwrap_or_default();
            assert!(msg.contains("pathologically self-similar"), "{msg}");

            // The process stays responsive: a follow-up request still goes through.
            let (status, _) = sql(&app, "default", r#"{"sql": "SELECT COUNT(*) FROM t"}"#).await;
            assert_eq!(status, StatusCode::OK);
        })
    }

    // Behind the bridge with a reader pool, a SELECT runs
    // on the pool and a write statement travels on to the engine thread; every
    // answer, error paths included, matches the inline router's.
    #[test]
    #[allow(clippy::disallowed_methods, reason = "the reader end runs on the harness's tokio runtime")]
    fn sql_behind_the_reader_pool_answers_like_the_inline_router() {
        crate::core::engine_runtime::block_on(async {
            use crate::bridge::{serve_engine, serve_reader, test_hook, EngineDispatch, Lane, ShardRouter};

            let (inline_state, _inline_dir) = make_state(Some(RelStoreConfig::default()), false).await;
            let inline = crate::api::router_inline(inline_state, Arc::new(vec![]));

            let (state, _dir) = make_state(Some(RelStoreConfig::default()), false).await;
            let (engine_tx, engine_rx) = Lane::new(8);
            let engine_router = crate::api::create_router(state.clone());
            let engine = std::thread::Builder::new()
                .name("test-engine".to_string())
                .spawn(move || crate::core::engine_runtime::block_on(serve_engine(engine_rx, engine_router)))
                .unwrap();
            // The reader pool: the harness's tokio runtime.
            let (reader_tx, reader_rx) = Lane::new(8);
            tokio::spawn(serve_reader(
                reader_rx,
                vec![(crate::api::create_router(state), EngineDispatch::Engine(engine_tx.clone()))],
            ));
            let ship = ShardRouter::new(vec![EngineDispatch::Engine(engine_tx)]).with_reader(reader_tx);
            let pooled = crate::api::frontend_layers(
                axum::Router::new().fallback_service(ship),
                None,
                Arc::new(vec![]),
            );

            let sql_req = |content_type: Option<&str>, body: &str| {
                let mut builder = Request::builder().method(Method::POST).uri("/store-api/rel/default/sql");
                if let Some(content_type) = content_type {
                    builder = builder.header("content-type", content_type);
                }
                builder.body(Body::from(body.to_string())).unwrap()
            };
            let json = Some("application/json");
            // (content type, body, thread class: true = engine thread)
            let steps = [
                (json, r#"{"sql": "CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)"}"#, true),
                (json, r#"{"sql": "INSERT INTO items (name) VALUES (?)", "params": ["clé ✓"]}"#, true),
                (json, r#"{"sql": "INSERT INTO items (id) VALUES (7)"}"#, true),
                (json, r#"{"sql": "SELECT id, name FROM items"}"#, false),
                (json, r#"{"sql": "SELEC id FROM items"}"#, false),
                (json, r#"{"sql": "#, false),
                (None, r#"{"sql": "SELECT id FROM items"}"#, false),
            ];
            for (content_type, body, on_engine) in steps {
                let expected = inline.clone().oneshot(sql_req(content_type, body)).await.unwrap();
                let actual = pooled.clone().oneshot(sql_req(content_type, body)).await.unwrap();
                assert_eq!(actual.status(), expected.status(), "{body}");
                assert_eq!(
                    actual.headers().get("content-type"),
                    expected.headers().get("content-type"),
                    "{body}"
                );
                let thread = actual.headers()[test_hook::THREAD].to_str().unwrap().to_string();
                assert_eq!(thread == "test-engine", on_engine, "{body} ran on {thread}");
                let expected = to_bytes(expected.into_body(), usize::MAX).await.unwrap();
                let actual = to_bytes(actual.into_body(), usize::MAX).await.unwrap();
                assert_eq!(actual, expected, "{body}");
            }

            drop(pooled);
            engine.join().unwrap();
        })
    }

    #[test]
    fn ddl_refs_rest_statuses_and_texts() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_default_app().await;
            assert_all_ok(
                &app,
                &[
                    "CREATE TABLE parent (id INTEGER PRIMARY KEY, code TEXT UNIQUE)",
                    "CREATE TABLE child (id INTEGER PRIMARY KEY, p_id INTEGER REFERENCES parent)",
                    "INSERT INTO parent VALUES (1, 'a')",
                ],
            )
            .await;
            let (status, text) = run_sql(&app, "DROP TABLE parent").await;
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert_eq!(
                text,
                "table 'parent' is referenced by child.p_id (drop the column); remove these references first"
            );

            assert_all_ok(&app, &["ALTER TABLE parent RENAME TO p2"]).await;
            let (status, text) = request(&app, Method::GET, "/store-api/rel/default/tables/child", None).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            assert!(text.contains(r#""references":"p2""#), "{text}");

            assert_all_ok(&app, &["INSERT INTO child VALUES (1, 1)"]).await;
            for (stmt, expected, body) in [
                (
                    "INSERT INTO child VALUES (2, 9)",
                    StatusCode::CONFLICT,
                    "REFERENCES target of column 'p_id' is missing in table 'p2'",
                ),
                (
                    "DROP INDEX parent_code_key",
                    StatusCode::BAD_REQUEST,
                    "invalid schema: index 'parent_code_key' backs the UNIQUE constraint on column 'code' \
                     and cannot be dropped (v1)",
                ),
            ] {
                let (status, text) = run_sql(&app, stmt).await;
                assert_eq!((status, text.as_str()), (expected, body), "{stmt}");
            }
            assert_all_ok(&app, &["ALTER TABLE child DROP COLUMN p_id", "DROP TABLE p2"]).await;
        })
    }

    #[test]
    fn ddl_race_rest_a_refused_index_build_answers_409() {
        crate::core::engine_runtime::block_on(async {
            let mut hook = None;
            let (app, _dir) = make_tuned_app(|rel| hook = Some(rel.park_next_index_commit())).await;
            let hook = hook.unwrap();
            assert_all_ok(&app, &["CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)", "INSERT INTO t VALUES (1, 1)"])
                .await;
            let mut build = compio::runtime::spawn({
                let app = app.clone();
                async move { run_sql(&app, "CREATE INDEX ix ON t (a)").await }
            });
            hook.reached_by(&mut build).await;
            assert_all_ok(&app, &["ALTER TABLE t DROP COLUMN a"]).await;
            hook.release.notify_one();
            let (status, text) = build.await.unwrap();
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
            assert_eq!(text, "table 't' changed while index 'ix' was being built; the index was not created");

            let (status, text) = request(&app, Method::GET, "/store-api/rel/default/tables/t", None).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            assert!(!text.contains(r#""ix""#), "{text}");
        })
    }

    #[test]
    fn link_column_references_answer_400() {
        use crate::engines::rel::{ColumnInput, TableInput};
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(RelStoreConfig::default()), false).await;
            let engine = state.rel_engine.clone().unwrap();
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            assert_all_ok(&app, &["CREATE TABLE parent (id INTEGER PRIMARY KEY)"]).await;

            // A stored table keeps its clause and shows it.
            let mut id = ColumnInput::new("id", ColumnType::Integer);
            id.primary_key = true;
            let mut k = ColumnInput::new("k", ColumnType::KvRef);
            k.references = Some("parent".to_string());
            let old = TableInput { name: "old".to_string(), columns: vec![id, k] };
            engine.restore_table("default", old, vec![]).await.unwrap();
            let (status, text) = request(&app, Method::GET, "/store-api/rel/default/tables/old", None).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            assert!(text.contains(r#""references":"parent""#), "{text}");

            for stmt in [
                "CREATE TABLE child (id INTEGER PRIMARY KEY, k KVREF REFERENCES parent)",
                "ALTER TABLE parent ADD COLUMN k KVREF REFERENCES parent",
            ] {
                let (status, text) = run_sql(&app, stmt).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{stmt}: {text}");
                assert_eq!(
                    text,
                    "invalid schema: column 'k' is a KVREF and points to a key-value entry, not to a table row; leave \
                     out REFERENCES, or link the table from a second column of its primary key's type, INTEGER or TEXT",
                    "{stmt}"
                );
            }
            let (status, _) = request(&app, Method::GET, "/store-api/rel/default/tables/child", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            // The JSON engine is off here, which is reported first.
            let stmt = "CREATE TABLE child (id INTEGER PRIMARY KEY, d JSONREF REFERENCES parent)";
            let (status, text) = run_sql(&app, stmt).await;
            assert_eq!(status, StatusCode::CONFLICT, "{text}");
        })
    }
}
