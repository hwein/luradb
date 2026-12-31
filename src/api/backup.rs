//! Backup & Restore REST handlers.
//!
//! Admin-only: `/store-api/backups*` and `/store-api/restores*` carry no
//! domain segment, so `extract_domain` (`src/auth/middleware.rs`) falls
//! through to `None` -- non-admins get 403 automatically; nothing here
//! needs to enforce it (the router-coverage test below only anchors the
//! behavior for these new routes).
//!
//! Errors follow the project-wide plaintext `ApiError` convention
//! (`src/api/middleware.rs`: plaintext `"NNN Reason: Detail"` bodies,
//! 503 when the feature is disabled).

use crate::api::{middleware::ApiError, AppState};
use crate::backup::{
    restore, writer, BackupError, BackupManager, BackupScope, BackupState, JobKind, RestoreState, RestoreStatus,
    RunningJobInfo,
};
use axum::{
    body::Body,
    extract::{Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Json, Response},
};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use crate::core::engine_runtime;
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::services::ServeFile;
use utoipa::ToSchema;

/// Maps every `BackupError` variant to its HTTP status and a plaintext
/// `ApiError` body (project-wide convention). Matched by variant, not by
/// parsing `Display`, so wire text stays independent of `BackupError`'s
/// internal `Display`.
impl From<BackupError> for ApiError {
    fn from(e: BackupError) -> Self {
        match e {
            BackupError::Busy => {
                ApiError::new(StatusCode::CONFLICT, "409 Conflict: a backup or restore job is already running")
            }
            BackupError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "404 Not Found: backup not found"),
            BackupError::RestoreNotFound => {
                ApiError::new(StatusCode::NOT_FOUND, "404 Not Found: restore not found")
            }
            BackupError::DomainNotFound(domain) => {
                ApiError::new(StatusCode::NOT_FOUND, format!("404 Not Found: domain '{domain}' not found"))
            }
            BackupError::BackupRunning => ApiError::new(
                StatusCode::CONFLICT,
                "409 Conflict: the backup job for this id is still running",
            ),
            BackupError::InvalidBackupFile(reason) => ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("400 Bad Request: invalid backup file: {reason}"),
            ),
            BackupError::RemapRequiresSingleDomain => ApiError::new(
                StatusCode::BAD_REQUEST,
                "400 Bad Request: into_domain requires a backup with exactly one domain",
            ),
            BackupError::DomainExists(domain) => {
                ApiError::new(StatusCode::CONFLICT, format!("409 Conflict: domain '{domain}' already exists"))
            }
            BackupError::UnsupportedFormatVersion(v) => ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("400 Bad Request: unsupported backup format version {v}"),
            ),
            // Mirrors json.rs's convention for the same underlying condition
            // (json.enabled = false) on regular JSON endpoints.
            BackupError::JsonEngineDisabled => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "503 Service Unavailable: scope requires the JSON engine, which is disabled (json.enabled = false)",
            ),
            BackupError::RelEngineDisabled => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "503 Service Unavailable: scope requires the relational engine, which is disabled (rel.enabled = false)",
            ),
            BackupError::InvalidId(id) => {
                ApiError::new(StatusCode::BAD_REQUEST, format!("400 Bad Request: invalid backup id '{id}'"))
            }
            BackupError::NoSpace(inner) => {
                tracing::warn!("[Backup API] {inner:#}");
                ApiError::new(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "507 Insufficient Storage: no space left in backup.dir",
                )
            }
            BackupError::Stopping => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "503 Service Unavailable: the server is shutting down",
            ),
            BackupError::Other(inner) => {
                tracing::error!("[Backup API] internal error: {inner:#}");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "500 Internal Server Error: internal error")
            }
        }
    }
}

/// Resolves the backup manager or fails with 503 ("feature disabled"
/// answers 503 project-wide, same as the JSON/rel engine guards --
/// routes are always registered).
fn backup_manager(state: &AppState) -> Result<&Arc<BackupManager>, ApiError> {
    state.backup_manager.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "503 Service Unavailable: backup is disabled (backup.enabled = false)",
        )
    })
}

/// Best-effort caller identity for the audit log. Independently resolves the
/// same Bearer key the auth middleware already validated this request
/// against: the middleware only forwards a coarse `AuthOutcome` (Full /
/// Scoped) into request extensions, never the resolved `UserRecord`
/// (`src/auth/middleware.rs`), so there is nothing to read from there.
/// Trusted UDS peers and auth-disabled deployments have no bearer key at
/// all, so those log without a name.
async fn admin_name(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let hash = crate::auth::middleware::extract_bearer(headers)?;
    state.auth_cache.get_user_by_key_hash(&hash).await.map(|u| u.name)
}

fn log_audit(admin: &Option<String>, action: &str, backup_id: &str) {
    match admin {
        Some(name) => tracing::info!(admin = %name, backup_id = %backup_id, "{action}"),
        None => tracing::info!(backup_id = %backup_id, "{action}"),
    }
}

#[derive(Deserialize, ToSchema)]
pub struct CreateBackupRequest {
    /// `all` | `kv` | `json` | `rel` | `kv:<domain>` | `json:<domain>` |
    /// `rel:<domain>` | `domain:<name>`. `all` covers every enabled engine;
    /// `domain:<name>` covers the domain of that name in each engine that has
    /// it. Relational domains go in with schema, rows and AUTOINCREMENT state.
    pub scope: String,
    /// Only effective for `all`/`kv` scopes (auth records live in the KV instance).
    #[serde(default)]
    pub include_auth: bool,
}

#[derive(Serialize, ToSchema)]
pub struct BackupAcceptedResponse {
    pub id: String,
    pub state: String,
}

#[derive(Serialize, ToSchema)]
pub struct BackupSummaryResponse {
    pub id: String,
    pub state: String,
    pub scope: String,
    pub created_at: u64,
    pub size_bytes: u64,
    pub schedule: Option<String>,
    pub format_version: u32,
}

impl From<crate::backup::BackupSummary> for BackupSummaryResponse {
    fn from(s: crate::backup::BackupSummary) -> Self {
        Self {
            id: s.id,
            state: backup_state_str(s.state).to_string(),
            scope: s.scope,
            created_at: s.created_at,
            size_bytes: s.size_bytes,
            schedule: s.schedule,
            format_version: s.format_version,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct RunningBackupInfo {
    pub id: String,
    pub scope: String,
    pub started_at: u64,
}

impl From<RunningJobInfo> for RunningBackupInfo {
    fn from(j: RunningJobInfo) -> Self {
        Self { id: j.id, scope: j.scope, started_at: j.started_at }
    }
}

#[derive(Serialize, ToSchema)]
pub struct BackupListResponse {
    pub backups: Vec<BackupSummaryResponse>,
    pub running: Option<RunningBackupInfo>,
}

/// Manifest fields + state + size (GET /backups/{id} and
/// POST /backups/upload). Everything but `id`/`state`/`scope` is optional:
/// the currently-running-job shape (`running`) only fills `started_at`; the
/// complete/incomplete shape fills the rest instead.
#[derive(Serialize, ToSchema)]
pub struct BackupDetailResponse {
    pub id: String,
    pub state: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub luradb_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_auth: Option<bool>,
    /// The newest read-snapshot stamp of the KV engine among the data shards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kv_snapshot_ts: Option<u64>,
    /// The newest read-snapshot stamp of the JSON engine among the data shards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_snapshot_ts: Option<u64>,
    /// The newest read-snapshot stamp of the relational engine among the
    /// data shards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rel_snapshot_ts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    /// Data shards of the server that wrote the archive; 0 for format
    /// version 1. Informational: a restore places every domain by the shard
    /// count of the server it runs on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shards: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lsn_cut: Option<LsnCutResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
}

/// Per engine, a write-ahead-log position that every write in the archive is
/// at or below; 0 for an engine outside the scope and for format version 1.
/// Positions keep growing across restarts, so they compare across runs of
/// the server.
#[derive(Serialize, ToSchema)]
pub struct LsnCutResponse {
    pub kv: u64,
    pub json: u64,
    pub rel: u64,
}

impl BackupDetailResponse {
    fn running(job: &RunningJobInfo) -> Self {
        Self {
            id: job.id.clone(),
            state: "running".to_string(),
            scope: job.scope.clone(),
            created_at: None,
            size_bytes: None,
            schedule: None,
            format_version: None,
            luradb_version: None,
            include_auth: None,
            kv_snapshot_ts: None,
            json_snapshot_ts: None,
            rel_snapshot_ts: None,
            encoding: None,
            shards: None,
            lsn_cut: None,
            started_at: Some(job.started_at),
        }
    }

    fn from_manifest(id: String, state: BackupState, size_bytes: u64, manifest: writer::ManifestLine) -> Self {
        Self {
            id,
            state: backup_state_str(state).to_string(),
            scope: manifest.scope,
            created_at: Some(manifest.created_at),
            size_bytes: Some(size_bytes),
            schedule: manifest.schedule,
            format_version: Some(manifest.format_version),
            luradb_version: Some(manifest.luradb_version),
            include_auth: Some(manifest.include_auth),
            kv_snapshot_ts: Some(manifest.kv_snapshot_ts),
            json_snapshot_ts: Some(manifest.json_snapshot_ts),
            rel_snapshot_ts: Some(manifest.rel_snapshot_ts),
            encoding: Some(manifest.encoding),
            shards: Some(manifest.shards),
            lsn_cut: Some(LsnCutResponse {
                kv: manifest.lsn_cut.kv,
                json: manifest.lsn_cut.json,
                rel: manifest.lsn_cut.rel,
            }),
            started_at: None,
        }
    }
}

fn backup_state_str(s: BackupState) -> &'static str {
    match s {
        BackupState::Complete => "complete",
        BackupState::Incomplete => "incomplete",
    }
}

#[derive(Deserialize, ToSchema)]
pub struct RestoreRequest {
    /// `"fail_if_exists"` (default) or `"replace"`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Only legal when the archive contains exactly one domain name
    /// (`kv:*`/`json:*`/`rel:*`/`domain:*` scopes). Links of relational
    /// tables (KVREF/JSONREF) then point to the KV and JSON domain of the new
    /// name.
    pub into_domain: Option<String>,
    /// Apply auth-user/auth-perm lines from the archive (upsert). Default false.
    #[serde(default)]
    pub include_auth: bool,
}

#[derive(Serialize, ToSchema)]
pub struct RestoreAcceptedResponse {
    pub restore_id: String,
    pub state: String,
}

#[derive(Serialize, ToSchema)]
pub struct RestoreErrorEntry {
    pub key: String,
    pub error: String,
}

#[derive(Serialize, ToSchema)]
pub struct RestoreStatusResponse {
    pub restore_id: String,
    pub backup_id: String,
    pub state: String,
    pub imported: u64,
    pub skipped: u64,
    pub failed: u64,
    pub errors: Vec<RestoreErrorEntry>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
}

impl From<RestoreStatus> for RestoreStatusResponse {
    fn from(s: RestoreStatus) -> Self {
        Self {
            restore_id: s.restore_id,
            backup_id: s.backup_id,
            state: match s.state {
                RestoreState::Running => "running",
                RestoreState::Complete => "complete",
                RestoreState::Failed => "failed",
            }
            .to_string(),
            imported: s.imported,
            skipped: s.skipped,
            failed: s.failed,
            errors: s.errors.into_iter().map(|(key, error)| RestoreErrorEntry { key, error }).collect(),
            started_at: s.started_at,
            finished_at: s.finished_at,
        }
    }
}

fn parse_restore_mode(s: &str) -> Result<restore::RestoreMode, ApiError> {
    match s {
        "fail_if_exists" => Ok(restore::RestoreMode::FailIfExists),
        "replace" => Ok(restore::RestoreMode::Replace),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("400 Bad Request: invalid restore mode '{s}' (fail_if_exists|replace)"),
        )),
    }
}

#[utoipa::path(
    post,
    path = "/store-api/backups",
    request_body = CreateBackupRequest,
    responses(
        (status = 202, description = "Backup job started", body = BackupAcceptedResponse),
        (status = 400, description = "Invalid scope", body = String, content_type = "text/plain"),
        (status = 404, description = "Scope targets a missing domain", body = String, content_type = "text/plain"),
        (status = 409, description = "A backup or restore job is already running", body = String, content_type = "text/plain"),
        (status = 500, description = "backup.dir accepts no new file; no job starts", body = String, content_type = "text/plain"),
        (status = 413, description = "The request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled, or scope requires the JSON or relational engine, which is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Starts an on-demand backup job.
pub async fn create_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateBackupRequest>,
) -> Result<(StatusCode, Json<BackupAcceptedResponse>), ApiError> {
    let manager = backup_manager(&state)?;
    let scope = BackupScope::parse(&body.scope).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, format!("400 Bad Request: invalid scope '{}'", body.scope))
    })?;
    let (id, handle) = manager.start_backup(scope, body.include_auth, None).await?;
    handle.detach();
    log_audit(&admin_name(&state, &headers).await, "backup created", &id);
    Ok((StatusCode::ACCEPTED, Json(BackupAcceptedResponse { id, state: "running".to_string() })))
}

#[utoipa::path(
    get,
    path = "/store-api/backups",
    responses(
        (status = 200, description = "Backup list", body = BackupListResponse),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Lists every backup archive in `backup.dir`, plus the currently running
/// backup job (if any) separately in `running`.
pub async fn list_backups(State(state): State<AppState>) -> Result<Json<BackupListResponse>, ApiError> {
    let manager = backup_manager(&state)?;
    let backups = manager.list_backups()?.into_iter().map(Into::into).collect();
    let running = manager.running_job().filter(|j| j.kind == JobKind::Backup).map(Into::into);
    Ok(Json(BackupListResponse { backups, running }))
}

#[utoipa::path(
    get,
    path = "/store-api/backups/{id}",
    params(("id" = String, Path, description = "Backup id")),
    responses(
        (status = 200, description = "Backup details", body = BackupDetailResponse),
        (status = 400, description = "Invalid backup id, or a manifest line over 64 KiB", body = String, content_type = "text/plain"),
        (status = 404, description = "Backup not found", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Manifest fields + state + size for one backup. A backup whose job is
/// still running (no `.ndjson` file yet, only `.part`) reports `state:
/// "running"` from the in-RAM job slot instead of 404.
pub async fn get_backup(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<BackupDetailResponse>, ApiError> {
    let manager = backup_manager(&state)?;
    if let Some(job) = manager.running_job().filter(|j| j.kind == JobKind::Backup && j.id == id) {
        return Ok(Json(BackupDetailResponse::running(&job)));
    }
    let (manifest, state, size_bytes) = manager.get_backup_manifest(&id)?;
    Ok(Json(BackupDetailResponse::from_manifest(id, state, size_bytes, manifest)))
}

#[utoipa::path(
    get,
    path = "/store-api/backups/{id}/download",
    params(("id" = String, Path, description = "Backup id")),
    responses(
        (status = 200, description = "Full NDJSON archive", content_type = "application/x-ndjson"),
        (status = 206, description = "Partial content (Range request)", content_type = "application/x-ndjson"),
        (status = 400, description = "Invalid backup id", body = String, content_type = "text/plain"),
        (status = 404, description = "Backup not found", body = String, content_type = "text/plain"),
        (status = 409, description = "The backup job for this id is still running", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Streams the archive with HTTP Range support for resumable downloads.
///
/// The archive is NDJSON. Its first line is the manifest, format version 2:
/// `format_version`, `id`, `created_at`, `luradb_version`, `scope`,
/// `include_auth`, `encoding`, `schedule`, and
/// - `shards`: data shards of the server that wrote it. Informational only:
///   a restore places every domain by the shard count of the server it runs
///   on, so an archive restores into any shard count.
/// - `lsn_cut`: `{kv, json, rel}`, per engine a write-ahead-log position that
///   every write in the archive is at or below (a lower bound of the cut);
///   0 for an engine outside the scope. Positions keep growing across
///   restarts, so they compare across runs of the server.
/// - `kv_snapshot_ts`, `json_snapshot_ts`, `rel_snapshot_ts`: per engine,
///   the newest read-snapshot stamp among the data shards; 0 for an engine
///   outside the scope.
///
/// All shards of one engine are read at one consistent cut: an archive that
/// holds a write holds every write confirmed before it. The relational cut
/// is taken before the KV and JSON cuts. Domain lines carry their domain's
/// name; sections follow in the order KV, JSON, relational, auth; the last
/// line is the checksum.
///
/// A relational domain is a `rel-domain` line (`name`, `created_at`), then
/// its tables by creation, its views, and per table its rows and
/// AUTOINCREMENT state:
/// - `rel-table`: `domain`, `name`, `columns` (each `name`, `type` as SQL
///   type name, `nullable`, `primary_key`, `autoincrement`, `unique`, an
///   optional `default` of `{"kind": "null"}`, `{"kind":
///   "current_timestamp"}` or `{"kind": "literal", "value": …}`, an optional
///   `references` naming the target table) and `indexes` (`name`, `column`,
///   `unique`; every index under its stored name).
/// - `rel-view`: `domain`, `name`, `sql`, the stored SELECT text.
/// - `rel-row`: `domain`, `table`, `row`, every column by name, NULL as
///   `null`, KVREF/JSONREF links as stored.
/// - `rel-seq`: `domain`, `table`, `hw`: the next insert without a key gets
///   `hw + 1`.
///
/// Values are JSON numbers (INTEGER, REAL), booleans, strings (TEXT, KVREF,
/// JSONREF) and, for TIMESTAMP, integer milliseconds since the Unix epoch.
/// Archives of format version 1, which lack `shards` and `lsn_cut`, and
/// archives without relational lines remain restorable.
pub async fn download_backup(
    State(state): State<AppState>,
    Path(id): Path<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let manager = backup_manager(&state)?;
    crate::backup::validate_backup_id(&id)?;
    if manager.running_job().is_some_and(|j| j.id == id) {
        return Err(BackupError::BackupRunning.into());
    }
    let path = manager.ndjson_path(&id);
    if !path.exists() {
        return Err(BackupError::NotFound.into());
    }

    let admin = admin_name(&state, request.headers()).await;
    let response = ServeFile::new(&path).oneshot(request).await.unwrap();
    let mut response = response.map(Body::new);
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson"));
    log_audit(&admin, "backup downloaded", &id);
    Ok(response)
}

#[utoipa::path(
    delete,
    path = "/store-api/backups/{id}",
    params(("id" = String, Path, description = "Backup id")),
    responses(
        (status = 204, description = "Backup deleted"),
        (status = 400, description = "Invalid backup id", body = String, content_type = "text/plain"),
        (status = 404, description = "Backup not found", body = String, content_type = "text/plain"),
        (status = 409, description = "The backup job for this id is still running", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Deletes a backup archive file. Refuses while the id is the currently
/// running job (or a stale `.part` leftover still exists for it).
pub async fn delete_backup(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let manager = backup_manager(&state)?;
    manager.delete_backup(&id)?;
    log_audit(&admin_name(&state, &headers).await, "backup deleted", &id);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/store-api/backups/upload",
    request_body(content = String, description = "NDJSON backup archive, raw bytes streamed to disk (no multipart)"),
    responses(
        (status = 201, description = "Archive accepted", body = BackupDetailResponse),
        (status = 400, description = "Invalid backup file — checksum, manifest or line length verification failed", body = String, content_type = "text/plain"),
        (status = 500, description = "Storing the archive failed; the server removes it again", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Streams the request body to `backup.dir`, verifies its checksum and
/// manifest, then assigns it a fresh server-side id (`bk_..._upload[_N]`) —
/// the id in the manifest is never adopted. Invalid archives are discarded.
/// An archive whose manifest line is over 64 KiB, or with a line longer than
/// this server's key and value size limits allow, is rejected with 400.
pub async fn upload_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<BackupDetailResponse>), ApiError> {
    let manager = backup_manager(&state)?;
    let scratch = ScratchGuard { path: manager.upload_scratch_path(), keep: false };

    let size_bytes = stream_body_to_file(&scratch.path, body).await?;

    let verified = async {
        let archive = restore::Archive::open(&scratch.path).await?;
        restore::verify_and_scan(&archive, manager.line_limit, None).await
    };
    let manifest = match verified.await {
        Ok(scan) => scan.manifest,
        // Typed failures (unsupported version, malformed line, checksum
        // mismatch) keep their own status and message; anything untyped is
        // a client-side parse problem.
        Err(e) => {
            return Err(match e.downcast::<BackupError>() {
                Ok(typed) => typed.into(),
                Err(_) => ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "400 Bad Request: invalid backup file: checksum or manifest verification failed",
                ),
            });
        }
    };

    let id = store_upload(manager, scratch).await?;

    log_audit(&admin_name(&state, &headers).await, "backup uploaded", &id);
    let response = BackupDetailResponse::from_manifest(id, BackupState::Complete, size_bytes, manifest);
    Ok((StatusCode::CREATED, Json(response)))
}

/// Hands the scratch file over to `finalize_upload`, which moves or removes
/// it. The guard lets go first: if this future is dropped meanwhile (server
/// stop), the finish goes on and still needs the file.
async fn store_upload(manager: &BackupManager, mut scratch: ScratchGuard) -> Result<String, BackupError> {
    scratch.keep = true;
    manager.finalize_upload(scratch.path.clone()).await
}

/// Deletes the upload scratch file on every exit path, including the handler
/// future being dropped mid-stream (server stop) — no error arm sees that
/// one. Defused when `store_upload` hands the file over. `Drop` cannot
/// await, hence the blocking remove.
struct ScratchGuard {
    path: std::path::PathBuf,
    keep: bool,
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Writes the request body to `path` as it arrives — no full-body buffering
/// (no RAM copy). Returns its size.
async fn stream_body_to_file(path: &std::path::Path, body: Body) -> Result<u64, ApiError> {
    let mut options = compio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let file = engine_runtime::open(path.to_path_buf(), options).await.map_err(|e| BackupError::Other(e.into()))?;
    let file = Arc::new(file);
    let mut pos = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, "400 Bad Request: invalid backup file: error reading upload body")
        })?;
        engine_runtime::write_all_at(&file, chunk.to_vec(), pos).await.map_err(|e| BackupError::Other(e.into()))?;
        pos += chunk.len() as u64;
    }
    engine_runtime::sync(&file, false).await.map_err(|e| BackupError::Other(e.into()))?;
    Ok(pos)
}

#[utoipa::path(
    post,
    path = "/store-api/backups/{id}/restore",
    params(("id" = String, Path, description = "Backup id to restore from")),
    request_body = RestoreRequest,
    responses(
        (status = 202, description = "Restore job started", body = RestoreAcceptedResponse),
        (status = 400, description = "Invalid id/mode, remap requires a single domain, unsupported format version, or invalid backup file", body = String, content_type = "text/plain"),
        (status = 404, description = "Backup not found, or scope targets a missing domain", body = String, content_type = "text/plain"),
        (status = 409, description = "A backup or restore job is already running", body = String, content_type = "text/plain"),
        (status = 413, description = "The request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Starts a restore job from an existing backup archive. The single-domain
/// remap and format-version checks happen synchronously here; a domain
/// already existing (`fail_if_exists`) only surfaces asynchronously via
/// `GET /restores/{id}`.
/// A restore applies checks of a direct write to the archive. A table beyond
/// the column, index or table limits or with a primary key or AUTOINCREMENT
/// column that CREATE TABLE rejects, or an AUTOINCREMENT state out of range,
/// fails the job. A value over lsm.max_value_size, a document with a reserved
/// top-level field, a document nested deeper than 121 levels, a user with an
/// invalid name, a permission of an unknown user and a permission on an
/// invalid domain name are counted in failed and listed in errors.
/// A restore reads the archive through the file it verified: once the job
/// has opened it, replacing or deleting the file has no effect, and reading
/// content that differs from the verified archive fails the job.
/// A restore checks the whole archive before its first write; a refused
/// table, view, row or AUTOINCREMENT state, an invalid or taken domain name
/// or refused writes fail the job and change no domain. If it fails after
/// its first write, it deletes the domains it created, and errors lists each
/// domain it emptied or created under _affected_ and the next steps under
/// _next_. After a crash, the next start lists the domains it may have changed.
/// Back up the current state before a restore with mode replace, and do not
/// write to its target domains while it runs.
/// A restore fails before it writes anything when a line of the archive is
/// longer than this server's key and value size limits allow.
pub async fn restore_backup(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<RestoreRequest>,
) -> Result<(StatusCode, Json<RestoreAcceptedResponse>), ApiError> {
    let manager = backup_manager(&state)?;
    let mode = parse_restore_mode(body.mode.as_deref().unwrap_or("fail_if_exists"))?;

    // Synchronous pre-checks: start_restore itself only validates
    // id/existence/slot synchronously.
    let summary = manager.get_backup(&id)?;
    if !writer::is_supported_format(summary.format_version) {
        return Err(BackupError::UnsupportedFormatVersion(summary.format_version).into());
    }
    if summary.state == BackupState::Incomplete {
        return Err(BackupError::InvalidBackupFile(
            "backup archive is incomplete (missing checksum line)".to_string(),
        )
        .into());
    }
    if body.into_domain.is_some() {
        let single_domain = ["kv:", "json:", "rel:", "domain:"].iter().any(|prefix| summary.scope.starts_with(prefix));
        if !single_domain {
            return Err(BackupError::RemapRequiresSingleDomain.into());
        }
    }

    let (restore_id, handle) = manager.start_restore(&id, mode, body.into_domain, body.include_auth).await?;
    handle.detach();

    log_audit(&admin_name(&state, &headers).await, "backup restore started", &id);
    Ok((StatusCode::ACCEPTED, Json(RestoreAcceptedResponse { restore_id, state: "running".to_string() })))
}

#[utoipa::path(
    get,
    path = "/store-api/restores/{id}",
    params(("id" = String, Path, description = "Restore id")),
    responses(
        (status = 200, description = "Restore status", body = RestoreStatusResponse),
        (status = 404, description = "Restore not found", body = String, content_type = "text/plain"),
        (status = 503, description = "Backup is disabled", body = String, content_type = "text/plain"),
    ),
    tag = "Backup"
)]
/// Status of a restore job, kept in RAM until the next restart. A restore
/// that a crash or stop interrupted shows up after the restart as failed,
/// listing the domains it may have changed; the log names them as well.
pub async fn get_restore_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<RestoreStatusResponse>, ApiError> {
    let manager = backup_manager(&state)?;
    let status = manager
        .get_restore_status(&id)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "404 Not Found: restore not found"))?;
    Ok(Json(status.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::restore::tests::{
        body_of, kv_line_of_length, manifest_of_length, reseal, too_long_text, MANIFEST_TOO_LONG,
    };
    use crate::config::BackupConfig;
    use crate::engines::lsm::domain::now_secs;
    use axum::body::to_bytes;
    use axum::http::Method;
    use axum::Router;
    use serde_json::json;

    fn enabled_backup_config() -> BackupConfig {
        BackupConfig { enabled: true, dir: "unused".to_string(), schedule: Vec::new() }
    }

    /// Backup enabled with a scan of one entry per 300 ms, so a job keeps the slot busy.
    async fn make_slow_state() -> (AppState, tempfile::TempDir) {
        let (mut state, dir) = make_state(Some(enabled_backup_config()), false).await;
        let manager = state.backup_manager.as_mut().unwrap();
        Arc::get_mut(manager).unwrap().set_scan_throttle(1, 300);
        (state, dir)
    }

    /// `backup_config = None` -> `backup_manager: None`; `Some(cfg)` -> enabled,
    /// with `cfg.dir` always redirected into this call's own temp dir.
    async fn make_state(backup_config: Option<BackupConfig>, auth_enabled: bool) -> (AppState, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let kv_dir = dir.path().join("kv");
        std::fs::create_dir_all(&kv_dir).unwrap();
        let wal_path = kv_dir.join("wal.log");
        let wal = Arc::new(crate::core::wal::WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = kv_dir.join("vlog.log");
        let vlog = Arc::new(crate::storage::vlog::VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(crate::storage::file_manager::FileManager::new(&kv_dir).await.unwrap());
        let mm = Arc::new(crate::storage::manifest::ManifestManager::new(&kv_dir));
        let engine = Arc::new(
            crate::engines::lsm::engine::LsmStorageEngine::new(
                wal, wal_path, vlog, vlog_path, fm, mm,
                crate::engines::lsm::engine::LsmEngineOptions::default(),
            )
            .await
            .unwrap(),
        );
        let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
        let registry = Arc::new(
            crate::engines::lsm::DomainRegistry::recover(
                Arc::clone(&engine),
                crate::engines::lsm::domain::DomainConfig::default(),
                Arc::clone(&metrics),
            )
            .await
            .unwrap(),
        );
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(256, 1024));
        let (control, auth_cache) = crate::control::testing::start(dir.path(), Arc::clone(&registry), None, None, bus).await;

        let backup_manager = match backup_config {
            None => None,
            Some(cfg) => {
                let cfg = BackupConfig { dir: dir.path().join("backups").to_string_lossy().into_owned(), ..cfg };
                let line_limit = crate::backup::archive_line_limit(&crate::config::LuraConfig::default());
                Some(BackupManager::new(&cfg, Arc::clone(&control), line_limit).unwrap())
            }
        };

        let state = AppState {
            registry,
            auth_cache,
            auth_enabled,
            metrics,
            json_engine: None,
            rel_engine: None,
            shm_manager: None,
            backup_manager,
            log_access: None,
            control,
            config: Arc::new(crate::config::LuraConfig::default()),
            config_path: "test.toml".to_string(),
            config_file_loaded: false,
        };
        (state, dir)
    }

    async fn make_app(backup_config: Option<BackupConfig>) -> (Router, tempfile::TempDir) {
        let (state, dir) = make_state(backup_config, false).await;
        (crate::api::router_inline(state, Arc::new(vec![])), dir)
    }

    async fn make_admin(cache: &crate::auth::AuthCache, key: &str) {
        cache
            .upsert_user(crate::auth::UserRecord {
                name: "boss".to_string(),
                api_key_hash: crate::auth::hash_api_key(key),
                role: crate::auth::UserRole::Admin,
                created_at: 0,
            })
            .await
            .unwrap();
    }

    async fn make_user(cache: &crate::auth::AuthCache, name: &str, key: &str) {
        cache
            .upsert_user(crate::auth::UserRecord {
                name: name.to_string(),
                api_key_hash: crate::auth::hash_api_key(key),
                role: crate::auth::UserRole::User,
                created_at: 0,
            })
            .await
            .unwrap();
    }

    async fn request(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<&str>,
        bearer: Option<&str>,
    ) -> (StatusCode, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(b) = bearer {
            builder = builder.header("authorization", format!("Bearer {b}"));
        }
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

    fn all_routes() -> [(Method, &'static str, Option<&'static str>); 8] {
        [
            (Method::POST, "/store-api/backups", Some(r#"{"scope":"all"}"#)),
            (Method::GET, "/store-api/backups", None),
            (Method::GET, "/store-api/backups/bk_x", None),
            (Method::GET, "/store-api/backups/bk_x/download", None),
            (Method::DELETE, "/store-api/backups/bk_x", None),
            (Method::POST, "/store-api/backups/upload", None),
            (Method::POST, "/store-api/backups/bk_x/restore", Some(r#"{"mode":"fail_if_exists"}"#)),
            (Method::GET, "/store-api/restores/rs_x", None),
        ]
    }

    // 9. backup.enabled=false -> every new route answers 503
    // ("feature disabled" is 503 project-wide).
    #[test]
    fn test_backup_disabled_returns_503_on_all_routes() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(None).await;
            for (method, uri, body) in all_routes() {
                let (status, resp_body) = request(&app, method.clone(), uri, body, None).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {uri}: {resp_body}");
                assert!(resp_body.contains("backup is disabled"), "{method} {uri}: unexpected body {resp_body}");
            }
        })
    }

    // 9b. Mandatory authorization test: every
    // new route rejects non-admins with 403, regardless of method or
    // permissions held elsewhere -- extract_domain has no match arm for
    // backups*/restores*.
    #[test]
    fn test_all_backup_routes_require_admin() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), true).await;
            let cache = Arc::clone(&state.auth_cache);
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let worker_key = "lura_test_backup_worker_key";
            make_user(&cache, "worker", worker_key).await;

            for (method, uri, body) in all_routes() {
                let (status, resp_body) = request(&app, method.clone(), uri, body, Some(worker_key)).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {resp_body}");
            }

            // No key at all -> 401 (regression guard, not the focus of this test).
            let (status, _) = request(&app, Method::GET, "/store-api/backups", None, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            // An admin key passes the auth layer (proves the 403s above are a
            // real admin-only gate, not an accidental global lockout).
            let admin_key = "lura_test_backup_admin_key";
            make_admin(&cache, admin_key).await;
            let (status, body) = request(&app, Method::GET, "/store-api/backups", None, Some(admin_key)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        })
    }

    // 10. ID validation: traversal-flavored / malformed ids -> 400 invalid backup id.
    #[test]
    fn test_invalid_backup_id_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(Some(enabled_backup_config())).await;
            for uri in [
                "/store-api/backups/not-bk-prefixed",
                "/store-api/backups/bk_..",
                "/store-api/backups/bk_has%20space",
            ] {
                let (status, body) = request(&app, Method::GET, uri, None, None).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
                assert!(body.contains("invalid backup id"), "{uri}: {body}");

                let (status, body) = request(&app, Method::DELETE, uri, None, None).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            }
        })
    }

    // 11a. A second POST /backups while one is running -> 409 (job slot busy).
    #[test]
    fn test_second_backup_conflicts_with_running_job() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_slow_state().await;
            let store = state.registry.store("default").await.unwrap();
            for i in 0..5 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status1, body1) = request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"all"}"#), None).await;
            assert_eq!(status1, StatusCode::ACCEPTED, "{body1}");

            let (status2, body2) = request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"all"}"#), None).await;
            assert_eq!(status2, StatusCode::CONFLICT, "{body2}");
            assert!(body2.contains("already running"), "{body2}");
        })
    }

    // 11b. POST /backups/{id}/restore while a backup job is running -> 409
    // (job slot busy), rejected synchronously before any file is even read.
    #[test]
    fn test_restore_conflicts_with_running_job() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_slow_state().await;
            let backup_dir = dir.path().join("backups");
            write_fake_backup(&backup_dir, "bk_fake", "all", now_secs(), None, true);
            let store = state.registry.store("default").await.unwrap();
            for i in 0..5 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) = request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"all"}"#), None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");

            let (status, body) = request(
                &app,
                Method::POST,
                "/store-api/backups/bk_fake/restore",
                Some(r#"{"mode":"fail_if_exists"}"#),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(body.contains("already running"), "{body}");
        })
    }

    // 11c. Download/DELETE of the currently-running backup's id -> 409 (this
    // backup is still running); GET (detail) of the same id reports
    // state="running" from the job slot instead of 404.
    #[test]
    fn test_download_and_delete_conflict_while_backup_running() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_slow_state().await;
            let store = state.registry.store("default").await.unwrap();
            for i in 0..5 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) = request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"all"}"#), None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();

            let (detail_status, detail_body) =
                request(&app, Method::GET, &format!("/store-api/backups/{id}"), None, None).await;
            assert_eq!(detail_status, StatusCode::OK, "{detail_body}");
            let detail: serde_json::Value = serde_json::from_str(&detail_body).unwrap();
            assert_eq!(detail["state"], json!("running"));
            assert_eq!(detail["id"], json!(id));

            let (dl_status, dl_body) =
                request(&app, Method::GET, &format!("/store-api/backups/{id}/download"), None, None).await;
            assert_eq!(dl_status, StatusCode::CONFLICT, "{dl_body}");
            assert!(dl_body.contains("still running"), "{dl_body}");

            let (del_status, del_body) = request(&app, Method::DELETE, &format!("/store-api/backups/{id}"), None, None).await;
            assert_eq!(del_status, StatusCode::CONFLICT, "{del_body}");
            assert!(del_body.contains("still running"), "{del_body}");
        })
    }

    // 11d. A running *restore* occupies the same job slot but is not a
    // backup: GET /backups/{restore_id} must reject the id like every other
    // route does, and the restored-from backup keeps reporting its own
    // manifest (regression: the slot early-return ignored the job kind).
    #[test]
    fn test_get_backup_ignores_running_restore_job() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_slow_state().await;
            state.control.create_domain("shop", Default::default()).await.unwrap();
            let store = state.registry.store("shop").await.unwrap();
            for i in 0..3 {
                store.put(format!("order:{i}").as_bytes(), b"v").await.unwrap();
            }
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) =
                request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"kv:shop"}"#), None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();
            wait_for_backup_completion(&app, &id).await;

            // The slow config throttles the restore, so it is still running for
            // every assertion below.
            let (status, body) = request(
                &app,
                Method::POST,
                &format!("/store-api/backups/{id}/restore"),
                Some(r#"{"mode":"fail_if_exists","into_domain":"shop-restored"}"#),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let restore_id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["restore_id"]
                .as_str()
                .unwrap()
                .to_string();

            let (status, body) = request(&app, Method::GET, &format!("/store-api/restores/{restore_id}"), None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"], json!("running"), "{body}");

            let (status, body) = request(&app, Method::GET, &format!("/store-api/backups/{restore_id}"), None, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains("invalid backup id"), "{body}");

            let (status, body) = request(&app, Method::GET, "/store-api/backups", None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["running"], serde_json::Value::Null);

            let (status, body) = request(&app, Method::GET, &format!("/store-api/backups/{id}"), None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"], json!("complete"), "{body}");
        })
    }

    // Happy-path wiring proof: create -> list -> detail -> download
    // (Content-Type + Range/206) -> delete -> 404 afterward. Roundtrip
    // *content* correctness (hex/null/ttl/checksum/etc.) is already covered
    // by backup::writer/restore's own test suites; this only proves the
    // HTTP layer forwards things correctly.
    #[test]
    fn test_create_list_get_download_delete_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), false).await;
            let store = state.registry.store("default").await.unwrap();
            store.put(b"k1", b"v1").await.unwrap();
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) =
                request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"kv:default"}"#), None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();

            let detail = wait_for_backup_completion(&app, &id).await;
            assert_eq!(detail["state"], json!("complete"), "{detail}");
            assert_eq!(detail["scope"], json!("kv:default"));
            assert_eq!(detail["format_version"], json!(3));
            assert_eq!(detail["shards"], json!(1));
            assert!(detail["lsn_cut"]["kv"].as_u64().unwrap() >= 1, "{detail}");
            assert_eq!(detail["lsn_cut"]["json"], json!(0));

            let (status, body) = request(&app, Method::GET, "/store-api/backups", None, None).await;
            assert_eq!(status, StatusCode::OK);
            let list: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(list["backups"].as_array().unwrap().iter().any(|b| b["id"] == json!(id)));
            assert_eq!(list["running"], serde_json::Value::Null);

            // Download: Content-Type + Range support.
            let req = Request::builder().uri(format!("/store-api/backups/{id}/download")).body(Body::empty()).unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "application/x-ndjson");
            let full_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();

            let req = Request::builder()
                .uri(format!("/store-api/backups/{id}/download"))
                .header(header::RANGE, "bytes=0-4")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
            let partial_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&partial_bytes[..], &full_bytes[0..5]);

            let (status, _) = request(&app, Method::DELETE, &format!("/store-api/backups/{id}"), None, None).await;
            assert_eq!(status, StatusCode::NO_CONTENT);

            let (status, body) = request(&app, Method::GET, &format!("/store-api/backups/{id}"), None, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        })
    }

    // Metrics wiring: the /store-api/metrics
    // "backup" block is null when disabled, and reflects a completed backup
    // (last_success_at/last_duration_ms/last_size_bytes/failed_total) plus
    // `running` for an in-progress one when enabled.
    #[test]
    fn test_metrics_backup_block() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(None).await;
            let (status, body) = request(&app, Method::GET, "/store-api/metrics", None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(value["backup"], serde_json::Value::Null, "disabled backup must report a null block");

            let (state, _dir) = make_slow_state().await;
            let store = state.registry.store("default").await.unwrap();
            for i in 0..5 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) = request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"all"}"#), None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();

            // While running: failed_total/last_success_at still at defaults, but
            // `running` reflects the in-progress job.
            let (status, body) = request(&app, Method::GET, "/store-api/metrics", None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(value["backup"]["running"]["id"], json!(id));
            assert_eq!(value["backup"]["failed_total"], json!(0));

            wait_for_backup_completion(&app, &id).await;

            let (status, body) = request(&app, Method::GET, "/store-api/metrics", None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(value["backup"]["last_success_at"].as_u64().unwrap() > 0);
            assert!(value["backup"]["last_size_bytes"].as_u64().unwrap() > 0);
            assert_eq!(value["backup"]["running"], serde_json::Value::Null);
        })
    }

    // Happy-path wiring proof: upload a real archive's exact bytes back in,
    // as a raw streamed body (no multipart, no RAM copy) -> 201 with a
    // fresh server-assigned id, distinct from the archive's own manifest id.
    #[test]
    fn test_upload_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), false).await;
            let store = state.registry.store("default").await.unwrap();
            store.put(b"k1", b"v1").await.unwrap();
            let manager = Arc::clone(state.backup_manager.as_ref().unwrap());
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (source_id, handle) = manager.start_backup(BackupScope::All, false, None).await.unwrap();
            handle.await.unwrap();
            let bytes = tokio::fs::read(manager.ndjson_path(&source_id)).await.unwrap();

            let req =
                Request::builder().method(Method::POST).uri("/store-api/backups/upload").body(Body::from(bytes)).unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let uploaded_id = value["id"].as_str().unwrap().to_string();
            assert!(uploaded_id.ends_with("_upload"), "got id '{uploaded_id}'");
            assert_ne!(uploaded_id, source_id, "the server must assign a fresh id, not adopt the manifest's own id");
            assert_eq!(value["format_version"], json!(3));

            let (status, list_body) = request(&app, Method::GET, "/store-api/backups", None, None).await;
            assert_eq!(status, StatusCode::OK);
            let list: serde_json::Value = serde_json::from_str(&list_body).unwrap();
            assert!(list["backups"].as_array().unwrap().iter().any(|b| b["id"] == json!(uploaded_id)));
        })
    }

    fn file_names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// Backs everything up through `manager`; the id and bytes of the archive.
    async fn source_backup(manager: &Arc<BackupManager>) -> (String, Vec<u8>) {
        let (id, job) = manager.start_backup(BackupScope::All, false, None).await.unwrap();
        let ended = compio::time::timeout(std::time::Duration::from_secs(10), job).await;
        assert!(ended.expect("the backup never ends").unwrap());
        let bytes = std::fs::read(manager.ndjson_path(&id)).unwrap();
        (id, bytes)
    }

    async fn post(app: &Router, uri: &str, body: impl Into<Body>) -> (StatusCode, HeaderMap, String) {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .body(body.into())
            .unwrap();
        let response = compio::time::timeout(std::time::Duration::from_secs(10), app.clone().oneshot(request)).await;
        let response = response.expect("the request never ends").unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    const NO_SPACE: &str = "507 Insufficient Storage: no space left in backup.dir";

    #[test]
    fn backup_id_claim_failure_answers_500_or_507() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let backup_dir = dir.path().join("backups");
            let manager = Arc::clone(state.backup_manager.as_ref().unwrap());
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            let (source, archive) = source_backup(&manager).await;

            for (errno, status, text) in [
                (libc::EACCES, StatusCode::INTERNAL_SERVER_ERROR, "500 Internal Server Error: internal error"),
                (libc::ENOSPC, StatusCode::INSUFFICIENT_STORAGE, NO_SPACE),
                (libc::EDQUOT, StatusCode::INSUFFICIENT_STORAGE, NO_SPACE),
            ] {
                crate::storage::test_fault::fail_next_writes(&backup_dir, errno, 1);
                let (got, headers, body) = post(&app, "/store-api/backups", r#"{"scope":"kv:default"}"#).await;
                assert_eq!((got, body.as_str()), (status, text), "errno {errno}");
                let retry_after = headers.get(header::RETRY_AFTER).map(|value| value.to_str().unwrap());
                assert_eq!(retry_after, (status == StatusCode::INSUFFICIENT_STORAGE).then_some("5"), "errno {errno}");
            }
            let (_, metrics) = request(&app, Method::GET, "/store-api/metrics", None, None).await;
            let metrics: serde_json::Value = serde_json::from_str(&metrics).unwrap();
            assert_eq!(metrics["backup"]["failed_total"], json!(3));
            assert_eq!(metrics["backup"]["running"], serde_json::Value::Null);

            crate::storage::test_fault::fail_next_writes(&backup_dir, libc::ENOSPC, 1);
            let (status, _, body) = post(&app, "/store-api/backups/upload", archive).await;
            assert_eq!((status, body.as_str()), (StatusCode::INSUFFICIENT_STORAGE, NO_SPACE));
            assert_eq!(file_names(&backup_dir), [format!("{source}.ndjson")]);
        })
    }

    // A failed upload takes its archive back, and the same upload works later.
    #[test]
    fn backup_finish_failed_upload_keeps_no_archive() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let backup_dir = dir.path().join("backups");
            let manager = Arc::clone(state.backup_manager.as_ref().unwrap());
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            let (source, archive) = source_backup(&manager).await;
            let listed = async || {
                let (status, body) = request(&app, Method::GET, "/store-api/backups", None, None).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                let list: serde_json::Value = serde_json::from_str(&body).unwrap();
                list["backups"].as_array().unwrap().iter().map(|b| b["id"].as_str().unwrap().to_string()).collect::<Vec<_>>()
            };

            crate::storage::test_fault::fail_syncs_of(&backup_dir);
            let (status, _, body) = post(&app, "/store-api/backups/upload", archive.clone()).await;
            crate::storage::test_fault::allow_syncs_of(&backup_dir);
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert_eq!(listed().await, [source.as_str()]);
            assert_eq!(file_names(&backup_dir), [format!("{source}.ndjson")]);

            let (status, _, body) = post(&app, "/store-api/backups/upload", archive.clone()).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let stored: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!((&stored["state"], &stored["size_bytes"]), (&json!("complete"), &json!(archive.len())));
            assert_eq!(listed().await.len(), 2);
        })
    }

    // Dropping the request once the finish has begun does not stop it.
    #[test]
    fn backup_finish_dropped_upload_still_finishes() {
        crate::core::engine_runtime::block_on(async {
            const SECS: u64 = 1_800_000_000;
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let backup_dir = dir.path().join("backups");
            let manager = Arc::clone(state.backup_manager.as_ref().unwrap());
            manager.fix_id_clock(SECS);
            let path = manager.upload_scratch_path();
            std::fs::write(&path, "{\"marker\":1}\n").unwrap();

            let first_poll = futures::FutureExt::now_or_never(store_upload(&manager, ScratchGuard { path, keep: false }));
            assert!(first_poll.is_none(), "the finish must wait for its I/O");

            let id = format!("bk_{}_upload", crate::backup::cron::format_utc_timestamp(SECS));
            let archive = manager.ndjson_path(&id);
            for _ in 0..500 {
                if archive.exists() {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(file_names(&backup_dir), [format!("{id}.ndjson")]);
            assert_eq!(std::fs::read_to_string(&archive).unwrap(), "{\"marker\":1}\n");
        })
    }

    #[test]
    fn backup_finish_full_directory_answers_507() {
        crate::core::engine_runtime::block_on(async {
            let failed = |errno| anyhow::Error::new(std::io::Error::from_raw_os_error(errno));
            let answer = async |error: BackupError| {
                let response = axum::response::IntoResponse::into_response(ApiError::from(error));
                let status = response.status();
                let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                (status, String::from_utf8(body.to_vec()).unwrap())
            };
            let finish = |errno| crate::backup::space_or_other(failed(errno).context("cannot move 'a' to 'b'"));
            for errno in [libc::ENOSPC, libc::EDQUOT] {
                let full = (StatusCode::INSUFFICIENT_STORAGE, NO_SPACE.to_string());
                assert_eq!(answer(finish(errno)).await, full, "errno {errno}");
            }
            assert_eq!(answer(finish(libc::EIO)).await.0, StatusCode::INTERNAL_SERVER_ERROR);
            // Only the claim and the finish of an archive speak of backup.dir.
            let elsewhere = BackupError::Other(failed(libc::ENOSPC));
            assert_eq!(answer(elsewhere).await.0, StatusCode::INTERNAL_SERVER_ERROR);
        })
    }

    // Invalid uploads are rejected and leave nothing behind (the file is
    // discarded).
    #[test]
    fn test_upload_invalid_archive_rejected_and_discarded() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/backups/upload")
                .body(Body::from("not a valid backup file\n"))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(String::from_utf8_lossy(&body).contains("invalid backup file"));

            let backup_dir = dir.path().join("backups");
            let leftovers: Vec<_> = std::fs::read_dir(&backup_dir).unwrap().collect();
            assert!(leftovers.is_empty(), "an invalid upload must not leave any file behind");
        })
    }

    // Uploads have no body-limit problem: a body past axum's usual
    // 2 MB `Bytes`/`Json` default must
    // still reach the handler (and get a normal 400, not a framework-level
    // rejection) -- proves `body: Body` (raw, streamed) really does bypass
    // that default rather than just being documented to.
    #[test]
    fn test_upload_accepts_body_larger_than_default_2mb_limit() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), false).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let oversized = vec![b'x'; 3 * 1024 * 1024]; // 3 MiB > axum's 2 MiB Bytes/Json default
            let req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/backups/upload")
                .body(Body::from(oversized))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            // Not 413/other framework rejection -- the handler ran its own
            // checksum/manifest validation and correctly called it invalid.
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(String::from_utf8_lossy(&body).contains("invalid backup file"));
        })
    }

    // A client that vanishes mid-upload drops the handler future at the body
    // stream's await -- no error arm ever runs there, so only the scratch
    // guard's Drop can discard the half-written file (regression).
    #[test]
    fn test_aborted_upload_leaves_no_scratch_file() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            let backup_dir = dir.path().join("backups");

            // One chunk, then a body that never yields again and never ends.
            let stream = futures::stream::once(async {
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"partial upload"))
            })
            .chain(futures::stream::pending());
            let req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/backups/upload")
                .body(Body::from_stream(stream))
                .unwrap();
            let task = compio::runtime::spawn(async move { app.oneshot(req).await });

            assert!(wait_for_dir_entries(&backup_dir, 1).await, "the handler never streamed into a scratch file");
            drop(task);
            assert!(wait_for_dir_entries(&backup_dir, 0).await, "an aborted upload must not leave a scratch file behind");
        })
    }

    // Typed archive failures keep their own status and message instead of
    // collapsing into the generic verification-failed 400 (regression).
    #[test]
    fn test_upload_unsupported_format_version_keeps_its_message() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), false).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let manifest = json!({
                "t": "manifest", "format_version": 99, "id": "bk_x", "created_at": now_secs(),
                "luradb_version": "test", "scope": "all", "include_auth": false,
                "kv_snapshot_ts": 0, "json_snapshot_ts": 0, "encoding": "hex", "schedule": null
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/store-api/backups/upload")
                .body(Body::from(format!("{manifest}\n")))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains("unsupported backup format version 99"), "{body}");
        })
    }

    fn refused(text: &str) -> (StatusCode, String) {
        (StatusCode::BAD_REQUEST, format!("400 Bad Request: invalid backup file: {text}"))
    }

    #[test]
    fn archive_line_read_upload_refuses_an_oversized_manifest() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            // The length counts before the format version.
            for format_version in [3, 99] {
                let path = dir.path().join("archive");
                reseal(&path, &[manifest_of_length("bk_x", format_version, 65_537)]);
                let (status, _, body) = post(&app, "/store-api/backups/upload", std::fs::read(&path).unwrap()).await;
                assert_eq!((status, body), refused(MANIFEST_TOO_LONG), "version {format_version}");
                assert!(file_names(&dir.path().join("backups")).is_empty());
            }
        })
    }

    #[test]
    fn archive_line_read_upload_refuses_a_longer_line() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            state.registry.store("default").await.unwrap().put(b"k1", b"v1").await.unwrap();
            let manager = Arc::clone(state.backup_manager.as_ref().unwrap());
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            let scope = BackupScope::KvDomain("default".to_string());
            let (id, job) = manager.start_backup(scope, false, None).await.unwrap();
            assert!(job.await.unwrap());
            let mut body = body_of(&manager.ndjson_path(&id));
            manager.delete_backup(&id).unwrap();
            body.push(kv_line_of_length(3_212_801));
            let path = dir.path().join("archive");
            reseal(&path, &body);

            let (status, _, answer) = post(&app, "/store-api/backups/upload", std::fs::read(&path).unwrap()).await;
            assert_eq!((status, answer), refused(&too_long_text(body.len(), 3_212_801, 3_212_800)));
            assert!(file_names(&dir.path().join("backups")).is_empty());
        })
    }

    #[test]
    fn archive_line_read_details_and_restore_refuse_an_oversized_manifest() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));
            reseal(&dir.path().join("backups/bk_b.ndjson"), &[manifest_of_length("bk_b", 3, 65_537)]);

            let details = request(&app, Method::GET, "/store-api/backups/bk_b", None, None).await;
            assert_eq!(details, refused(MANIFEST_TOO_LONG));
            let restore = request(&app, Method::POST, "/store-api/backups/bk_b/restore", Some("{}"), None).await;
            assert_eq!(restore, refused(MANIFEST_TOO_LONG));
        })
    }

    // Happy-path wiring proof: restore with into_domain remap -> status
    // polling reaches "complete" with the expected counts.
    #[test]
    fn test_restore_roundtrip_with_remap() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), false).await;
            state.control.create_domain("shop", Default::default()).await.unwrap();
            let store = state.registry.store("shop").await.unwrap();
            store.put(b"order:1", b"hello").await.unwrap();
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) = request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"kv:shop"}"#), None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].as_str().unwrap().to_string();
            wait_for_backup_completion(&app, &id).await;

            let (status, body) = request(
                &app,
                Method::POST,
                &format!("/store-api/backups/{id}/restore"),
                Some(r#"{"mode":"fail_if_exists","into_domain":"shop-restored"}"#),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let restore_id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["restore_id"]
                .as_str()
                .unwrap()
                .to_string();

            let status_value = wait_for_restore_completion(&app, &restore_id).await;
            assert_eq!(status_value["state"], json!("complete"), "{status_value}");
            assert_eq!(status_value["backup_id"], json!(id));
            assert_eq!(status_value["imported"], json!(1));
        })
    }

    // Synchronous restore pre-checks: all three must
    // be rejected before any job/slot is ever touched.
    #[test]
    fn test_restore_synchronous_prechecks() {
        crate::core::engine_runtime::block_on(async {
            let (state, dir) = make_state(Some(enabled_backup_config()), false).await;
            let backup_dir = dir.path().join("backups");
            write_fake_backup(&backup_dir, "bk_multi", "all", now_secs(), None, true);
            write_fake_backup(&backup_dir, "bk_incomplete", "kv:shop", now_secs(), None, false);
            write_fake_backup_bad_version(&backup_dir, "bk_badversion");
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let (status, body) = request(
                &app,
                Method::POST,
                "/store-api/backups/bk_multi/restore",
                Some(r#"{"mode":"fail_if_exists","into_domain":"x"}"#),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains("requires a backup with exactly one domain"), "{body}");

            let (status, body) = request(
                &app,
                Method::POST,
                "/store-api/backups/bk_incomplete/restore",
                Some(r#"{"mode":"fail_if_exists"}"#),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains("invalid backup file"), "{body}");

            let (status, body) = request(
                &app,
                Method::POST,
                "/store-api/backups/bk_badversion/restore",
                Some(r#"{"mode":"fail_if_exists"}"#),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains("unsupported backup format version"), "{body}");
        })
    }

    // A relational scope on a server without the relational engine answers
    // 503 and starts no job; a relational scope without a domain name is 400.
    #[test]
    fn test_relational_scope_without_the_engine_is_503() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(Some(enabled_backup_config()), false).await;
            let manager = Arc::clone(state.backup_manager.as_ref().unwrap());
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            for scope in ["rel", "rel:shop"] {
                let body = format!(r#"{{"scope":"{scope}"}}"#);
                let (status, resp) = request(&app, Method::POST, "/store-api/backups", Some(&body), None).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{scope}: {resp}");
                assert!(resp.contains("relational engine, which is disabled"), "{scope}: {resp}");
            }
            assert!(manager.running_job().is_none());

            let (status, resp) =
                request(&app, Method::POST, "/store-api/backups", Some(r#"{"scope":"rel:"}"#), None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
        })
    }

    /// Polls `GET /backups/{id}` until it is no longer "running" (bounded,
    /// direction-stable, not a tight timing window).
    async fn wait_for_backup_completion(app: &Router, id: &str) -> serde_json::Value {
        for _ in 0..200 {
            let (status, body) = request(app, Method::GET, &format!("/store-api/backups/{id}"), None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            if value["state"] != json!("running") {
                return value;
            }
            compio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("backup '{id}' did not finish within the poll budget");
    }

    async fn wait_for_restore_completion(app: &Router, restore_id: &str) -> serde_json::Value {
        for _ in 0..200 {
            let (status, body) =
                request(app, Method::GET, &format!("/store-api/restores/{restore_id}"), None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            if value["state"] != json!("running") {
                return value;
            }
            compio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("restore '{restore_id}' did not finish within the poll budget");
    }

    /// Bounded poll for exactly `count` entries in `dir` -- an upload scratch
    /// file appears and vanishes on the handler task's schedule, not the
    /// test's.
    async fn wait_for_dir_entries(dir: &std::path::Path, count: usize) -> bool {
        for _ in 0..100 {
            if std::fs::read_dir(dir).unwrap().count() == count {
                return true;
            }
            compio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    /// Writes a minimal, well-formed-enough (but NOT checksum-verified)
    /// NDJSON backup file directly -- mirrors `backup::mod::manager_tests`'
    /// helper of the same shape; duplicated since that one is private to its
    /// module. Fine for testing the synchronous pre-checks, which never read
    /// past the manifest/cheap-completeness peek.
    fn write_fake_backup(dir: &std::path::Path, id: &str, scope: &str, created_at: u64, schedule: Option<&str>, complete: bool) {
        let manifest = writer::ManifestLine {
            t: "manifest".to_string(),
            format_version: writer::FORMAT_VERSION,
            id: id.to_string(),
            created_at,
            luradb_version: "test".to_string(),
            scope: scope.to_string(),
            include_auth: false,
            kv_snapshot_ts: 0,
            json_snapshot_ts: 0,
            rel_snapshot_ts: 0,
            encoding: "hex".to_string(),
            schedule: schedule.map(|s| s.to_string()),
            shards: 1,
            lsn_cut: writer::LsnCut::default(),
        };
        let mut content = serde_json::to_string(&manifest).unwrap();
        content.push('\n');
        if complete {
            let checksum = writer::ChecksumLine {
                t: "checksum".to_string(),
                sha256: "deadbeef".to_string(),
                lines: 1,
                longest_line: 0,
            };
            content.push_str(&serde_json::to_string(&checksum).unwrap());
            content.push('\n');
        }
        std::fs::write(dir.join(format!("{id}.ndjson")), content).unwrap();
    }

    fn write_fake_backup_bad_version(dir: &std::path::Path, id: &str) {
        let manifest = json!({
            "t": "manifest", "format_version": 99, "id": id, "created_at": now_secs(),
            "luradb_version": "test", "scope": "all", "include_auth": false,
            "kv_snapshot_ts": 0, "json_snapshot_ts": 0, "encoding": "hex", "schedule": null
        });
        let mut content = manifest.to_string();
        content.push('\n');
        let checksum = json!({"t": "checksum", "sha256": "deadbeef", "lines": 1});
        content.push_str(&checksum.to_string());
        content.push('\n');
        std::fs::write(dir.join(format!("{id}.ndjson")), content).unwrap();
    }
}
