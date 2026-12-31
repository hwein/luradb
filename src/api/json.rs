//! JSON-store REST handlers: documents, indexes, search,
//! bulk load/export, re-indexing.

use crate::api::{middleware::ApiError, AppState, CountResponse};
use crate::engines::json::bulk::{document_to_ndjson_line, document_to_value};
use crate::engines::json::query::DEFAULT_LIMIT;
use crate::engines::json::{
    etag_value, ExpectedVersion, FilterCondition, IndexDefinition, IndexFieldType, JsonEngine,
    JsonStoreError, ListOptions, Precondition, SearchQuery,
};
use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use utoipa::ToSchema;

impl From<JsonStoreError> for ApiError {
    fn from(e: JsonStoreError) -> Self {
        if let Some(blocked) = match &e {
            JsonStoreError::StorageError(cause) => crate::control::resources::WriteBlocked::in_chain(cause),
            _ => None,
        } {
            return blocked.into();
        }
        // A failed precondition carries the current ETag, if the document exists.
        let current_etag = match &e {
            JsonStoreError::VersionConflict { actual, .. } => actual.clone(),
            JsonStoreError::DocumentAlreadyExists { etag, .. } => Some(etag.clone()),
            _ => None,
        };
        let status = match &e {
            JsonStoreError::DocumentNotFound { .. } => StatusCode::NOT_FOUND,
            JsonStoreError::DocumentAlreadyExists { .. } => StatusCode::PRECONDITION_FAILED,
            JsonStoreError::DomainNotFound(_) => StatusCode::NOT_FOUND,
            JsonStoreError::DomainDeleting(_) => StatusCode::GONE,
            JsonStoreError::DomainAlreadyExists(_) => StatusCode::CONFLICT,
            JsonStoreError::InvalidKey(_) => StatusCode::BAD_REQUEST,
            JsonStoreError::ReservedField { .. } | JsonStoreError::TooDeeplyNested { .. } => StatusCode::BAD_REQUEST,
            JsonStoreError::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            JsonStoreError::IndexAlreadyExists { .. } => StatusCode::CONFLICT,
            // Deleting a missing index is a 404; the search handler
            // pre-translates unindexed filter fields to 400 itself.
            JsonStoreError::IndexNotFound { .. } => StatusCode::NOT_FOUND,
            JsonStoreError::InvalidIndexField(_) => StatusCode::BAD_REQUEST,
            JsonStoreError::InvalidFilter(_) => StatusCode::BAD_REQUEST,
            JsonStoreError::ReindexInProgress { .. } => StatusCode::CONFLICT,
            JsonStoreError::VersionConflict { .. } => StatusCode::PRECONDITION_FAILED,
            JsonStoreError::PreconditionRequired { .. } => StatusCode::PRECONDITION_REQUIRED,
            JsonStoreError::ShuttingDown => StatusCode::SERVICE_UNAVAILABLE,
            JsonStoreError::SerializationError(_) => StatusCode::UNPROCESSABLE_ENTITY,
            JsonStoreError::IndexEntryTooLong { .. } | JsonStoreError::StorageError(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        let err = ApiError::new(status, e.to_string());
        match current_etag {
            Some(etag) => err.with_header(header::ETAG, format!("\"{etag}\"").parse().expect("ETag is a valid header value")),
            None => err,
        }
    }
}

/// Resolves the JSON engine or fails with 503 when `json.enabled = false`.
pub(crate) fn json_engine(state: &AppState) -> Result<&Arc<JsonEngine>, ApiError> {
    state.json_engine.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "503 Service Unavailable: JSON engine is disabled (json.enabled = false)",
        )
    })
}

/// A document as returned by the store: `_key`/`_version` metadata merged
/// into the user's fields.
#[derive(Serialize, ToSchema)]
pub struct DocumentResponse {
    /// Document key.
    #[serde(rename = "_key")]
    pub key: String,
    /// Write counter: 1 on create, incremented on every write.
    #[serde(rename = "_version")]
    pub version: u64,
    /// The document's own fields. A document whose content is not a JSON
    /// object appears as a single `_content` field holding that value.
    #[serde(flatten)]
    #[schema(additional_properties)]
    pub fields: HashMap<String, Value>,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateIndexRequest {
    /// JSON field path, dot notation for nested fields (e.g. "address.city").
    pub field: String,
    /// Value type: "string" | "number" | "boolean".
    #[serde(rename = "type")]
    pub field_type: String,
}

#[derive(Serialize, ToSchema)]
pub struct IndexResponse {
    pub field: String,
    #[serde(rename = "type")]
    pub field_type: String,
    pub created_at: u64,
}

impl From<IndexDefinition> for IndexResponse {
    fn from(d: IndexDefinition) -> Self {
        let field_type = match d.field_type {
            IndexFieldType::String => "string",
            IndexFieldType::Number => "number",
            IndexFieldType::Boolean => "boolean",
        };
        IndexResponse { field: d.field, field_type: field_type.to_string(), created_at: d.created_at }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct SearchRequest {
    /// Field → value (Eq) or `{"$gt": …}` / `$gte` / `$lt` / `$lte` / `$eq`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub filter: serde_json::Map<String, Value>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct SearchResponse {
    /// Matching documents incl. `_key`/`_version` metadata.
    #[schema(value_type = Vec<DocumentResponse>)]
    pub documents: Vec<Value>,
    pub total: u64,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Serialize, ToSchema)]
pub struct BulkErrorEntry {
    /// Document key or "line N" for parse errors.
    pub key: String,
    pub error: String,
}

#[derive(Serialize, ToSchema)]
pub struct BulkLoadResponse {
    pub imported: u64,
    pub failed: u64,
    pub errors: Vec<BulkErrorEntry>,
}

#[derive(Deserialize, ToSchema)]
pub struct ListParams {
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub keys_only: Option<bool>,
}

#[derive(Serialize, ToSchema)]
pub struct DocumentListResponse {
    /// Loaded documents incl. `_key`/`_version` (empty when keys_only).
    #[schema(value_type = Vec<DocumentResponse>)]
    pub documents: Vec<Value>,
    /// Document keys of the page; without `keys_only`, `documents` holds exactly these documents in the same order.
    pub keys: Vec<String>,
    pub total: u64,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Deserialize, ToSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct ReindexRequest {
    /// Optional: re-index only this field's index. Omit for all indexes.
    pub field: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ReindexAcceptedResponse {
    pub task_id: String,
}

/// Reads the optional `If-Match: "<etag>"` header (RFC 7232). The ETag is
/// the opaque `{generation:x}-{version}` value from a prior read.
fn parse_if_match(headers: &HeaderMap) -> Result<Option<ExpectedVersion>, ApiError> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let raw = value.to_str().map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "400 Bad Request: invalid If-Match header")
    })?;
    let trimmed = raw.trim().trim_matches('"');
    trimmed
        .split_once('-')
        .and_then(|(g, v)| {
            Some(ExpectedVersion {
                generation: u64::from_str_radix(g, 16).ok()?,
                version: v.parse().ok()?,
            })
        })
        .map(Some)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("400 Bad Request: If-Match must be an ETag from a prior read, got '{raw}'"),
            )
        })
}

/// Reads the write preconditions in evaluation order (RFC 9110 section 13.2.2):
/// `If-Match`, then `If-None-Match`, of which only the literal `*` is
/// supported (ETag lists are a deliberate non-goal).
fn parse_preconditions(headers: &HeaderMap) -> Result<Vec<Precondition>, ApiError> {
    let mut preconditions: Vec<Precondition> = parse_if_match(headers)?.map(Precondition::IfMatch).into_iter().collect();
    if let Some(value) = headers.get(header::IF_NONE_MATCH) {
        let raw = value.to_str().map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, "400 Bad Request: invalid If-None-Match header")
        })?;
        if raw.trim() != "*" {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("400 Bad Request: If-None-Match supports only the literal '*', got '{raw}'"),
            ));
        }
        preconditions.push(Precondition::MustNotExist);
    }
    Ok(preconditions)
}

#[utoipa::path(
    post,
    path = "/store-api/json/{domain}/documents",
    params(("domain" = String, Path, description = "JSON domain")),
    request_body = Object,
    responses(
        (status = 201, description = "Document created with generated UUIDv4 key", body = DocumentResponse),
        (status = 400, description = "Reserved top-level field (_key, _version, _content), or a document nested deeper than 121 levels of arrays and objects", body = String, content_type = "text/plain"),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 413, description = "The document exceeds json.lsm.max_value_size, or the request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Stores a document under a system-generated UUIDv4 key (create-only).
pub async fn create_document(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Json(content): Json<Value>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let engine = json_engine(&state)?;
    let doc = engine.create_document(&domain, content).await?;
    Ok((StatusCode::CREATED, Json(document_to_value(&doc))))
}

#[utoipa::path(
    put,
    path = "/store-api/json/{domain}/documents/{key}",
    params(
        ("domain" = String, Path, description = "JSON domain"),
        ("key" = String, Path, description = "Document key"),
        ("If-Match" = Option<String>, Header, description = "Opaque ETag from a prior read: write only if it is still the document's current version, else 412"),
        ("If-None-Match" = Option<String>, Header, description = "Only `*` is supported: create-only write, 412 if the document exists. Evaluated after If-Match"),
    ),
    request_body = Object,
    responses(
        (status = 200, description = "Document updated", body = DocumentResponse),
        (status = 201, description = "Document created", body = DocumentResponse),
        (status = 400, description = "Invalid key, reserved top-level field (_key, _version, _content), a document nested deeper than 121 levels of arrays and objects, or invalid If-Match or If-None-Match header", body = String, content_type = "text/plain"),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 412, description = "If-Match or If-None-Match does not hold (version mismatch, missing document, or document already exists); nothing was written", body = String, content_type = "text/plain",
         headers(("ETag" = String, description = "ETag of the document's current version; absent when the document does not exist"))),
        (status = 413, description = "The document exceeds json.lsm.max_value_size, or the request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 428, description = "The domain requires conditional writes and neither If-Match nor If-None-Match is set", body = String, content_type = "text/plain",
         headers(("Cache-Control" = String, description = "no-store"))),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Upserts a document. With an `If-Match: "<etag>"` header the write is a
/// conditional update; with `If-None-Match: *` it is create-only. Both may
/// be combined and are evaluated in that order; a failed precondition
/// answers 412 with the current `ETag`.
pub async fn put_document(
    State(state): State<AppState>,
    Path((domain, key)): Path<(String, String)>,
    headers: HeaderMap,
    Json(content): Json<Value>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let engine = json_engine(&state)?;
    let preconditions = parse_preconditions(&headers)?;
    let doc = engine
        .put_document_with_version(&domain, &key, content, &preconditions)
        .await?;
    let status = if doc.version == 1 { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(document_to_value(&doc))))
}

#[utoipa::path(
    get,
    path = "/store-api/json/{domain}/documents/{key}",
    params(
        ("domain" = String, Path, description = "JSON domain"),
        ("key" = String, Path, description = "Document key"),
    ),
    responses(
        (status = 200, description = "Document content with _key/_version metadata", body = DocumentResponse,
         headers(("ETag" = String, description = "Opaque version tag for If-Match / If-None-Match"))),
        (status = 404, description = "Document or domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Reads a document; `_key`/`_version` are top-level fields and an opaque
/// `ETag` is exposed for use with `If-Match`.
pub async fn get_document(
    State(state): State<AppState>,
    Path((domain, key)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let engine = json_engine(&state)?;
    let doc = engine.get_document(&domain, &key).await?.ok_or_else(|| {
        JsonStoreError::DocumentNotFound { domain: domain.clone(), key: key.clone() }
    })?;
    let etag = format!("\"{}\"", etag_value(doc.generation, doc.version));
    Ok(([(header::ETAG, etag)], Json(document_to_value(&doc))).into_response())
}

#[utoipa::path(
    delete,
    path = "/store-api/json/{domain}/documents/{key}",
    params(
        ("domain" = String, Path, description = "JSON domain"),
        ("key" = String, Path, description = "Document key"),
        ("If-Match" = Option<String>, Header, description = "Opaque ETag from a prior read: delete only if it is still the document's current version, else 412"),
        ("If-None-Match" = Option<String>, Header, description = "Only `*` is supported: 412 if the document exists. Evaluated after If-Match"),
    ),
    responses(
        (status = 204, description = "Document deleted"),
        (status = 400, description = "Invalid key, or invalid If-Match or If-None-Match header", body = String, content_type = "text/plain"),
        (status = 404, description = "Document or domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 412, description = "If-Match or If-None-Match does not hold (version mismatch, missing document, or document exists); nothing was deleted", body = String, content_type = "text/plain",
         headers(("ETag" = String, description = "ETag of the document's current version; absent when the document does not exist"))),
        (status = 428, description = "The domain requires conditional writes and neither If-Match nor If-None-Match is set", body = String, content_type = "text/plain",
         headers(("Cache-Control" = String, description = "no-store"))),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Deletes a document and its index entries. Supports conditional delete via
/// `If-Match: "<etag>"`; a failed precondition answers 412 with the current
/// `ETag`.
pub async fn delete_document(
    State(state): State<AppState>,
    Path((domain, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let engine = json_engine(&state)?;
    let preconditions = parse_preconditions(&headers)?;
    if engine
        .delete_document_with_version(&domain, &key, &preconditions)
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(JsonStoreError::DocumentNotFound { domain, key }.into())
    }
}

#[utoipa::path(
    get,
    path = "/store-api/json/{domain}/documents",
    params(
        ("domain" = String, Path, description = "JSON domain"),
        ("limit" = Option<u32>, Query, description = "Page size (default 50, max 1000)"),
        ("offset" = Option<u32>, Query, description = "Documents to skip"),
        ("keys_only" = Option<bool>, Query, description = "Return only keys, no content"),
    ),
    responses(
        (status = 200, description = "Paginated document list", body = DocumentListResponse),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Lists documents of a domain without filters (natural key order).
/// `keys`, `documents` and `total` come from one state of the domain, taken when the request starts.
pub async fn list_documents(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Query(params): Query<ListParams>,
) -> Result<Json<DocumentListResponse>, ApiError> {
    let engine = json_engine(&state)?;
    let options = ListOptions {
        limit: params.limit.unwrap_or(DEFAULT_LIMIT),
        offset: params.offset.unwrap_or(0),
        keys_only: params.keys_only.unwrap_or(false),
    };
    let result = engine.list_documents(&domain, options).await?;
    Ok(Json(DocumentListResponse {
        documents: result.documents.iter().map(document_to_value).collect(),
        keys: result.keys,
        total: result.total,
        offset: result.offset,
        limit: result.limit,
    }))
}

#[utoipa::path(
    get,
    path = "/store-api/json/{domain}/count",
    params(("domain" = String, Path, description = "JSON domain")),
    responses(
        (status = 200, description = "Document count", body = CountResponse),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Counts all documents of a domain (key scan only).
pub async fn count_documents(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Result<Json<CountResponse>, ApiError> {
    let engine = json_engine(&state)?;
    let count = engine.count_documents(&domain).await?;
    Ok(Json(CountResponse { count }))
}

#[utoipa::path(
    post,
    path = "/store-api/json/{domain}/indexes",
    params(("domain" = String, Path, description = "JSON domain")),
    request_body = CreateIndexRequest,
    responses(
        (status = 201, description = "Index definition created", body = IndexResponse),
        (status = 400, description = "Invalid field or type", body = String, content_type = "text/plain"),
        (status = 409, description = "Index already exists", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 413, description = "The request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Indexes"
)]
/// Creates an index definition. Existing documents are NOT back-indexed —
/// trigger a re-index for that.
/// A string value over 256 bytes is indexed by its first 256 bytes and a SHA-256 digest;
/// filters compare the whole value.
/// Entries left by an earlier index on the same field are removed first;
/// every write that ends after the response maintains the new index.
pub async fn create_index(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Json(body): Json<CreateIndexRequest>,
) -> Result<(StatusCode, Json<IndexResponse>), ApiError> {
    let engine = json_engine(&state)?;
    let field_type = match body.field_type.as_str() {
        "string" => IndexFieldType::String,
        "number" => IndexFieldType::Number,
        "boolean" => IndexFieldType::Boolean,
        other => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("400 Bad Request: unknown index type '{other}' (string|number|boolean)"),
            ))
        }
    };
    let def = engine.create_index(&domain, &body.field, field_type).await?;
    Ok((StatusCode::CREATED, Json(def.into())))
}

#[utoipa::path(
    get,
    path = "/store-api/json/{domain}/indexes",
    params(("domain" = String, Path, description = "JSON domain")),
    responses(
        (status = 200, description = "Index definitions of the domain", body = Vec<IndexResponse>),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Indexes"
)]
/// Lists all index definitions of a domain.
pub async fn list_indexes(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Result<Json<Vec<IndexResponse>>, ApiError> {
    let engine = json_engine(&state)?;
    let defs = engine.get_indexes(&domain)?;
    Ok(Json(defs.into_iter().map(Into::into).collect()))
}

#[utoipa::path(
    delete,
    path = "/store-api/json/{domain}/indexes/{field}",
    params(
        ("domain" = String, Path, description = "JSON domain"),
        ("field" = String, Path, description = "Indexed field path"),
    ),
    responses(
        (status = 204, description = "Index definition removed"),
        (status = 404, description = "Index or domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Indexes"
)]
/// Removes an index definition and all its entries, also those of writes
/// and re-index runs under way.
pub async fn delete_index(
    State(state): State<AppState>,
    Path((domain, field)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let engine = json_engine(&state)?;
    engine.delete_index(&domain, &field).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/store-api/json/{domain}/search",
    params(("domain" = String, Path, description = "JSON domain")),
    request_body = SearchRequest,
    responses(
        (status = 200, description = "Matching documents", body = SearchResponse),
        (status = 400, description = "Invalid filter or unindexed field", body = String, content_type = "text/plain"),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 413, description = "The request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Searches documents via indexed fields. Filters: `"field": value` for
/// equality or `"field": {"$gt": …}` for ranges; multiple fields are ANDed.
/// Numbers compare by their exact value, integers beyond 2^53 included.
pub async fn search_documents(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    Json(body): Json<SearchRequest>,
) -> Result<Json<SearchResponse>, ApiError> {
    let engine = json_engine(&state)?;
    let query = build_search_query(body)?;
    let result = engine.search_documents(&domain, query).await.map_err(|e| match e {
        JsonStoreError::IndexNotFound { domain, field } => ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("400 Bad Request: field '{field}' is not indexed in domain '{domain}'"),
        ),
        other => other.into(),
    })?;
    Ok(Json(SearchResponse {
        documents: result.documents.iter().map(document_to_value).collect(),
        total: result.total,
        offset: result.offset,
        limit: result.limit,
    }))
}

fn build_search_query(req: SearchRequest) -> Result<SearchQuery, ApiError> {
    let mut filters = HashMap::new();
    for (field, value) in req.filter {
        let condition = match &value {
            Value::Object(map) if map.keys().any(|k| k.starts_with('$')) => {
                if map.len() != 1 {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        format!("400 Bad Request: filter for '{field}' must contain exactly one operator"),
                    ));
                }
                let (op, operand) = map.iter().next().unwrap();
                match op.as_str() {
                    "$eq" => FilterCondition::Eq(operand.clone()),
                    "$gt" => FilterCondition::Gt(operand.clone()),
                    "$gte" => FilterCondition::Gte(operand.clone()),
                    "$lt" => FilterCondition::Lt(operand.clone()),
                    "$lte" => FilterCondition::Lte(operand.clone()),
                    other => {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            format!("400 Bad Request: unknown filter operator '{other}'"),
                        ))
                    }
                }
            }
            _ => FilterCondition::Eq(value.clone()),
        };
        filters.insert(field, condition);
    }
    Ok(SearchQuery {
        filters,
        limit: req.limit.unwrap_or(DEFAULT_LIMIT),
        offset: req.offset.unwrap_or(0),
    })
}

#[utoipa::path(
    post,
    path = "/store-api/json/{domain}/bulk",
    params(("domain" = String, Path, description = "JSON domain")),
    request_body(content = String, description = "NDJSON — one document per line, optional _key field"),
    responses(
        (status = 200, description = "Import summary", body = BulkLoadResponse),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 413, description = "The request body exceeds json.bulk_body_limit_bytes, or 2 MiB while the JSON engine is disabled", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Imports documents from an NDJSON body in one atomic write:
/// the documents of a request are stored all together or not at all, never in part.
/// Lines that fail validation are skipped and reported in errors;
/// they do not fail the request.
/// A document nested deeper than 121 levels of arrays and objects fails validation.
/// Bulk writes take no preconditions and are not subject to `require_conditional_writes`.
pub async fn bulk_load(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    body: String,
) -> Result<Json<BulkLoadResponse>, ApiError> {
    let engine = json_engine(&state)?;
    let result = engine.bulk_load_ndjson(&domain, body).await?;
    Ok(Json(BulkLoadResponse {
        imported: result.imported,
        failed: result.failed,
        errors: result
            .errors
            .into_iter()
            .map(|(key, error)| BulkErrorEntry { key, error })
            .collect(),
    }))
}

#[utoipa::path(
    get,
    path = "/store-api/json/{domain}/export",
    params(("domain" = String, Path, description = "JSON domain")),
    responses(
        (status = 200, description = "NDJSON stream of all documents", content_type = "application/x-ndjson"),
        (status = 404, description = "Domain not found", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Document Store"
)]
/// Streams all documents of a domain as NDJSON without full buffering. A
/// legacy document that still carries a top-level
/// `_key`/`_version`/`_content` field exports lossy, same as before — no
/// migration reshapes existing data.
/// The stream holds the documents as they were when the export started; later writes do not show.
/// While the stream is open, the server keeps every version overwritten or deleted since then in the JSON domains of the same data shard, so disk usage grows with the writes until the download ends.
pub async fn export_documents(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Result<Response, ApiError> {
    let engine = json_engine(&state)?;
    let stream = engine.bulk_export(&domain).await?;
    let body_stream = stream.map(|doc| {
        let mut line = document_to_ndjson_line(&doc);
        line.push('\n');
        Ok::<_, std::convert::Infallible>(Bytes::from(line))
    });
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .body(Body::from_stream(body_stream))
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(response)
}

#[utoipa::path(
    post,
    path = "/store-api/json/{domain}/reindex",
    params(("domain" = String, Path, description = "JSON domain")),
    request_body(content = ReindexRequest, description = "Optional field restriction"),
    responses(
        (status = 202, description = "Re-index started", body = ReindexAcceptedResponse),
        (status = 400, description = "Malformed request body, a key other than field, or a body that is not a JSON object", body = String, content_type = "text/plain"),
        (status = 404, description = "Domain not found, or no index on the given field", body = String, content_type = "text/plain"),
        (status = 409, description = "Re-index already running for this domain", body = String, content_type = "text/plain"),
        (status = 410, description = "Domain is being deleted", body = String, content_type = "text/plain"),
        (status = 413, description = "The request body exceeds the fixed limit of 2 MiB", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Indexes"
)]
/// Starts a background re-index of the domain (all indexes, or one field).
/// It adds missing index entries and removes entries that match no document.
/// It covers the indexes that exist when it starts; an index created meanwhile needs another re-index.
pub async fn trigger_reindex(
    State(state): State<AppState>,
    Path(domain): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<ReindexAcceptedResponse>), ApiError> {
    let engine = json_engine(&state)?;
    // Option<Json<T>> yields None when Content-Type is missing, silently re-indexing everything, so the body is parsed by hand.
    let invalid = |reason: &dyn std::fmt::Display| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("400 Bad Request: invalid re-index body: {reason}"),
        )
    };
    let request: ReindexRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ReindexRequest::default()
    } else {
        // A derived struct deserializer also accepts a one-element array as its field list.
        if body.trim_ascii_start().first() != Some(&b'{') {
            return Err(invalid(&"expected a JSON object"));
        }
        serde_json::from_slice(&body).map_err(|e| invalid(&e))?
    };
    let result = match request.field {
        Some(field) => engine.reindex_index(&domain, &field)?,
        None => engine.reindex_domain(&domain)?,
    };
    Ok((
        StatusCode::ACCEPTED,
        Json(ReindexAcceptedResponse { task_id: result.task_id }),
    ))
}

#[utoipa::path(
    get,
    path = "/store-api/json/{domain}/reindex/{task_id}",
    params(
        ("domain" = String, Path, description = "JSON domain"),
        ("task_id" = String, Path, description = "Re-index task id"),
    ),
    responses(
        (status = 200, description = "Current re-index status: `state` is `running` (`processed`, `total_estimated`), `completed` (`processed`, `skipped`, `duration_secs`) or `failed` (`error`, `processed`); `skipped` counts the documents that could not be read or indexed"),
        (status = 404, description = "Unknown task id for this domain. The status of a finished task is kept until 20 newer ones of the domain have finished, until the domain's JSON data is deleted or replaced by a restore, or until the server restarts", body = String, content_type = "text/plain"),
        (status = 503, description = "JSON engine disabled", body = String, content_type = "text/plain"),
    ),
    tag = "JSON Indexes"
)]
/// Returns the status of a re-index task. Tasks are domain-scoped: a task id
/// of another domain answers 404 (tenant isolation).
pub async fn reindex_status(
    State(state): State<AppState>,
    Path((domain, task_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let engine = json_engine(&state)?;
    let status = engine.get_reindex_status(&domain, &task_id).ok_or_else(|| {
        ApiError::new(StatusCode::NOT_FOUND, format!("404 Not Found: unknown re-index task '{task_id}'"))
    })?;
    let value = serde_json::to_value(&status)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::JsonStoreConfig;
    use crate::core::wal::WriteAheadLog;
    use crate::engines::lsm::domain::{DomainConfig, DomainRegistry};
    use crate::engines::lsm::engine::LsmStorageEngine;
    use crate::storage::{file_manager::FileManager, manifest::ManifestManager, vlog::VLog};
    use axum::body::to_bytes;
    use axum::http::{Method, Request};
    use serde_json::json;
    use tower::util::ServiceExt;

    async fn make_state(
        json_enabled: bool,
        auth_enabled: bool,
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
        let json_engine = if json_enabled {
            let config = JsonStoreConfig {
                wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
                sstable_dir: dir.path().join("json_sst").to_string_lossy().into_owned(),
                ..JsonStoreConfig::default()
            };
            Some(JsonEngine::bootstrap(&config, Arc::clone(&metrics)).await.unwrap())
        } else {
            None
        };
        let registry = Arc::new(
            DomainRegistry::recover(engine, DomainConfig::default(), Arc::clone(&metrics))
                .await
                .unwrap(),
        );
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(256, 1024));
        let (control, auth_cache) =
            crate::control::testing::start(dir.path(), Arc::clone(&registry), json_engine.clone(), None, bus).await;
        let state = AppState {
            registry,
            auth_cache,
            auth_enabled,
            metrics,
            json_engine,
            rel_engine: None,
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

    async fn make_app(json_enabled: bool) -> (axum::Router, tempfile::TempDir) {
        let (state, dir) = make_state(json_enabled, false).await;
        (crate::api::router_inline(state, Arc::new(vec![])), dir)
    }

    async fn request(
        app: &axum::Router,
        method: Method,
        uri: &str,
        body: Option<&str>,
    ) -> (StatusCode, String) {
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

    // 1. POST document → 201 with generated _key, GET roundtrip.
    #[test]
    fn test_post_document_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let (status, body) = request(
                &app, Method::POST, "/store-api/json/default/documents",
                Some(r#"{"city": "Essen"}"#),
            ).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let created: Value = serde_json::from_str(&body).unwrap();
            let key = created["_key"].as_str().unwrap();
            assert_eq!(key.len(), 36);
            assert_eq!(created["_version"], json!(1));

            let (status, body) = request(
                &app, Method::GET, &format!("/store-api/json/default/documents/{key}"), None,
            ).await;
            assert_eq!(status, StatusCode::OK);
            let fetched: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(fetched["city"], json!("Essen"));
        })
    }

    // 2. PUT → 201 on create, 200 on update, version increments.
    #[test]
    fn test_put_document_upsert() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/k1";
            let (status, _) = request(&app, Method::PUT, uri, Some(r#"{"n": 1}"#)).await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, body) = request(&app, Method::PUT, uri, Some(r#"{"n": 2}"#)).await;
            assert_eq!(status, StatusCode::OK);
            let doc: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(doc["_version"], json!(2));
        })
    }

    // 3. DELETE → 204, then GET/DELETE → 404.
    #[test]
    fn test_delete_document() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/gone";
            request(&app, Method::PUT, uri, Some("{}")).await;
            let (status, _) = request(&app, Method::DELETE, uri, None).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let (status, _) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _) = request(&app, Method::DELETE, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        })
    }

    // 4. Index create → 201, duplicate → 409, bad type → 400.
    #[test]
    fn test_index_endpoints() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/indexes";
            let body = r#"{"field": "city", "type": "string"}"#;
            let (status, _) = request(&app, Method::POST, uri, Some(body)).await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, _) = request(&app, Method::POST, uri, Some(body)).await;
            assert_eq!(status, StatusCode::CONFLICT);
            let (status, _) = request(&app, Method::POST, uri, Some(r#"{"field": "x", "type": "uuid"}"#)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK);
            let list: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(list.as_array().unwrap().len(), 1);
            let (status, _) = request(&app, Method::DELETE, "/store-api/json/default/indexes/city", None).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let (status, _) = request(&app, Method::DELETE, "/store-api/json/default/indexes/city", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        })
    }

    // 5. Search over an indexed field; unindexed filter → 400.
    #[test]
    fn test_search_endpoint() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            request(&app, Method::POST, "/store-api/json/default/indexes",
                Some(r#"{"field": "city", "type": "string"}"#)).await;
            request(&app, Method::PUT, "/store-api/json/default/documents/a",
                Some(r#"{"city": "Essen"}"#)).await;
            request(&app, Method::PUT, "/store-api/json/default/documents/b",
                Some(r#"{"city": "Berlin"}"#)).await;
            let (status, body) = request(&app, Method::POST, "/store-api/json/default/search",
                Some(r#"{"filter": {"city": "Essen"}}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let result: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(result["total"], json!(1));
            assert_eq!(result["documents"][0]["_key"], json!("a"));
            let (status, _) = request(&app, Method::POST, "/store-api/json/default/search",
                Some(r#"{"filter": {"nope": 1}}"#)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        })
    }

    // 6. Bulk load returns the import summary.
    #[test]
    fn test_bulk_endpoint() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let ndjson = "{\"_key\": \"b1\", \"n\": 1}\n{\"_key\": \"b2\", \"n\": 2}\nnot-json\n";
            let (status, body) = request(&app, Method::POST, "/store-api/json/default/bulk", Some(ndjson)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let result: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(result["imported"], json!(2));
            assert_eq!(result["failed"], json!(1));
        })
    }

    // 7. Export streams NDJSON.
    #[test]
    fn test_export_endpoint() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            request(&app, Method::PUT, "/store-api/json/default/documents/e1", Some(r#"{"n": 1}"#)).await;
            request(&app, Method::PUT, "/store-api/json/default/documents/e2", Some(r#"{"n": 2}"#)).await;
            let req = Request::builder()
                .method(Method::GET)
                .uri("/store-api/json/default/export")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/x-ndjson"
            );
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert_eq!(text.lines().count(), 2);
            assert!(text.lines().all(|l| serde_json::from_str::<Value>(l).is_ok()));
        })
    }

    // 8. Re-index: 202 with task id, status reaches completed.
    #[test]
    fn test_reindex_endpoint() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            request(&app, Method::PUT, "/store-api/json/default/documents/r1", Some(r#"{"city": "Essen"}"#)).await;
            request(&app, Method::POST, "/store-api/json/default/indexes",
                Some(r#"{"field": "city", "type": "string"}"#)).await;
            let (status, body) = request(&app, Method::POST, "/store-api/json/default/reindex", None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let accepted: Value = serde_json::from_str(&body).unwrap();
            let task_id = accepted["task_id"].as_str().unwrap().to_string();

            let uri = format!("/store-api/json/default/reindex/{task_id}");
            for _ in 0..200 {
                let (status, body) = request(&app, Method::GET, &uri, None).await;
                assert_eq!(status, StatusCode::OK);
                let s: Value = serde_json::from_str(&body).unwrap();
                if s["state"] == json!("completed") {
                    return;
                }
                compio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            panic!("re-index did not complete");
        })
    }

    // 8b. Malformed re-index bodies → 400 instead of silently starting a
    //     full re-index; whitespace-only bodies still mean "all indexes".
    #[test]
    fn test_reindex_invalid_body_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/reindex";
            let (status, body) = request(&app, Method::POST, uri, Some(r#"{"field": 123}"#)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let (status, body) = request(&app, Method::POST, uri, Some("not-json")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let (status, body) = request(&app, Method::POST, uri, Some(" \n\t")).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        })
    }

    // The re-index route keeps the framework's 2 MiB body cap, so its body is bounded before it is parsed.
    #[test]
    fn test_reindex_body_over_default_limit_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/reindex";
            let limit = 2 * 1024 * 1024;
            let (status, body) =
                request(&app, Method::POST, uri, Some(&" ".repeat(limit + 1))).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
            let (status, body) = request(&app, Method::POST, uri, Some(&" ".repeat(limit))).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        })
    }

    async fn reindex_and_wait(app: &axum::Router, body: Option<&str>) {
        let uri = "/store-api/json/default/reindex";
        let (status, text) = request(app, Method::POST, uri, body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body:?}: {text}");
        let task_id = serde_json::from_str::<Value>(&text).unwrap()["task_id"]
            .as_str().unwrap().to_string();
        for _ in 0..200 {
            let (_, text) = request(app, Method::GET, &format!("{uri}/{task_id}"), None).await;
            if serde_json::from_str::<Value>(&text).unwrap()["state"] == json!("completed") {
                return;
            }
            compio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("re-index did not complete for {body:?}");
    }

    // A missing body, `{}`, a null field and an indexed field name are
    // accepted; a field without an index answers 404.
    #[test]
    fn test_reindex_accepted_bodies() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            request(&app, Method::PUT, "/store-api/json/default/documents/r1", Some(r#"{"city": "Essen"}"#)).await;
            request(&app, Method::POST, "/store-api/json/default/indexes",
                Some(r#"{"field": "city", "type": "string"}"#)).await;
            for body in [None, Some("{}"), Some(r#"{"field": null}"#), Some(r#"{"field": "city"}"#)] {
                reindex_and_wait(&app, body).await;
            }
            let (status, body) = request(
                &app, Method::POST, "/store-api/json/default/reindex", Some(r#"{"field": "nope"}"#),
            ).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        })
    }

    // A key other than `field`, and any body that is not a JSON object, is
    // refused with 400.
    #[test]
    fn test_reindex_unknown_key_or_non_object_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/reindex";
            let prefix = "400 Bad Request: invalid re-index body: ";
            for (body, key) in [
                (r#"{"feild": "city"}"#, "feild"),
                (r#"{"field": "city", "extra": 1}"#, "extra"),
                (r#"{"field": "a", "field": "b"}"#, "field"),
            ] {
                let (status, text) = request(&app, Method::POST, uri, Some(body)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
                assert!(text.starts_with(prefix) && text.contains(key), "{body}: {text}");
            }
            for body in [r#"["city"]"#, "[null]", r#""city""#, "null", "1", "true", "[]"] {
                let (status, text) = request(&app, Method::POST, uri, Some(body)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
                assert_eq!(text, format!("{prefix}expected a JSON object"), "{body}");
            }
            let (status, text) = request(&app, Method::POST, uri, Some(" {}")).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{text}");
        })
    }

    // 8c. Re-index status is domain-scoped: a task id queried under another
    //     domain answers 404 (tenant isolation), under its own domain 200.
    #[test]
    fn test_reindex_status_scoped_to_domain() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            request(&app, Method::POST, "/store-api/domains", Some(r#"{"name": "other"}"#)).await;
            let (status, body) = request(&app, Method::POST, "/store-api/json/default/reindex", None).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let task_id = serde_json::from_str::<Value>(&body).unwrap()["task_id"]
                .as_str().unwrap().to_string();
            let (status, _) = request(
                &app, Method::GET, &format!("/store-api/json/other/reindex/{task_id}"), None,
            ).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _) = request(
                &app, Method::GET, &format!("/store-api/json/default/reindex/{task_id}"), None,
            ).await;
            assert_eq!(status, StatusCode::OK);
        })
    }

    // 6b. Bulk bodies beyond axum's 2 MB default pass (bulk_body_limit_bytes).
    //     Lines fail per-document validation, so no big engine writes happen —
    //     the point is that the request is not cut off with 413.
    #[test]
    fn test_bulk_body_over_default_limit_accepted() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let line = format!("{{\"pad\": \"{}\"}}\n", "x".repeat(600 * 1024));
            let body = line.repeat(5); // ~3 MB
            let (status, resp) =
                request(&app, Method::POST, "/store-api/json/default/bulk", Some(&body)).await;
            assert_eq!(status, StatusCode::OK, "{resp}");
            let result: Value = serde_json::from_str(&resp).unwrap();
            assert_eq!(result["imported"], json!(0));
            assert_eq!(result["failed"], json!(5));
        })
    }

    // 9. Disabled engine → 503 on every JSON route.
    #[test]
    fn test_disabled_engine_returns_503() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(false).await;
            let (status, body) = request(&app, Method::GET, "/store-api/json/default/documents", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(body.contains("disabled"), "{body}");
            let (status, _) = request(&app, Method::GET, "/store-api/json/default/documents/x", None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            let (status, _) = request(&app, Method::GET, "/store-api/domains/default", None).await;
            assert_eq!(status, StatusCode::OK, "the domain stays while its JSON engine is off");
        })
    }

    // 11. Listing and counting endpoints.
    #[test]
    fn test_listing_and_count_endpoints() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            for i in 0..5 {
                request(&app, Method::PUT, &format!("/store-api/json/default/documents/x{i}"),
                    Some(r#"{"a": 1}"#)).await;
            }
            let (status, body) = request(
                &app, Method::GET,
                "/store-api/json/default/documents?limit=2&offset=1", None,
            ).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let list: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(list["total"], json!(5));
            assert_eq!(list["keys"].as_array().unwrap().len(), 2);
            assert_eq!(list["documents"].as_array().unwrap().len(), 2);

            let (status, body) = request(
                &app, Method::GET,
                "/store-api/json/default/documents?keys_only=true", None,
            ).await;
            assert_eq!(status, StatusCode::OK);
            let list: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(list["keys"].as_array().unwrap().len(), 5);
            assert!(list["documents"].as_array().unwrap().is_empty());

            let (status, body) = request(
                &app, Method::GET, "/store-api/json/default/count", None,
            ).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["count"], json!(5));
        })
    }

    #[test]
    fn doc_named_count_rest_reads_writes_and_deletes_the_document() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/count";
            let line = r#"{"_key": "count", "count": 42, "n": 7}"#;
            let (status, body) = request(&app, Method::POST, "/store-api/json/default/bulk", Some(line)).await;
            assert_eq!(status, StatusCode::OK, "{body}");

            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap(),
                json!({"_key": "count", "_version": 1, "count": 42, "n": 7})
            );

            let (status, body) = request(&app, Method::PUT, uri, Some(r#"{"n": 8}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let doc: Value = serde_json::from_str(&body).unwrap();
            assert_eq!((&doc["n"], &doc["_version"]), (&json!(8), &json!(2)), "{body}");
            assert!(doc.get("count").is_none(), "{body}");

            let (status, body) = request(&app, Method::DELETE, uri, None).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert_eq!(body, "document 'count' not found in domain 'default'");

            let (status, body) = request(&app, Method::PUT, uri, Some(r#"{"n": 9}"#)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        })
    }

    #[test]
    fn doc_named_count_rest_counts_under_the_domain() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let counter = "/store-api/json/default/count";
            let doc_uri = "/store-api/json/default/documents/count";
            let count = |body: &str| serde_json::from_str::<Value>(body).unwrap();

            let (status, body) = request(&app, Method::GET, counter, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(count(&body), json!({"count": 0}));

            request(&app, Method::PUT, "/store-api/json/default/documents/a", Some("{}")).await;
            request(&app, Method::PUT, doc_uri, Some("{}")).await;
            let (_, body) = request(&app, Method::GET, counter, None).await;
            assert_eq!(count(&body), json!({"count": 2}));
            let (status, body) = request(&app, Method::GET, doc_uri, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(count(&body)["_key"], json!("count"), "{body}");

            request(&app, Method::DELETE, doc_uri, None).await;
            let (status, body) = request(&app, Method::GET, doc_uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            let (_, body) = request(&app, Method::GET, counter, None).await;
            assert_eq!(count(&body), json!({"count": 1}));

            let (status, body) = request(&app, Method::GET, "/store-api/json/ghost/count", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        })
    }

    /// GET the document and return its ETag header value (with quotes).
    async fn fetch_etag(app: &axum::Router, uri: &str) -> String {
        let req = Request::builder().method(Method::GET).uri(uri).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string()
    }

    // 12. ETag/If-Match: conditional update and delete; a stale ETag is a 412.
    #[test]
    fn test_etag_if_match_flow() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/occ";
            request(&app, Method::PUT, uri, Some(r#"{"n": 1}"#)).await;

            // ETag is the opaque "{generation:x}-{version}" value.
            let etag_v1 = fetch_etag(&app, uri).await;
            assert!(
                etag_v1.starts_with('"') && etag_v1.ends_with("-1\""),
                "unexpected ETag format: {etag_v1}"
            );
            let generation = etag_v1.trim_matches('"').split_once('-').unwrap().0.to_string();

            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-match", etag_v1.clone())
                .body(Body::from(r#"{"n": 2}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // Stale If-Match → 412 with the current ETag as header and the
            // actual ETag value in the body.
            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-match", etag_v1.clone())
                .body(Body::from(r#"{"n": 3}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
            assert_eq!(
                resp.headers().get(header::ETAG).unwrap().to_str().unwrap(),
                format!("\"{generation}-2\""),
                "412 must carry the current ETag"
            );
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains(&format!("actual \"{generation}-2\"")), "{body}");

            // Legacy bare-version If-Match values are rejected as 400.
            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-match", "\"2\"")
                .body(Body::from(r#"{"n": 3}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

            let req = Request::builder()
                .method(Method::DELETE)
                .uri(uri)
                .header("if-match", etag_v1)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

            let req = Request::builder()
                .method(Method::DELETE)
                .uri(uri)
                .header("if-match", format!("\"{generation}-2\""))
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        })
    }

    // 15. ABA guard: a stale ETag of a deleted incarnation must not match
    //     after delete + recreate of the same key.
    #[test]
    fn test_stale_etag_across_recreate_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/aba";
            request(&app, Method::PUT, uri, Some(r#"{"n": 1}"#)).await;
            let stale_etag = fetch_etag(&app, uri).await;

            let (status, _) = request(&app, Method::DELETE, uri, None).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let (status, _) = request(&app, Method::PUT, uri, Some(r#"{"n": 2}"#)).await;
            assert_eq!(status, StatusCode::CREATED, "recreate starts at version 1 again");

            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-match", stale_etag.clone())
                .body(Body::from(r#"{"n": 3}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PRECONDITION_FAILED,
                "stale ETag must not match the new incarnation"
            );

            let req = Request::builder()
                .method(Method::DELETE)
                .uri(uri)
                .header("if-match", stale_etag)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains(r#""n":2"#), "lost update must not happen: {body}");
        })
    }

    // 15b. If-Match on a document that no longer exists → 412 without an ETag
    //      (there is no current version) for PUT and DELETE; nothing is written.
    #[test]
    fn test_if_match_on_deleted_document_412_without_etag() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/vanished";
            request(&app, Method::PUT, uri, Some(r#"{"n": 1}"#)).await;
            let etag = fetch_etag(&app, uri).await;
            request(&app, Method::DELETE, uri, None).await;

            for (method, body) in [(Method::PUT, Body::from(r#"{"n": 2}"#)), (Method::DELETE, Body::empty())] {
                let req = Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("if-match", etag.as_str())
                    .body(body)
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED, "{method}");
                assert!(resp.headers().get(header::ETAG).is_none(), "{method}: a missing document has no ETag");
            }
            let (status, _) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "a failed precondition must not write");
        })
    }

    // 18. If-None-Match: * on a free key succeeds (201, fresh document).
    #[test]
    fn test_create_only_put_free_key_returns_201() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let req = Request::builder()
                .method(Method::PUT)
                .uri("/store-api/json/default/documents/fresh")
                .header("content-type", "application/json")
                .header("if-none-match", "*")
                .body(Body::from(r#"{"n": 1}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body: Value = serde_json::from_str(&String::from_utf8_lossy(&bytes)).unwrap();
            assert_eq!(body["_version"], json!(1));
        })
    }

    // 19. If-None-Match: * on an occupied key → 412 with the current ETag,
    //     document unchanged.
    #[test]
    fn test_create_only_put_occupied_key_returns_412() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/taken";
            request(&app, Method::PUT, uri, Some(r#"{"n": 1}"#)).await;
            let current = fetch_etag(&app, uri).await;

            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-none-match", "*")
                .body(Body::from(r#"{"n": 2}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
            assert_eq!(resp.headers().get(header::ETAG).unwrap().to_str().unwrap(), current);

            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains(r#""n":1"#), "document must stay unchanged: {body}");
        })
    }

    // 20. If-None-Match values other than the literal '*' are rejected — no
    //     ETag-list support, including the weak-validator form.
    #[test]
    fn test_if_none_match_non_wildcard_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/x";
            for value in ["\"abc-1\"", "W/\"*\""] {
                let req = Request::builder()
                    .method(Method::PUT)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("if-none-match", value)
                    .body(Body::from("{}"))
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "value: {value}");
            }
            let (status, _) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "a rejected precondition must not write");
        })
    }

    // 21. Both headers together: If-Match is evaluated first, then
    //     If-None-Match (RFC 9110 section 13.2.2) — on a free key the failing
    //     If-Match decides (412 without ETag, nothing created); on an existing
    //     document with a matching If-Match, the following If-None-Match: *
    //     fails (412 with ETag).
    #[test]
    fn test_if_match_evaluated_before_if_none_match() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let put_both = |uri: &str, etag: &str| {
                Request::builder()
                    .method(Method::PUT)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("if-match", etag)
                    .header("if-none-match", "*")
                    .body(Body::from("{}"))
                    .unwrap()
            };

            let free = "/store-api/json/default/documents/both";
            let resp = app.clone().oneshot(put_both(free, "\"0-1\"")).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
            assert!(resp.headers().get(header::ETAG).is_none());
            let (status, _) = request(&app, Method::GET, free, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "If-Match must stop the create");

            let taken = "/store-api/json/default/documents/both-taken";
            request(&app, Method::PUT, taken, Some(r#"{"n": 1}"#)).await;
            let current = fetch_etag(&app, taken).await;
            let resp = app.clone().oneshot(put_both(taken, &current)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
            assert_eq!(
                resp.headers().get(header::ETAG).unwrap().to_str().unwrap(),
                current,
                "If-None-Match: * must still be evaluated"
            );
        })
    }

    // 21b. A JSON domain created with require_conditional_writes answers
    //      PUT/DELETE without If-Match / If-None-Match: * with 428 (not
    //      cacheable) and takes conditional ones; reads and server-keyed
    //      POST stay unaffected.
    #[test]
    fn test_conditional_writes_domain_rejects_unconditional_writes_428() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let (status, body) = request(&app, Method::POST, "/store-api/domains",
                Some(r#"{"name": "strict", "require_conditional_writes": {"json": true}}"#)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let setting = json!({"kv": false, "json": true});
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["require_conditional_writes"], setting);
            let (_, body) = request(&app, Method::GET, "/store-api/domains/strict", None).await;
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["require_conditional_writes"], setting);

            let uri = "/store-api/json/strict/documents/d";
            for (method, body) in [(Method::PUT, Some("{}")), (Method::DELETE, None)] {
                let mut builder = Request::builder().method(method.clone()).uri(uri);
                if body.is_some() {
                    builder = builder.header("content-type", "application/json");
                }
                let resp = app.clone().oneshot(builder.body(Body::from(body.unwrap_or(""))).unwrap()).await.unwrap();
                assert_eq!(resp.status(), StatusCode::PRECONDITION_REQUIRED, "{method}");
                assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
                let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                assert!(bytes.starts_with(b"428"), "plain-text error body: {bytes:?}");
            }
            let (status, _) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "a rejected write must not write");

            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-none-match", "*")
                .body(Body::from(r#"{"n": 1}"#))
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::CREATED);
            let etag = fetch_etag(&app, uri).await;
            let req = Request::builder()
                .method(Method::DELETE)
                .uri(uri)
                .header("if-match", etag)
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::NO_CONTENT);

            let (status, body) = request(&app, Method::POST, "/store-api/json/strict/documents", Some("{}")).await;
            assert_eq!(status, StatusCode::CREATED, "server-keyed POST has no target to condition: {body}");
            let (status, _) = request(&app, Method::PUT, "/store-api/json/default/documents/d", Some("{}")).await;
            assert_eq!(status, StatusCode::CREATED, "other domains keep last-writer-wins");
        })
    }

    // 21c. A write without preconditions to such a domain still meets
    //      document validation (400) before the 428.
    #[test]
    fn test_conditional_writes_domain_400_before_428() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            request(&app, Method::POST, "/store-api/domains",
                Some(r#"{"name": "strict", "require_conditional_writes": {"json": true}}"#)).await;

            let invalid_key = "/store-api/json/strict/documents/a:b";
            let (status, body) = request(&app, Method::PUT, invalid_key, Some("{}")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "PUT invalid key: {body}");
            let (status, body) = request(&app, Method::DELETE, invalid_key, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "DELETE invalid key: {body}");
            let (status, body) =
                request(&app, Method::PUT, "/store-api/json/strict/documents/d", Some(r#"{"_key": "x"}"#)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "reserved field: {body}");
        })
    }

    // 22. Recreate after delete is a legitimate create-only write: the
    //     new ETag carries a different generation than before the delete.
    #[test]
    fn test_create_only_put_after_delete_recreate() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/reborn";
            request(&app, Method::PUT, uri, Some(r#"{"n": 1}"#)).await;
            let old_etag = fetch_etag(&app, uri).await;
            let old_generation = old_etag.trim_matches('"').split_once('-').unwrap().0.to_string();

            let (status, _) = request(&app, Method::DELETE, uri, None).await;
            assert_eq!(status, StatusCode::NO_CONTENT);

            let req = Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .header("content-type", "application/json")
                .header("if-none-match", "*")
                .body(Body::from(r#"{"n": 2}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body: Value = serde_json::from_str(&String::from_utf8_lossy(&bytes)).unwrap();
            assert_eq!(body["_version"], json!(1));

            let new_etag = fetch_etag(&app, uri).await;
            let new_generation = new_etag.trim_matches('"').split_once('-').unwrap().0.to_string();
            assert_ne!(new_generation, old_generation, "recreate must roll a fresh generation");
        })
    }

    // 13. Auth scoping: KV permissions do not grant JSON access.
    #[test]
    fn test_auth_scoping_kv_vs_json() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::{hash_api_key, AccessLevel, DomainPermission, UserRecord, UserRole};

            let (state, _dir) = make_state(true, true).await;
            let cache = Arc::clone(&state.auth_cache);
            let app = crate::api::router_inline(state, Arc::new(vec![]));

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
            // KV write permission on "default" — but NO JSON permission.
            cache
                .set_permission(DomainPermission {
                    username: "worker".to_string(),
                    domain: "default".to_string(),
                    access: AccessLevel::Write,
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

            // KV path resolves the permission (extract_domain fix): 404, not 403.
            let resp = send(Method::GET, "/store-api/kv/default/keys/nope", None, user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);

            // Same domain name in the JSON store is NOT covered by the KV permission.
            let resp = send(Method::GET, "/store-api/json/default/documents", None, user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // Read permission on the JSON namespace: search works, bulk does not.
            cache
                .set_permission(DomainPermission {
                    username: "worker".to_string(),
                    domain: "json:default".to_string(),
                    access: AccessLevel::Read,
                })
                .await
                .unwrap();
            let resp = send(Method::POST, "/store-api/json/default/search",
                Some(r#"{"filter": {}}"#), user_key).await.unwrap();
            assert_ne!(resp.status(), StatusCode::FORBIDDEN, "search must pass with read permission");
            let resp = send(Method::POST, "/store-api/json/default/bulk", Some("{}"), user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "bulk needs write permission");

            // Write permission unlocks bulk; domain management stays admin-only.
            cache
                .set_permission(DomainPermission {
                    username: "worker".to_string(),
                    domain: "json:default".to_string(),
                    access: AccessLevel::Write,
                })
                .await
                .unwrap();
            let resp = send(Method::POST, "/store-api/json/default/bulk",
                Some(r#"{"_key": "a", "n": 1}"#), user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let resp = send(Method::POST, "/store-api/domains",
                Some(r#"{"name": "own"}"#), user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // Admin has full access everywhere.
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
            let resp = send(Method::GET, "/store-api/domains", None, admin_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        })
    }

    // 16. Domain management is admin-only for write methods:
    //     a write permission on a domain must not allow purging it.
    #[test]
    fn test_auth_scoping_domain_management_admin_only() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::{hash_api_key, AccessLevel, DomainPermission, UserRecord, UserRole};

            let (state, _dir) = make_state(false, true).await;
            let cache = Arc::clone(&state.auth_cache);
            let control = Arc::clone(&state.control);
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            control.create_domain("orders", Default::default()).await.unwrap();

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
                    domain: "orders".to_string(),
                    access: AccessLevel::Write,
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

            // Reading domain metadata stays open to permission holders …
            let resp = send(Method::GET, "/store-api/domains/orders", None, user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // … but the destructive purge is admin-only despite write permission.
            let resp = send(Method::DELETE, "/store-api/domains/orders", None, user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // Creating domains stays admin-only too.
            let resp = send(Method::POST, "/store-api/domains",
                Some(r#"{"name": "own"}"#), user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // The domain must still exist (no purge was started).
            let resp = send(Method::GET, "/store-api/domains/orders", None, user_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            // Admins keep full domain-lifecycle access.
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
            let resp = send(Method::DELETE, "/store-api/domains/orders", None, admin_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::ACCEPTED);
        })
    }

    // 17. Usernames and permission domains share the domain charset:
    //     ':' in a username would make the persisted perm key ambiguous,
    //     invalid domain names would create dead permissions.
    #[test]
    fn test_auth_name_and_permission_domain_validation() {
        crate::core::engine_runtime::block_on(async {
            use crate::auth::{hash_api_key, UserRecord, UserRole};

            let (state, _dir) = make_state(false, true).await;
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

            // ':' in a username collides with the perm-key separator → 400.
            let resp = send(Method::POST, "/store-api/auth/users",
                Some(r#"{"name": "svc:json"}"#), admin_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

            // The full allowed charset is accepted.
            let resp = send(Method::POST, "/store-api/auth/users",
                Some(r#"{"name": "svc-json_1"}"#), admin_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);

            // Skipping the existence check does not skip the name rule.
            let resp = send(Method::POST, "/store-api/auth/users/svc-json_1/permissions?allow_missing=true",
                Some(r#"{"domain": "my data", "access": "read", "engine": "json"}"#),
                admin_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

            let resp = send(Method::POST, "/store-api/auth/users/svc-json_1/permissions?allow_missing=true",
                Some(r#"{"domain": "data", "access": "read", "engine": "json"}"#),
                admin_key).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        })
    }

    // 14. TrustedPeer extension (UDS UCred bypass) skips bearer auth.
    #[test]
    fn test_trusted_peer_bypasses_auth() {
        crate::core::engine_runtime::block_on(async {
            let (state, _dir) = make_state(true, true).await;
            let app = crate::api::router_inline(state, Arc::new(vec![]));

            let req = Request::builder()
                .method(Method::GET)
                .uri("/store-api/json/default/documents")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

            let mut req = Request::builder()
                .method(Method::GET)
                .uri("/store-api/json/default/documents")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(crate::auth::middleware::TrustedPeer);
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        })
    }

    // 10. A domain's JSON part follows the domain: created and deleted with
    //     it, its documents answer 410 Gone while the purge runs.
    #[test]
    fn test_json_part_follows_the_domain() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let (status, _) = request(&app, Method::POST, "/store-api/domains",
                Some(r#"{"name": "api-dom"}"#)).await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, _) = request(&app, Method::PUT, "/store-api/json/api-dom/documents/x", Some("{}")).await;
            assert_eq!(status, StatusCode::CREATED);
            let (status, _) = request(&app, Method::DELETE, "/store-api/domains/api-dom", None).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let (status, _) = request(&app, Method::PUT, "/store-api/json/api-dom/documents/x", Some("{}")).await;
            assert_eq!(status, StatusCode::GONE);
        })
    }

    // 23. DocumentResponse schema sample: a written document's
    //     _key/_version/user-field shape matches what the contract now declares.
    #[test]
    fn test_document_response_matches_schema_shape() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/shape";
            let (status, _) = request(&app, Method::PUT, uri, Some(r#"{"city": "Lyon", "pop": 42}"#)).await;
            assert_eq!(status, StatusCode::CREATED);

            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let doc: Value = serde_json::from_str(&body).unwrap();
            assert!(doc["_key"].is_string(), "{body}");
            assert!(doc["_version"].is_u64(), "{body}");
            assert_eq!(doc["city"], json!("Lyon"), "{body}");
            assert_eq!(doc["pop"], json!(42), "{body}");
        })
    }

    // 24. _content regression: a non-object document still
    //     wraps under `_content`, unchanged by the new DocumentResponse schema.
    #[test]
    fn test_non_object_document_wraps_in_content_field() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/scalar";
            let (status, body) = request(&app, Method::PUT, uri, Some("42")).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let doc: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(doc["_content"], json!(42), "{body}");
            assert!(doc["_key"].is_string(), "{body}");
            assert!(doc["_version"].is_u64(), "{body}");
        })
    }

    // 25. Error-body reality check: the contract's
    //     text/plain schema on 404 matches what the server actually sends — a
    //     real GET on a missing document returns a non-empty plaintext body
    //     with a text/plain content type, not JSON.
    #[test]
    fn test_missing_document_404_has_nonempty_plaintext_body() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let req = Request::builder()
                .method(Method::GET)
                .uri("/store-api/json/default/documents/does-not-exist")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            let content_type = resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
            assert!(content_type.starts_with("text/plain"), "{content_type}");
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let body = String::from_utf8_lossy(&bytes);
            assert!(!body.is_empty(), "404 body must not be empty");
            assert!(serde_json::from_str::<Value>(&body).is_err(), "body must be plain text, not JSON: {body}");
        })
    }

    // 26. Reserved top-level fields (_key/_version/_content) are rejected
    //     with 400 naming the field, for both POST and PUT; nothing ends up
    //     stored.
    #[test]
    fn test_reserved_top_level_field_rejected_on_write() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            for field in ["_key", "_version", "_content"] {
                let body = format!(r#"{{"{field}": 1, "x": 2}}"#);

                let (status, resp) =
                    request(&app, Method::POST, "/store-api/json/default/documents", Some(&body)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {resp}");
                assert!(resp.contains(&format!("field '{field}'")), "{field}: error must name the field: {resp}");

                let uri = format!("/store-api/json/default/documents/reserved{field}");
                let (status, resp) = request(&app, Method::PUT, &uri, Some(&body)).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {resp}");
                assert!(resp.contains(&format!("field '{field}'")), "{field}: error must name the field: {resp}");
                let (status, _) = request(&app, Method::GET, &uri, None).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{field}: rejected PUT must not store anything");
            }

            let (status, body) = request(&app, Method::GET, "/store-api/json/default/count", None).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap()["count"],
                json!(0),
                "no rejected POST must have stored anything either"
            );
        })
    }

    // 27. A reserved name nested under a user field collides with nothing
    //     and stays allowed (only top-level names are reserved).
    #[test]
    fn test_nested_reserved_field_name_allowed() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let uri = "/store-api/json/default/documents/nested";
            let (status, body) = request(&app, Method::PUT, uri, Some(r#"{"a": {"_key": 1}}"#)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let doc: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(doc["a"], json!({"_key": 1}), "{body}");
        })
    }

    const TOO_DEEP: &str =
        "document is nested deeper than 121 levels of arrays and objects; store it with fewer nested levels";

    /// `n` nested arrays, the innermost empty.
    fn nested_arrays(n: usize) -> Value {
        (1..n).fold(json!([]), |inner, _| json!([inner]))
    }

    /// `n` nested objects, the innermost empty.
    fn nested_objects(n: usize) -> Value {
        (1..n).fold(json!({}), |inner, _| json!({"a": inner}))
    }

    #[test]
    fn deep_nesting_rest_put_and_post_answer_400() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let deep = serde_json::to_string(&nested_arrays(122)).unwrap();
            let refused = (StatusCode::BAD_REQUEST, TOO_DEEP.to_string());
            let uri = "/store-api/json/default/documents/deep";
            assert_eq!(request(&app, Method::PUT, uri, Some(&deep)).await, refused);
            assert_eq!(request(&app, Method::GET, uri, None).await.0, StatusCode::NOT_FOUND);

            let documents = "/store-api/json/default/documents";
            assert_eq!(request(&app, Method::POST, documents, Some(&deep)).await, refused);
            let keys = format!("{documents}?keys_only=true");
            let (_, body) = request(&app, Method::GET, &keys, None).await;
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["total"], json!(0), "{body}");

            let objects = serde_json::to_string(&nested_objects(122)).unwrap();
            let missing = "/store-api/json/nope/documents";
            assert_eq!(request(&app, Method::POST, missing, Some(&objects)).await, refused);
            let missing = "/store-api/json/nope/documents/x";
            assert_eq!(request(&app, Method::PUT, missing, Some(&objects)).await, refused);

            let ok = serde_json::to_string(&nested_arrays(121)).unwrap();
            let uri = "/store-api/json/default/documents/ok";
            assert_eq!(request(&app, Method::PUT, uri, Some(&ok)).await.0, StatusCode::CREATED);
            let (status, body) = request(&app, Method::GET, uri, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["_content"], nested_arrays(121));

            let deeper = serde_json::to_string(&nested_arrays(128)).unwrap();
            let uri = "/store-api/json/default/documents/deeper";
            let (status, body) = request(&app, Method::PUT, uri, Some(&deeper)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.starts_with("Failed to parse the request body as JSON"), "{body}");
        })
    }

    #[test]
    fn deep_nesting_rest_bulk_counts_a_deep_document_as_failed() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            let lines = [
                json!({"_key": "deep", "a": nested_arrays(121)}),
                json!({"_key": "flat", "a": nested_arrays(120)}),
                json!({"_key": "wrapped", "_content": nested_arrays(121)}),
                json!({"_key": "huge", "a": nested_arrays(127)}),
            ]
            .map(|line| line.to_string())
            .join("\n");
            let (status, body) = request(&app, Method::POST, "/store-api/json/default/bulk", Some(&lines)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let result: Value = serde_json::from_str(&body).unwrap();
            assert_eq!((&result["imported"], &result["failed"]), (&json!(2), &json!(2)), "{body}");
            let errors = result["errors"].as_array().unwrap();
            assert_eq!(errors.len(), 2, "{body}");
            assert_eq!(errors[0], json!({"key": "deep", "error": TOO_DEEP}));
            assert_eq!(errors[1]["key"], json!("line 4"));
            let unreadable = errors[1]["error"].as_str().unwrap();
            assert!(unreadable.starts_with("invalid JSON: recursion limit exceeded"), "{unreadable}");

            for (key, expected) in [("deep", StatusCode::NOT_FOUND), ("flat", StatusCode::OK), ("wrapped", StatusCode::OK)] {
                let uri = format!("/store-api/json/default/documents/{key}");
                assert_eq!(request(&app, Method::GET, &uri, None).await.0, expected, "{key}");
            }
        })
    }

    // 28. Non-object documents stay accepted unchanged -- the new
    //     reserved-field check only looks at top-level object keys (the
    //     `42` case is already covered by test 24's _content-wrap
    //     regression).
    #[test]
    fn test_non_object_documents_still_accepted() {
        crate::core::engine_runtime::block_on(async {
            let (app, _dir) = make_app(true).await;
            for (i, body) in [r#""text""#, "[1,2]"].into_iter().enumerate() {
                let uri = format!("/store-api/json/default/documents/scalar{i}");
                let (status, resp) = request(&app, Method::PUT, &uri, Some(body)).await;
                assert_eq!(status, StatusCode::CREATED, "{body}: {resp}");
            }
        })
    }
}
