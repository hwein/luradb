//! Error types for the JSON store.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum JsonStoreError {
    #[error("document '{key}' not found in domain '{domain}'")]
    DocumentNotFound { domain: String, key: String },
    /// `etag` is the existing document's ETag value.
    #[error("document '{key}' already exists in domain '{domain}'")]
    DocumentAlreadyExists { domain: String, key: String, etag: String },
    #[error("domain '{0}' not found")]
    DomainNotFound(String),
    #[error("domain '{0}' is being deleted")]
    DomainDeleting(String),
    #[error("domain '{0}' already exists")]
    DomainAlreadyExists(String),
    #[error("index on field '{field}' already exists in domain '{domain}'")]
    IndexAlreadyExists { domain: String, field: String },
    #[error("no index on field '{field}' in domain '{domain}'")]
    IndexNotFound { domain: String, field: String },
    #[error("invalid index field: {0}")]
    InvalidIndexField(String),
    #[error("invalid filter: {0}")]
    InvalidFilter(String),
    #[error("re-index already running for domain '{domain}' (task {task_id})")]
    ReindexInProgress { domain: String, task_id: String },
    /// Both fields carry ETag values (`{generation:x}-{version}`); `actual`
    /// is `None` when the document does not exist.
    #[error("version conflict: expected \"{expected}\", {}", describe_actual(.actual))]
    VersionConflict { expected: String, actual: Option<String> },
    #[error("428 Precondition Required: domain '{domain}' requires If-Match or If-None-Match: * on writes")]
    PreconditionRequired { domain: String },
    #[error("invalid document key: {0}")]
    InvalidKey(String),
    #[error("field '{field}' is reserved (_key, _version, _content are store metadata)")]
    ReservedField { field: String },
    #[error("document is nested deeper than {max} levels of arrays and objects; store it with fewer nested levels")]
    TooDeeplyNested { max: usize },
    #[error("payload of {size} bytes exceeds maximum of {max} bytes")]
    PayloadTooLarge { size: usize, max: usize },
    /// A re-index cannot remove the entry: the storage refuses its key.
    #[error(
        "an index entry of {len} bytes matches no document and exceeds the key limit of {max} bytes; \
         raise json.lsm.max_key_length to at least {len} and re-index"
    )]
    IndexEntryTooLong { len: usize, max: usize },
    /// Ends a running re-index at its next chunk.
    #[error("the server is shutting down; start the re-index again after the restart")]
    ShuttingDown,
    #[error("serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
    #[error("storage error: {0}")]
    StorageError(#[from] anyhow::Error),
}

fn describe_actual(actual: &Option<String>) -> String {
    match actual {
        Some(etag) => format!("actual \"{etag}\""),
        None => "document does not exist".to_string(),
    }
}
