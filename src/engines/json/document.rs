//! Document model and LSM key mapping for the JSON store.
//!
//! Blob-storage pattern: the whole document is serialized
//! under the composite LSM key `DOC:{domain}:{key}`; the LSM layer treats
//! the payload as opaque bytes.

use super::error::JsonStoreError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const DOC_PREFIX: &[u8] = b"DOC:";

/// Top-level field names reserved for store metadata: `_key`/`_version` are
/// merged onto the document by `bulk::document_to_value`, `_content` wraps a
/// non-object document. Colliding with them made a document unreadable or
/// roundtrip-corruptible; nested occurrences collide with
/// nothing and stay allowed.
const RESERVED_FIELDS: [&str; 3] = ["_key", "_version", "_content"];

/// Fixed composite-key overhead of [`doc_key`]: `DOC:` + 16-hex system
/// prefix + `:`.
pub(crate) const DOC_KEY_OVERHEAD: usize = DOC_PREFIX.len() + 16 + 1;

/// A JSON document as returned by the engine (transport object).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Document {
    pub key: String,
    pub domain: String,
    pub content: Value,
    pub version: u64,
    /// Random incarnation id: fresh on create, stable across updates, so
    /// stale ETags never match a recreated document (OCC/ABA).
    /// 0 = legacy data written before this field existed.
    #[serde(default)]
    pub generation: u64,
}

/// Persisted payload — key and domain live in the LSM key, not the value.
/// `C` is a reference where the content is only serialized.
#[derive(Serialize, Deserialize)]
pub(crate) struct StoredDocument<C = Value> {
    pub version: u64,
    /// See [`Document::generation`]; default keeps legacy payloads readable.
    #[serde(default)]
    pub generation: u64,
    pub content: C,
}

/// The incarnation and version an `If-Match` put or delete expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedVersion {
    pub generation: u64,
    pub version: u64,
}

/// Precondition of a document put or delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition {
    /// `If-Match`: document must exist with exactly this incarnation+version.
    IfMatch(ExpectedVersion),
    /// `If-None-Match: *`: document must not exist.
    MustNotExist,
}

/// Canonical ETag value (without quotes): `{generation:x}-{version}`.
/// Opaque to clients; unique per document incarnation.
pub fn etag_value(generation: u64, version: u64) -> String {
    format!("{generation:x}-{version}")
}

/// Random incarnation id for newly created documents.
pub(crate) fn new_generation() -> u64 {
    rand::random()
}

/// Builds the composite LSM key `DOC:{system_prefix}:{key}`. The prefix is
/// the domain's colon-free hex prefix, not the user-facing name.
pub fn doc_key(system_prefix: &[u8], key: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(DOC_PREFIX.len() + system_prefix.len() + 1 + key.len());
    k.extend_from_slice(DOC_PREFIX);
    k.extend_from_slice(system_prefix);
    k.push(b':');
    k.extend_from_slice(key.as_bytes());
    k
}

/// Scan prefix for all documents of a domain: `DOC:{system_prefix}:`.
pub fn doc_scan_prefix(system_prefix: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(DOC_PREFIX.len() + system_prefix.len() + 1);
    k.extend_from_slice(DOC_PREFIX);
    k.extend_from_slice(system_prefix);
    k.push(b':');
    k
}

/// Extracts `(system_prefix, document_key)` from a composite LSM key.
pub fn parse_doc_key(lsm_key: &[u8]) -> Option<(String, String)> {
    let rest = lsm_key.strip_prefix(DOC_PREFIX)?;
    let sep = rest.iter().position(|&b| b == b':')?;
    let prefix = std::str::from_utf8(&rest[..sep]).ok()?;
    let key = std::str::from_utf8(&rest[sep + 1..]).ok()?;
    Some((prefix.to_string(), key.to_string()))
}

/// Colons are forbidden because `:` separates the LSM-key segments.
pub(crate) fn validate_document_key(key: &str, max_len: usize) -> Result<(), JsonStoreError> {
    if key.is_empty() {
        return Err(JsonStoreError::InvalidKey("key must not be empty".to_string()));
    }
    if key.len() > max_len {
        return Err(JsonStoreError::InvalidKey(format!(
            "key length {} exceeds maximum of {} characters",
            key.len(),
            max_len
        )));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(JsonStoreError::InvalidKey(format!(
            "key '{}' contains invalid characters (only [a-zA-Z0-9._-] allowed)",
            key
        )));
    }
    Ok(())
}

/// Rejects a top-level reserved field name (`_key`, `_version`, `_content`)
/// on an object document. Non-objects have no top-level fields, so they
/// always pass — their `_content` wrapping happens server-side, on read.
pub(crate) fn reject_reserved_fields(content: &Value) -> Result<(), JsonStoreError> {
    let Value::Object(map) = content else { return Ok(()) };
    for field in RESERVED_FIELDS {
        if map.contains_key(field) {
            return Err(JsonStoreError::ReservedField { field: field.to_string() });
        }
    }
    Ok(())
}

/// `serde_json` reads at most 127 nested arrays and objects, and the deepest
/// response wraps six levels around a document: a document reference resolved
/// over MCP.
pub(crate) const MAX_DOCUMENT_DEPTH: usize = 121;

/// Rejects a document whose deepest path has more than [`MAX_DOCUMENT_DEPTH`]
/// arrays and objects.
pub(crate) fn reject_deep_nesting(content: &Value) -> Result<(), JsonStoreError> {
    fn fits(value: &Value, remaining: usize) -> bool {
        match value {
            Value::Array(items) => remaining.checked_sub(1).is_some_and(|rest| items.iter().all(|v| fits(v, rest))),
            Value::Object(map) => remaining.checked_sub(1).is_some_and(|rest| map.values().all(|v| fits(v, rest))),
            _ => true,
        }
    }
    if fits(content, MAX_DOCUMENT_DEPTH) {
        Ok(())
    } else {
        Err(JsonStoreError::TooDeeplyNested { max: MAX_DOCUMENT_DEPTH })
    }
}

/// Generates a random UUIDv4 string using the existing `rand` + `hex` crates.
pub(crate) fn generate_uuid_v4() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // 1. doc_key/parse_doc_key roundtrip.
    #[test]
    fn test_doc_key_roundtrip() {
        let lsm_key = doc_key(b"00c0ffee00c0ffee", "customer-42");
        assert_eq!(lsm_key, b"DOC:00c0ffee00c0ffee:customer-42".to_vec());
        let parsed = parse_doc_key(&lsm_key);
        assert_eq!(
            parsed,
            Some(("00c0ffee00c0ffee".to_string(), "customer-42".to_string()))
        );
    }

    // 2. parse_doc_key rejects foreign keys.
    #[test]
    fn test_parse_doc_key_rejects_non_doc_keys() {
        assert_eq!(parse_doc_key(b"IDX:shop:x"), None);
        assert_eq!(parse_doc_key(b"DOC:no-separator"), None);
    }

    // 3. Legacy payloads without generation deserialize with generation 0.
    #[test]
    fn test_stored_document_legacy_default_generation() {
        let stored: StoredDocument =
            serde_json::from_str(r#"{"version": 3, "content": {"a": 1}}"#).unwrap();
        assert_eq!(stored.generation, 0);
        assert_eq!(stored.version, 3);
    }

    // 4. ETag value format: hex generation, decimal version.
    #[test]
    fn test_etag_value_format() {
        assert_eq!(etag_value(0x00c0_ffee, 7), "c0ffee-7");
        assert_eq!(etag_value(0, 1), "0-1");
    }

    // 5. reject_reserved_fields: top-level _key/_version/_content are
    //    rejected by name on an object; a nested occurrence and every
    //    non-object always pass.
    #[test]
    fn test_reject_reserved_fields() {
        for field in RESERVED_FIELDS {
            let content = json!({field: 1, "x": 2});
            let err = reject_reserved_fields(&content).unwrap_err();
            assert!(
                matches!(&err, JsonStoreError::ReservedField { field: f } if f == field),
                "got: {err}"
            );
        }
        reject_reserved_fields(&json!({"a": {"_key": 1}})).unwrap();
        for content in [json!(42), json!("text"), json!([1, 2])] {
            reject_reserved_fields(&content).unwrap();
        }
    }
}
