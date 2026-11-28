//! A request body over the size limit answers 413 on every route that reads one.

use crate::api::{router_inline, AppState};
use crate::config::JsonStoreConfig;
use crate::core::wal::WriteAheadLog;
use crate::engines::json::JsonEngine;
use crate::engines::lsm::domain::{DomainConfig, DomainRegistry};
use crate::engines::lsm::engine::LsmStorageEngine;
use crate::storage::{file_manager::FileManager, manifest::ManifestManager, vlog::VLog};
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use std::sync::Arc;
use tower::util::ServiceExt;

const FIXED_LIMIT: usize = 2 * 1024 * 1024;
const BULK_LIMIT: usize = 1024;
const TOO_LARGE: &str = "Failed to buffer the request body: length limit exceeded";

async fn make_app() -> (axum::Router, tempfile::TempDir) {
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
    let config = JsonStoreConfig {
        wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
        vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
        sstable_dir: dir.path().join("json_sst").to_string_lossy().into_owned(),
        bulk_body_limit_bytes: BULK_LIMIT,
        ..JsonStoreConfig::default()
    };
    let json_engine = JsonEngine::bootstrap(&config, Arc::clone(&metrics)).await.unwrap();
    let registry = Arc::new(DomainRegistry::recover(engine, DomainConfig::default(), Arc::clone(&metrics)).await.unwrap());
    let bus = Arc::new(crate::core::events::GlobalEventBus::new(256, 1024));
    let (control, auth_cache) =
        crate::control::testing::start(dir.path(), Arc::clone(&registry), Some(Arc::clone(&json_engine)), None, bus).await;
    let state = AppState {
        registry,
        auth_cache,
        auth_enabled: false,
        metrics,
        json_engine: Some(json_engine),
        rel_engine: None,
        shm_manager: None,
        backup_manager: None,
        log_access: None,
        control,
        config: Arc::new(crate::config::LuraConfig::default()),
        config_path: "test.toml".to_string(),
        config_file_loaded: false,
    };
    (router_inline(state, Arc::new(vec![])), dir)
}

/// A JSON object of exactly `len` bytes.
fn json_body(len: usize) -> Vec<u8> {
    let mut body = b"{\"name\":\"".to_vec();
    body.resize(len - 2, b'a');
    body.extend_from_slice(b"\"}");
    body
}

async fn send(app: &axum::Router, method: Method, uri: &str, content_type: &str, body: Vec<u8>) -> (StatusCode, String) {
    let request = Request::builder().method(method).uri(uri).header("content-type", content_type).body(Body::from(body)).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[test]
fn domain_and_permission_calls_answer_413_over_the_size_limit() {
    crate::core::engine_runtime::block_on(async {
        let (app, _dir) = make_app().await;
        for uri in ["/store-api/domains", "/store-api/auth/users/alice/permissions"] {
            let (status, text) = send(&app, Method::POST, uri, "application/json", json_body(FIXED_LIMIT + 1)).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{uri}: {text}");
            assert_eq!(text, TOO_LARGE, "{uri}");

            let (status, text) = send(&app, Method::POST, uri, "application/json", b"{".to_vec()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {text}");
            assert!(text.starts_with("400 Bad Request: "), "{uri}: {text}");
        }
    })
}

#[test]
fn body_routes_answer_413_over_the_size_limit() {
    crate::core::engine_runtime::block_on(async {
        let (app, _dir) = make_app().await;
        let routes = [
            (Method::PUT, "/store-api/json/d/documents/k"),
            (Method::POST, "/store-api/json/d/documents"),
            (Method::POST, "/store-api/json/d/indexes"),
            (Method::POST, "/store-api/json/d/search"),
            (Method::POST, "/store-api/json/d/reindex"),
            (Method::POST, "/store-api/backups"),
            (Method::POST, "/store-api/backups/b/restore"),
            (Method::POST, "/store-api/rel/d/tables/t/rows"),
            (Method::PUT, "/store-api/rel/d/tables/t/rows/1"),
            (Method::POST, "/store-api/auth/users"),
            (Method::PUT, "/store-api/kv/d/keys/k"),
            (Method::POST, "/store-api/rel/d/sql"),
        ];
        for (method, uri) in routes {
            let (status, text) = send(&app, method.clone(), uri, "application/json", json_body(FIXED_LIMIT + 1)).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{method} {uri}: {text}");
        }

        let bulk = "/store-api/json/d/bulk";
        let (status, text) = send(&app, Method::POST, bulk, "application/x-ndjson", vec![b'a'; BULK_LIMIT + 1]).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
        let (status, text) = send(&app, Method::POST, bulk, "application/x-ndjson", vec![b'a'; BULK_LIMIT]).await;
        assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    })
}
