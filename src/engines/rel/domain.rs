//! Domain management for the relational store.
//!
//! Self-hosting pattern like the KV/JSON registries: metadata lives in the
//! dedicated rel LSM instance under `__sys:rel_domain:{name}`, separate from
//! the catalog (`CAT:`) and row data (`ROW:`/`IDX:`/`SEQ:`) that live
//! under the same `system_prefix`. Deletion only marks the domain
//! `Deleting`; a background purger does the physical cleanup.

use super::error::RelStoreError;
use crate::engines::lsm::domain::{fnv64, now_secs};
use crate::engines::lsm::engine::LsmStorageEngine;
use crate::engines::StorageEngine;
use crate::storage::UnreadableRecord;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

const SYS_REL_DOMAIN_PREFIX: &[u8] = b"__sys:rel_domain:";
/// Length of every [`RelDomain::system_prefix`].
pub(super) const SYSTEM_PREFIX_LEN: usize = 16;
#[cfg(test)]
pub(crate) const DEFAULT_DOMAIN: &str = "default";

pub(crate) fn sys_key(name: &str) -> Vec<u8> {
    let mut k = SYS_REL_DOMAIN_PREFIX.to_vec();
    k.extend_from_slice(name.as_bytes());
    k
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub enum RelDomainState {
    #[default]
    Active,
    Deleting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelDomain {
    pub name: String,
    /// 16 lowercase hex chars (FNV-64a of the name) — colon-free so the
    /// later data keys `CAT:{prefix}:{name}`, `ROW:{prefix}:{table_id}:...`
    /// etc. split cleanly on `:`.
    pub system_prefix: Vec<u8>,
    pub created_at: u64,
    #[serde(default)]
    pub state: RelDomainState,
}

impl RelDomain {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            system_prefix: format!("{:0SYSTEM_PREFIX_LEN$x}", fnv64(name.as_bytes())).into_bytes(),
            created_at: now_secs(),
            state: RelDomainState::Active,
        }
    }
}

/// Holds the rel domains: lookup, listing, recovery. Creates and deletes run
/// through the control plane, one at a time.
pub struct RelDomainRegistry {
    domains: RwLock<HashMap<String, RelDomain>>,
    /// The records the recovery could not read.
    unreadable: Vec<UnreadableRecord>,
    engine: Arc<LsmStorageEngine>,
}

impl RelDomainRegistry {
    /// Loads all persisted domains. A record it cannot read goes into
    /// [`Self::unreadable`]; the domain reconciliation of the start writes it
    /// anew or stops.
    pub async fn recover(engine: Arc<LsmStorageEngine>) -> anyhow::Result<Self> {
        let keys = engine.scan_keys(SYS_REL_DOMAIN_PREFIX).await?;
        let mut loaded = HashMap::new();
        let mut unreadable = Vec::new();
        for key in keys {
            if let Some(bytes) = engine.get(&key).await? {
                match serde_json::from_slice::<RelDomain>(&bytes) {
                    Ok(domain) => {
                        loaded.insert(domain.name.clone(), domain);
                    }
                    Err(e) => unreadable.push(UnreadableRecord { key, error: e.to_string() }),
                }
            }
        }
        Ok(Self { domains: RwLock::new(loaded), unreadable, engine })
    }

    /// The records the recovery could not read.
    pub(crate) fn unreadable(&self) -> &[UnreadableRecord] {
        &self.unreadable
    }

    /// Tests only: [`Self::recover`], then the default domain unless it
    /// exists in any state, as a start creates it.
    #[cfg(test)]
    pub(crate) async fn recover_with_default(engine: Arc<LsmStorageEngine>) -> anyhow::Result<Self> {
        let registry = Self::recover(engine).await?;
        if registry.get_domain_any(DEFAULT_DOMAIN).is_none() {
            registry.create_domain(DEFAULT_DOMAIN).await?;
        }
        Ok(registry)
    }

    /// Creates a new domain. Fails if the name already exists (incl.
    /// deleting). The check and the insert span an await: callers must not
    /// run two lifecycle changes at once.
    pub(crate) async fn create_domain(&self, name: &str) -> Result<RelDomain, RelStoreError> {
        if self.domains.read().contains_key(name) {
            return Err(RelStoreError::DomainAlreadyExists(name.to_string()));
        }
        let domain = RelDomain::new(name);
        let data = serde_json::to_vec(&domain)?;
        self.engine.put(&sys_key(name), &data).await?;
        self.domains.write().insert(name.to_string(), domain.clone());
        Ok(domain)
    }

    /// Looks up an **active** domain. Returns `None` for deleting/unknown ones.
    pub fn get_domain(&self, name: &str) -> Option<RelDomain> {
        self.domains
            .read()
            .get(name)
            .filter(|d| d.state == RelDomainState::Active)
            .cloned()
    }

    /// Looks up a domain regardless of its state.
    pub fn get_domain_any(&self, name: &str) -> Option<RelDomain> {
        self.domains.read().get(name).cloned()
    }

    /// Lists **all** domains including `Deleting` ones, each carrying its
    /// `state` (same pattern as the JSON store): operators can watch purge
    /// progress. Only listing shows them — `get_domain`/`require_active` stay
    /// active-only, so CRUD resolution is unchanged and a deleting domain
    /// still answers 410.
    pub fn list_domains(&self) -> Vec<RelDomain> {
        self.domains.read().values().cloned().collect()
    }

    /// Domains currently in `Deleting` state (purger consumer).
    pub(crate) fn list_deleting_domains(&self) -> Vec<RelDomain> {
        self.domains
            .read()
            .values()
            .filter(|d| d.state == RelDomainState::Deleting)
            .cloned()
            .collect()
    }

    /// Marks the domain `Deleting` and persists the change. Catalog and row
    /// data stay on disk under the domain's prefix until the
    /// purger cleans them up.
    pub(crate) async fn delete_domain(&self, name: &str) -> Result<(), RelStoreError> {
        let mut domain = match self.get_domain_any(name) {
            None => return Err(RelStoreError::DomainNotFound(name.to_string())),
            Some(d) if d.state == RelDomainState::Deleting => {
                return Err(RelStoreError::DomainDeleting(name.to_string()))
            }
            Some(d) => d,
        };
        domain.state = RelDomainState::Deleting;
        let data = serde_json::to_vec(&domain)?;
        self.engine.put(&sys_key(name), &data).await?;
        self.domains.write().insert(name.to_string(), domain);
        Ok(())
    }

    /// Removes the domain metadata for good — `__sys:rel_domain:{name}` from
    /// persistence and the cache — once the purger removed all data and
    /// catalog keys of the domain (metadata is the last anchor, so a crash
    /// before this leaves the domain `Deleting` and resumable).
    pub(crate) async fn finalize_deletion(&self, name: &str) -> Result<(), RelStoreError> {
        self.engine.delete(&sys_key(name)).await?;
        self.domains.write().remove(name);
        Ok(())
    }

    /// Resolves an active domain; `DomainDeleting` (→ 410) for deleting ones,
    /// `DomainNotFound` (→ 404) for unknown ones. This is the domain
    /// resolution every catalog/DML operation calls.
    pub(crate) fn require_active(&self, name: &str) -> Result<RelDomain, RelStoreError> {
        match self.get_domain_any(name) {
            None => Err(RelStoreError::DomainNotFound(name.to_string())),
            Some(d) if d.state == RelDomainState::Deleting => {
                Err(RelStoreError::DomainDeleting(name.to_string()))
            }
            Some(d) => Ok(d),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::wal::WriteAheadLog;
    use crate::storage::file_manager::FileManager;
    use crate::storage::manifest::ManifestManager;
    use crate::storage::vlog::VLog;

    async fn make_setup() -> (Arc<LsmStorageEngine>, Arc<RelDomainRegistry>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let wal_path = dir.path().join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = dir.path().join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(dir.path()).await.unwrap());
        let mm = Arc::new(ManifestManager::new(dir.path()));
        let engine = Arc::new(
            LsmStorageEngine::new(
                wal,
                wal_path,
                vlog,
                vlog_path,
                fm,
                mm,
                crate::engines::lsm::engine::LsmEngineOptions::default(),
            )
            .await
            .unwrap(),
        );
        let registry = Arc::new(RelDomainRegistry::recover_with_default(Arc::clone(&engine)).await.unwrap());
        (engine, registry, dir)
    }

    async fn make_registry() -> (Arc<RelDomainRegistry>, tempfile::TempDir) {
        let (_, registry, dir) = make_setup().await;
        (registry, dir)
    }

    // The domain key at a maximal name stays below the
    // startup lower bound of rel.lsm.max_key_length.
    #[test]
    fn test_sys_key_at_max_name_fits_key_limit_lower_bound() {
        for max in [50, 80] {
            let key = sys_key(&"d".repeat(max));
            assert!(key.len() < crate::engines::rel::catalog::min_lsm_key_length(max), "{}", key.len());
        }
    }

    // 1. create_domain -> get_domain returns it; system_prefix is 16 bytes.
    #[test]
    fn test_create_and_get_domain() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            let created = registry.create_domain("alpha").await.unwrap();
            assert_eq!(created.system_prefix.len(), 16);
            let fetched = registry.get_domain("alpha").unwrap();
            assert_eq!(fetched.name, "alpha");
            assert_eq!(fetched.system_prefix, created.system_prefix);
        })
    }

    // 2. Duplicate (active) domain -> DomainAlreadyExists (409).
    #[test]
    fn test_duplicate_domain_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("beta").await.unwrap();
            let err = registry.create_domain("beta").await.unwrap_err();
            assert!(matches!(err, RelStoreError::DomainAlreadyExists(_)), "got: {err}");
        })
    }

    // 3. Create against a Deleting domain of the same name -> still
    //    DomainAlreadyExists (name stays reserved until the purger runs).
    #[test]
    fn test_create_against_deleting_domain_still_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("gamma").await.unwrap();
            registry.delete_domain("gamma").await.unwrap();
            let err = registry.create_domain("gamma").await.unwrap_err();
            assert!(matches!(err, RelStoreError::DomainAlreadyExists(_)), "got: {err}");
        })
    }

    // 5. system_prefix is deterministic, collision-free and colon-free.
    #[test]
    fn test_system_prefix_deterministic_and_colon_free() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            let a = registry.create_domain("prefix-a").await.unwrap();
            let b = registry.create_domain("prefix-b").await.unwrap();

            let expected_a = format!("{:016x}", fnv64(b"prefix-a")).into_bytes();
            assert_eq!(a.system_prefix, expected_a, "prefix must be a deterministic FNV-64a hash");
            assert_ne!(a.system_prefix, b.system_prefix, "different names must yield different prefixes");

            for prefix in [&a.system_prefix, &b.system_prefix] {
                assert_eq!(prefix.len(), 16);
                assert!(!prefix.contains(&0x3a), "prefix must not contain a ':' byte");
            }
        })
    }

    // 6. A domain survives a simulated restart (second recover on the same
    //    engine instance); the recover creates none.
    #[test]
    fn test_domain_persists_across_recover() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            registry.create_domain("kept").await.unwrap();

            let registry2 = RelDomainRegistry::recover(Arc::clone(&engine)).await.unwrap();
            let mut names: Vec<_> = registry2.list_domains().into_iter().map(|d| d.name).collect();
            names.sort();
            assert_eq!(names, [DEFAULT_DOMAIN, "kept"]);
        })
    }

    // 7. delete_domain -> get_domain returns None; require_active ->
    //    DomainDeleting (410); the domain still exists internally (no purger).
    #[test]
    fn test_delete_domain_hides_it_but_keeps_it_internally() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("to-delete").await.unwrap();
            registry.delete_domain("to-delete").await.unwrap();

            assert!(registry.get_domain("to-delete").is_none());
            let err = registry.require_active("to-delete").unwrap_err();
            assert!(matches!(err, RelStoreError::DomainDeleting(_)), "got: {err}");
            assert!(registry.get_domain_any("to-delete").is_some());
        })
    }

    // 8. require_active on an unknown domain -> DomainNotFound (404); on an
    //    active one -> Ok.
    #[test]
    fn test_require_active_unknown_and_active() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            let err = registry.require_active("nope").unwrap_err();
            assert!(matches!(err, RelStoreError::DomainNotFound(_)), "got: {err}");

            registry.create_domain("known").await.unwrap();
            let ok = registry.require_active("known").unwrap();
            assert_eq!(ok.name, "known");
        })
    }

    // 9. list_domains lists ALL domains incl. Deleting (with state);
    //    get_domain/require_active stay active-only.
    #[test]
    fn test_list_domains_includes_deleting_with_state() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("one").await.unwrap();
            registry.create_domain("two").await.unwrap();
            registry.delete_domain("two").await.unwrap();

            let listed = registry.list_domains();
            let names: Vec<&str> = listed.iter().map(|d| d.name.as_str()).collect();
            assert!(names.contains(&"default"));
            assert!(names.contains(&"one"));
            let two = listed.iter().find(|d| d.name == "two").expect("deleting domain must be listed");
            assert_eq!(two.state, RelDomainState::Deleting);
            // Resolution stays active-only.
            assert!(registry.get_domain("two").is_none());
            assert!(matches!(registry.require_active("two").unwrap_err(), RelStoreError::DomainDeleting(_)));
            assert_eq!(registry.list_deleting_domains().len(), 1);
        })
    }

    // 11. A Deleting domain stays Deleting across a recover (until the
    //     purger runs).
    #[test]
    fn test_recover_keeps_a_deleting_domain() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            registry.delete_domain(DEFAULT_DOMAIN).await.unwrap();

            let registry2 = RelDomainRegistry::recover(Arc::clone(&engine)).await.unwrap();
            assert!(registry2.get_domain(DEFAULT_DOMAIN).is_none());
            assert!(matches!(
                registry2.require_active(DEFAULT_DOMAIN).unwrap_err(),
                RelStoreError::DomainDeleting(_)
            ));
        })
    }

    #[test]
    fn damaged_domain_record_is_kept_aside_by_the_relational_registry() {
        crate::core::engine_runtime::block_on(async {
            let (engine, _, _dir) = make_setup().await;
            let unknown_state = br#"{"name":"gone","system_prefix":[],"created_at":1,"state":"Purging"}"#;
            for value in [&b"{"[..], unknown_state] {
                engine.put(b"__sys:rel_domain:gone", value).await.unwrap();
                let registry = RelDomainRegistry::recover(Arc::clone(&engine)).await.unwrap();
                assert!(registry.get_domain_any("gone").is_none());
                let [record] = registry.unreadable() else { panic!("one record: {:?}", registry.unreadable()) };
                assert_eq!(record.key, b"__sys:rel_domain:gone");
                assert!(!record.error.is_empty());
            }
        })
    }
}
