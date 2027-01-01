//! `lsm` module
//!
//! Log-Structured Merge-Tree storage engine with MVCC, leveled compaction,
//! and a background Value Log garbage collector (Janitor).

pub mod block_cache;
pub mod key;
pub mod memtable;
pub mod engine;
pub(crate) mod format_upgrade;
pub mod reader;
mod version;
pub mod compaction;
pub mod hlc;
pub mod janitor;
pub mod watcher;
pub mod domain;
pub mod rate_limiter;
pub mod ttl_sweeper;

pub use block_cache::{BlockCache, BlockCacheKey, BlockCacheMetrics};
pub use engine::LsmStorageEngine;
pub use key::{InternalKey, Timestamp};
pub use reader::{
    GetResult, LsmReader, RawEntry, RawScan, RawValue, RegistrySnapshot, Snapshot, SnapshotRegistry, ValueWithMetadata,
    VersionedEntry,
};
pub use compaction::{CompactionConfig, CompactionJob};
pub use janitor::{Janitor, JanitorConfig};
pub use watcher::{OpType, WalEvent, WatchMessage, WATCH_TAG};
pub use domain::{
    Domain, DomainPurger, DomainRegistry, DomainState, DomainStore, KeyMeta, KeyWrite, Precondition,
    PreconditionFailed, PreconditionRequired, WatchStart,
};
pub use rate_limiter::{DomainQuota, RateLimiter, TokenBucket};
pub use ttl_sweeper::TtlSweeper;
