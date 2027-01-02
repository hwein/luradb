# Changelog

All notable changes to LuraDB are documented in this file.

## [Unreleased]

### Added

- **BREAKING** API: every REST response to a request with a valid API key carries a Server-Timing header with the time the server took from the request head to the response head.
- **BREAKING** API: every MCP tool result carries the time the server took for the call in _meta (org.luradb/duration-us).

### Changed

- **BREAKING** A shared-memory client names the SHM protocol version when it registers (`REGISTER <version>`); a registration without it or with another version is refused.
- **BREAKING** The shared-memory snapshot carries a truncated flag, set when the key-value data did not fit the data buffer.
- `json.lsm.max_key_length` bounds document keys only; index entries are stored under keys of up to 696 bytes whatever its value.
- **BREAKING** API: `GET /store-api/json/{domain}/count` returns the number of documents of a JSON domain, and `GET`, `PUT` and `DELETE /store-api/json/{domain}/documents/count` address the document with the key `count` like any other document, also through the MCP tools, so `GET …/documents/count` no longer counts and returns that document or 404.
- The Docker compose file gives LuraDB 90 seconds to stop before Docker kills it.
- **BREAKING** API: `DELETE /store-api/auth/users/{name}` and `POST /store-api/auth/users/{name}/rotate-key` answer 409 Conflict for an admin listed in [[auth.admins]].
- **BREAKING** The first start converts the SSTables, value logs and manifests of an existing data directory once; earlier versions cannot start on the converted data directory.
- **BREAKING** The write-ahead log has a new format; the first start replays a log of the previous format, and earlier versions cannot start on the new one.
- **BREAKING** Every data directory carries the version of its data format, and a start or --migrate-shards stops with exit code 5 on a data directory of a newer data format.
- **BREAKING** --migrate-shards stops with exit code 4 when there is no room to convert the stores of the previous version.

### Fixed

- **BREAKING** Startup rejects a domains.default_domain that is not a valid domain name instead of creating that domain.
- A domains.max_name_length below 7, the length of the default domain name, is raised to 7 with a startup warning.
- **BREAKING** API: `POST /store-api/domains` and `POST /store-api/auth/users/{name}/permissions` answer 413 instead of 400 to a request body over 2 MiB.
- **BREAKING** API: the OpenAPI contract documents 413 for a request body over the size limit on every endpoint that has one.
- The shipped luradb.toml states the request body limit of 2 MiB at `lsm.max_value_size`, `json.lsm.max_value_size` and `rel.max_row_size`.
- With CORS enabled, browser clients can read the Retry-After header of 429, 503 and 507 responses.
- **BREAKING** API: `POST /store-api/json/{domain}/reindex` answers 400 for a body with a key other than `field` and for a JSON array; `{}` or no body still re-indexes every index of the domain.
- **BREAKING** API: the status of a finished re-index task is kept until 20 newer ones of its JSON domain have finished; after that, and once the domain's JSON data is deleted or replaced by a restore, its task id answers 404.
- **BREAKING** API: `POST /store-api/json/{domain}/bulk` stores the documents of a request in one step, all or none; a failed request no longer leaves a part of them stored.
- **BREAKING** API: `POST /store-api/rel/{domain}/tables/from-file` creates the table and its rows in one step, all or none; a failed request no longer leaves a partly filled table.
- **BREAKING** API: `POST /store-api/rel/{domain}/tables/from-file` no longer rejects a valid row as a duplicate after a failed row with the same primary key.
- **BREAKING** API: a restore fails at a relational table beyond the column, index or table limits or with a primary key or AUTOINCREMENT column that CREATE TABLE rejects.
- **BREAKING** API: a restore fails at an AUTOINCREMENT state above 9223372036854775807 or for a table without an AUTOINCREMENT column.
- **BREAKING** API: a restore counts a key-value value larger than lsm.max_value_size as failed and does not store it.
- **BREAKING** API: the error of a key-value entry that a restore refuses names the domain.
- **BREAKING** API: a restore counts a user with an invalid name, a permission of an unknown user and a permission on an invalid domain name as failed and does not store them.
- **BREAKING** API: a restore no longer reopens the archive after verifying it, so replacing or deleting the file after the job opened it has no effect and reading content that differs from the verified archive fails the job.
- **BREAKING** API: `POST /store-api/auth/users` answers 400 to a name with leading or trailing whitespace instead of creating the user under the trimmed name.
- **BREAKING** API: `POST /store-api/auth/users/{name}/permissions` accepts `access` in lowercase only; another spelling such as `READ` is refused.
- **BREAKING** API: `DELETE /store-api/auth/users/{name}/permissions/{domain}` answers 400 to a domain name with characters outside [a-zA-Z0-9_-]; before, it answered 404 or revoked a different permission.
- **BREAKING** API: `POST /store-api/domains` answers 409 to a name that maps to the internal domain prefix of another domain or of domains.default_domain.
- **BREAKING** Startup rejects a domains.default_domain that maps to the internal domain prefix of an existing domain.
- **BREAKING** API: `DROP TABLE` answers 409 while a REFERENCES column of another table points to the table.
- **BREAKING** API: `ALTER TABLE ... RENAME TO` carries the REFERENCES columns that point to the table over to the new name.
- **BREAKING** API: `DROP INDEX` answers 400 for the index behind a UNIQUE column also after the table or the column was renamed, and no longer refuses another index for its name.
- **BREAKING** API: JSON writes store every index entry of a document, whatever the length of value, field name and key; re-index each JSON domain with indexes once after the update.
- **BREAKING** API: a completed JSON re-index reports `skipped`, the number of documents it could not read or index, and removes index entries that match no document.
- **BREAKING** API: `POST /store-api/json/{domain}/indexes` no longer answers 500 for a valid field when `json.lsm.max_key_length` is small.
- Memory use of the block cache no longer grows without limit with reads and compactions.
- **BREAKING** API: `PUT /store-api/kv/{domain}/keys/{key}` answers 400 to a `ttl` of 0 or above 3153600000 seconds.
- **BREAKING** A put over the shared-memory interface with a TTL above 3153600000 seconds is refused with code 400.
- A deleted user leaves no permissions behind, also when the server fails or stops during the deletion.
- **BREAKING** API: a row statement that waited while its table was dropped, renamed or replaced runs on the table that holds the name then, or answers 404 or 400.
- **BREAKING** API: rows written while `CREATE INDEX` builds an index are checked against it and get their index entries.
- **BREAKING** API: `CREATE INDEX` answers 409 when its column was dropped or renamed or its table was replaced during the build.
- **BREAKING** API: a row statement no longer answers 409 because the table its REFERENCES column points to is renamed meanwhile.
- On the MCP listener, an OAuth authorization code or refresh token stays usable after a server error while redeeming it, and a revoked grant leaves no valid token behind.
- **BREAKING** API: `GET /store-api/json/{domain}/documents` returns keys, documents and total from one state of the domain, taken when the request starts.
- **BREAKING** API: `GET /store-api/json/{domain}/export` streams the documents as they were when the export started.
- **BREAKING** API: deleting a JSON index removes all its entries, also those of writes and re-index runs under way.
- **BREAKING** API: creating a JSON index removes entries left by an earlier index on the same field and answers once every write under way in the domain has ended.
- **BREAKING** API: a JSON search reads its index definitions from the same state as the entries and answers 400 for an index deleted before that state.
- **BREAKING** API: a JSON re-index writes no entries for an index deleted or created while it runs.
- **BREAKING** API: creating or deleting a JSON index no longer waits for index changes in other domains.
- **BREAKING** API: queries over views return the columns of the right tables whatever table names and aliases the views use.
- **BREAKING** API: error messages show the table aliases the server assigns when it inlines a view as #v followed by a number.
- **BREAKING** API: a stored view whose definition is not a valid view body makes otherwise succeeding queries that read it or a view over it answer 400, and DROP TABLE, DROP COLUMN, RENAME and DROP VIEW answer 409 only for views that bound before the change and no longer do.
- **BREAKING** API: a TIMESTAMP given as text with a day its month does not have, such as 2026-02-31, is rejected as a type mismatch, and a file import infers TEXT for a column that holds one.
- **BREAKING** API: a TIMESTAMP given as milliseconds outside the years 0000 to 9999 is rejected as a type mismatch, also when a restore reads it from an archive.
- **BREAKING** API: a `?col=` filter on a REAL column with NaN, an infinity or a number beyond the REAL range is rejected as a type mismatch.
- **BREAKING** API: CREATE VIEW rejects a condition with such a TIMESTAMP, and a stored view with one answers every query with a type mismatch until it is dropped and created again with a valid value.
- **BREAKING** API: a restore checks the whole archive before its first write, and a refused table, view, row or AUTOINCREMENT state, an invalid or taken domain name or refused writes fail the job without changing any domain.
- **BREAKING** API: a restore that fails after its first write deletes the domains it created and lists the domains it emptied or created under _affected_ and the next steps under _next_ in errors; after a crash, the next start reports the interrupted job as failed.
- **BREAKING** API: a restore fails when the server refuses or cannot complete the write of a key-value entry or a JSON index, for example on a full disk, instead of counting the entry as failed.
- **BREAKING** API: backups and uploads each get an id of their own and clean up after a failed finish, and POST /store-api/backups answers 507 or 500 when backup.dir accepts no new file.
- **BREAKING** API: SQL compares INTEGER and REAL values by their exact value in every WHERE, IN and JOIN ON comparison, so an integer beyond 2^53 stored in a REAL column is found only by the value it was stored as; a REAL value against an INTEGER column or primary key and a REAL column joined to an INTEGER column no longer answer 400.
- **BREAKING** API: JSON number indexes keep the exact value of every number; until a JSON domain with a number index is re-indexed once after the update, `$eq` on a number field misses documents written before the update and `total` may count documents deleted since.
- **BREAKING** API: PUT /store-api/json/{domain}/documents/{key} and POST /store-api/json/{domain}/documents answer 400 to a document nested deeper than 121 levels of arrays and objects, and POST /store-api/json/{domain}/bulk and a restore count such a document as failed.
- **BREAKING** API: `CREATE TABLE` and `ALTER TABLE ... ADD COLUMN` answer 400 to REFERENCES on a KVREF or JSONREF column; existing tables and backups keep working.
- Stopping the server cancels running backups, restores and re-indexes before it flushes the data; start them again after the restart.
- **BREAKING** API: uploads, restores and backup details refuse an archive with a line longer than the server's key and value size limits allow or a manifest line over 64 KiB.
- A backup warns when it holds a line longer than the server's size limits allow.
- **BREAKING** A start stops with exit code 5 and names the entry when an entry of the relational catalog or one of its id counters cannot be read; the cleanup of dropped tables no longer deletes the rows of such a table.
- **BREAKING** A start stops with exit code 5 and names the file when a manifest, a value log or an SSTable file of the data directory is missing or damaged.
- **BREAKING** A start stops with exit code 5 and names the record when a user, permission, OAuth, domain or JSON index record cannot be read and cannot be rebuilt from another source; an engine's domain record of an active domain and configured admins are rewritten with a warning.
- **BREAKING** A start stops with exit code 5 and names the file when a write-ahead log misses a segment, holds records out of order or a key of no domain, or a log or manifest holds an LSN above the highest one a log can reach; --migrate-shards stops the same way on a missing segment or a key of no domain.
- **BREAKING** Checksums over SSTables, values and manifests report damaged data with its file; a start stops on it with exit code 5.
- **BREAKING** Write-ahead log records carry a checksum: a start after a crash skips a write the crash cut off, and a damaged record stops the start with exit code 5.
- **BREAKING** A start stops with exit code 5 on a write-ahead log of a newer version and names it as such, before it changes the log.
- A crash after a failed save of a manifest no longer loses confirmed writes.
- The value log cleanup no longer loses stored values when it cannot read an SSTable for a moment, for example with too many files open.
- With `lsm.vlog_inline_threshold = 0`, keys with an empty value stay readable after a value log cleanup.
- Admins from [[auth.admins]] keep their creation time across restarts.
- Files and shard directories that only resemble the server's own are left alone, and SSTable and value log numbers no longer wrap around; a conversion that would need a too high value log number stops the start with exit code 5.
- **BREAKING** A second LuraDB process stops at the start when its config shares a data directory with a running one: the system directory, a write-ahead log directory, the directory of a value log or an SSTable directory.
- **BREAKING** The start stops when its account cannot write to an existing data directory of a disabled engine.
- **BREAKING** A LuraDB server stops at the start when another process serves its Unix socket or SHM registration socket, or when it cannot tell.
- At shutdown, LuraDB removes a socket file only while it is still the socket the server created.
- Startup errors about the SHM registration socket name shm.registration_socket_path.
- **BREAKING** The SHM registration socket must differ from the Unix socket also through symbolic links and "..".

### Security

- Upgraded rustix to 1.1.6, resolving RUSTSEC-2026-0486.
- Upgraded url to 2.5.9, resolving RUSTSEC-2026-0592.
- Upgraded serde_json to 1.0.157, resolving RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.
- Upgraded pin-project-lite to 0.2.19, replacing a yanked release.
- **BREAKING** The server refuses to start when an [[auth.admins]] entry has an invalid or duplicate name, the name of a user with the User role, a key shared with another entry or a user, a key shorter than 32 characters or the install placeholder as its key.
- **BREAKING** The container refuses to start with a LURADB_ADMIN_KEY shorter than 32 characters or with characters other than A-Z a-z 0-9 _ - . ~ +.
- A parse error in the config file names the line and column without quoting the line.
- Lock files of the data directories are created with mode 0600 and never through a symbolic link.

## [0.7.1] - 2026-11-09

### Security

- Upgraded rmcp to 3.9, resolving RUSTSEC-2026-0462.

## [0.7.0] - 2026-11-09

### Changed

- **BREAKING** API: with `server.swagger_enabled = true`, the Swagger UI, its assets and `/api-docs/openapi.json` are served without an API key also when `auth.enabled = true`; the API calls made from the UI still need one.
- Default of `lsm.max_key_length` raised from 256 to 512; a `domains.max_user_key_length` that does not fit into `lsm.max_key_length` minus the 19-byte internal domain prefix is capped with a startup warning (256/256 → 237-byte keys).
- **BREAKING** API: Table import suffixes column names that are LuraSQL keywords with `_` and rejects a keyword as table name.
- **BREAKING** API: one domain API for every engine: `POST`, `GET` and `DELETE /store-api/domains…` create, list, describe and delete a domain that holds keys, documents and tables alike; the domain endpoints under `/store-api/json/` and `/store-api/rel/` are removed.
- **BREAKING** API: `require_conditional_writes` of a domain is an object `{"kv": bool, "json": bool}` in requests and responses; `document_count` is gone from the domain object.
- **BREAKING** API: a domain that is being deleted answers 410 on its key-value routes instead of 404; the domain list shows active domains only.
- **BREAKING** API: `domain_created`, `domain_deleted` and `domain_purged` come once per domain and carry no `engine` field; a restore with `replace` sends no domain events.
- **BREAKING** API: the MCP tools `list_domains`, `describe_domain` and `create_domain` take no `engine`; `unavailable_engines` is gone from `list_domains`.
- **BREAKING** API: the domain name rule of `[domains]` (`max_name_length`, default 50) applies to every engine; the name `domains` is allowed.
- **BREAKING** API: a restore with `replace` replaces only the engines the archive holds and keeps the domain and its permissions.
- **BREAKING** API: `domains.default_domain` names the default domain of every engine.
- **BREAKING** API: permissions name their engine with `engine` instead of `store_type`; a permission without `engine` covers the whole domain (keys, documents and tables), and a request with `store_type` answers 400.
- **BREAKING** API: a user holds either a permission on the whole domain or permissions on engines: one on the whole domain replaces the user's engine permissions on that domain, one on an engine splits a whole-domain permission into one per engine first.
- **BREAKING** API: `DELETE /store-api/auth/users/{name}/permissions/{domain}` without `engine` removes every permission of the user on the domain instead of the key-value one; `GET /store-api/auth/users` lists `engine` instead of `store_type`, absent for whole-domain permissions.
- **BREAKING** API: deleting a domain deletes the permissions on it; a restore with `replace` keeps them.
- The first start after the update merges the domains of the three engines into one domain per name.
- Backup archive format 3: domain lines carry `require_conditional_writes`; archives of formats 1 to 3 restore.
- `json.lsm.max_key_length` and `rel.lsm.max_key_length` are raised with a warning instead of a startup error when too short for `domains.max_name_length`; `domains.max_name_length` above 438 is a startup error.

### Fixed

- Startup rejects zero intervals, zero channel capacities, an invalid `server.swagger_url`, an unknown `log.rotation` and an unusable `log.path` instead of hanging or panicking.
- **BREAKING** API: with `rel.enabled = false` the relational endpoints answer 503 as documented instead of 404.
- A backup schedule runs at most once per cron minute, also when the timer wakes early.
- **BREAKING** API: `lsm.max_value_size` now applies to single-key KV writes (413); deleting by prefix no longer fails with 500 for keys near the length limit.
- LuraSQL rejects `DISTINCT`, `GROUP BY`, `HAVING`, `UNION`, `EXCEPT`, `INTERSECT` and join types other than `LEFT JOIN` with a clear 400 instead of a misleading error.
- Startup rejects a `server.swagger_url` that would shadow the API or crash the router (/, /store-api, /health, /version, /api-docs/openapi.json, path placeholders) instead of starting a server that answers 404 to every request.
- Scheduled backups resume after the system clock is set back by more than five minutes, with a warning in the log, instead of staying silent until the clock catches up.
- `require_conditional_writes` of a domain survives backup and restore.

### Removed

- Config keys `storage.db_path`, `buffer_pool.pool_size` and `rate_limit.default_max_storage_bytes`; the server no longer creates the empty `luradb.db` page file. A `luradb.toml` that still sets them starts with a warning per key.
- **BREAKING** API: GET /store-api/config no longer reports these three keys.
- The background sweep that set links to a purged key-value or JSON part to NULL in stored rows (`rel.cross_engine_sweep_interval_secs`, `rel.cross_engine_sweep_batch_size`); such links still read as NULL while the part is purged and keep their stored value.

## [0.5.1] - 2026-11-03

### Added

- New `[multicore].cpu_offload_threads` config key caps concurrent CPU offloads (`0` = auto).
- The shipped luradb.toml documents every configuration key.
- Startup rejects out-of-range values for the remaining configuration keys.
- Startup warns about unknown configuration keys.
- New `[multicore].frontend_workers` config key.
- New `[multicore].reader_threads` and `[multicore].reader_queue_capacity` config keys.
- **BREAKING** API: GET /store-api/metrics reports an `shm` block with snapshot publish, skip and kicked-client counters.
- New `[shm].kick_blocking_client_after_secs` config key disconnects clients that keep the shared-memory snapshot from being updated (`0` = off).
- **BREAKING** API: KV keys carry an `ETag`; PUT, DELETE and PATCH …/null accept `If-Match` (412 on mismatch or a missing key) and `If-None-Match: *` (create only, 412 if the key exists).
- **BREAKING** API: domains created with `require_conditional_writes` reject unconditional single-key writes with 428.
- New `[storage].system_dir` config key sets the directory of the system store, which holds users, API key hashes and permissions apart from domain data.
- New `[storage].wal_queue_capacity` config key sets how many writes may wait for the storage thread.
- New `[multicore].shard_queue_capacity` config key.
- Multi-shard mode: `[multicore].shards` spreads domain writes over N engine threads; `0` keeps the count a data directory was written with, a new directory gets cores / 4 (at most 8).
- `luradb --migrate-shards N` changes the shard count of a data directory offline.
- The server refuses to start on a data directory that another LuraDB process uses.
- **BREAKING** API: Backups include relational domains (schema, rows, AUTOINCREMENT state); scope accepts `rel` and `rel:<domain>`.
- Built-in MCP server with OAuth sign-in (opt-in, `[mcp]` config section).
- `storage.wal_max_size` caps the write-ahead log of each engine (default 256 MiB); the shards holding the oldest segment flush and the segment is dropped when the cap is reached, and a segment open for five minutes is closed the same way.
- The server watches free disk space and its own memory use; below configurable thresholds it logs a warning, then refuses writes with 507 and `Retry-After` while reads continue, and resumes on its own; while memory is short it flushes its MemTables and returns free heap to the kernel. `GET /health` reports `degraded` with the states in a new `resources` field, and `GET /store-api/metrics` carries the numbers and paths in its `resources`.
- `[resources]` settings `disk_free_warn`, `disk_free_block`, `disk_free_resume`, `memory_budget` take sizes and percentages.
- `GET /health` reports `degraded` with a new `io` field (`failures`) while writes of a data file keep failing, and `GET /store-api/metrics` names the file in its `io` (`path`, `failures`).

### Changed

- **BREAKING** Format: the write-ahead log path is now a directory of segments; earlier versions cannot open a data directory written by this version.
- The write-ahead log of each engine is kept in 64 MiB segment files under the configured path; full segments are deleted once their contents are in the data files, with no copying and no write pause.
- **BREAKING** Format: the write-ahead log header now records the starting sequence number; data directories opened by this version cannot be opened by earlier versions.
- Recovery after a crash replays only the write-ahead log entries that are not yet in the data files, streaming them with bounded memory.
- Write-ahead log sequence numbers continue across restarts instead of starting at 1 after a clean shutdown.
- `POST /oauth/register` on the MCP listener answers a missing or wrong Content-Type and malformed JSON with a JSON error (400, `invalid_client_metadata`).
- With `mcp.public_url` under a path, the MCP listener also serves its OAuth metadata at the RFC 8414 and RFC 9728 well-known paths.
- The MCP tool `kv_get` returns a value exactly as stored, as `{"value": …}` with `null` for a NULL key and base64url for non-UTF-8 values.
- The MCP listener limits OAuth client registrations per client IP and to 10 redirect URIs of up to 2048 characters; registrations never used to sign in expire after a day.
- The Debian package no longer starts the service on first install and prints where the config lives and how to start it; upgrades restart the service only if it is running.
- Relational domains follow the `[rate_limit]` defaults instead of a fixed 1000 reads/500 writes per second.
- Building the SHM snapshot of a domain larger than the data buffer no longer holds the whole domain in memory.
- Long scans, queries and imports no longer block concurrent small requests; CPU-heavy parsing runs off the engine thread.
- SHM snapshots are only rebuilt after data changes, cutting tail latency of small requests on idle servers.
- The SHM command dispatcher wakes on a per-client doorbell passed with the registration reply instead of a 10 µs idle sleep loop.
- Key listings, counts and queries no longer read unrelated recent writes.
- Key listings, counts and queries no longer read unrelated on-disk entries.
- The read path is thread-safe: readers see one consistent version of an engine's sources, and the block cache is striped.
- HTTP and TLS termination run on a multi-threaded frontend runtime; the storage engines stay on a dedicated engine thread.
- **BREAKING** API: requests on one connection are processed in order, HTTP/2 included — a connection serves one stream at a time, so clients need several connections for parallelism.
- Short reads are served on the connection thread; long reads run on a multi-threaded reader pool and writes stay on the engine thread.
- **BREAKING**: Requires Linux kernel 6.1 or newer; the server refuses to start on older kernels.
- **BREAKING** API: a failed `If-Match` on a JSON document answers 412 instead of 409 (also for a missing document), every 412 carries the `ETag` of the current version, and `If-Match` may be combined with `If-None-Match: *` (If-Match is checked first).
- Auth records move to the system store on first start (automatic, one-way; a downgrade needs a backup restore).
- The storage thread always runs; all write-ahead logs (KV, JSON, relational, system) are written by it with shared group commit.
- `io_engine.enabled` now only toggles registered buffers.
- Write-ahead log format v2 (LSN-framed); existing logs are upgraded automatically on first start (one-way — a downgrade needs a backup restore).
- The storage thread syncs the write-ahead logs of several engines in parallel instead of one after another.
- **BREAKING** API: 503 Service Unavailable with Retry-After when the server is overloaded.
- Data directory layout: engine files move into shard_0/ on first start (automatic, one-way).
- **BREAKING** API: `GET /health` reports per-shard status and answers 503 with status `degraded` when a shard does not respond.
- **BREAKING** API: `GET /store-api/metrics` answers 503 while a data shard is not running.
- **BREAKING** API: Watch/event stream ids carry the shard in their epoch; existing cursors resync once after the upgrade.
- `[io_engine].enabled` has no effect with more than one shard.
- SHM snapshots are published from a consistent cut across all shards.
- **BREAKING** API: Backup archives use manifest format v2 (shard count, LSN cut); v1 archives remain restorable.
- The storage hub submits writes for other log files while a commit is still in flight.
- **BREAKING** API: domain listings return the domains the API key has permissions on instead of 403 for non-admin keys; JSON and relational domain details are readable with a domain permission.
- A failed fsync of the write-ahead log or value log stops the service with exit code 3 so the next start recovers from the write-ahead log; a start without room to recover exits with code 4, and the systemd unit does not restart after it.
- **BREAKING** API: writes during a disk or memory shortage answer 507 Insufficient Storage instead of 500.
- A start on a volume below the block threshold but with room for the recovery now starts with writes refused instead of exiting with code 4.
- Compaction merges SSTables as a stream and writes one output file at a time; its memory no longer grows with the size of its inputs.
- Compaction writes each data block as soon as it is complete; a compaction holds one block, the index and the Bloom filter of the file it is writing, not the whole output file.
- A data write that fails with a read-only file system, or three times in a row with another I/O error (a full disk or quota does not count), stops the service with exit code 3 so the next start recovers from the write-ahead log; the flush retries once a second instead of ten times, logs its error once and then every 60th time, and leaves no temporary files behind; the start removes temporary files an earlier run left.
- A failed sync of a newly written SSTable counts like a failed write: `/health` reports it as degraded, and the third in a row stops the service with exit code 3.

### Removed

- **BREAKING** API: GET /store-api/config no longer reports the removed configuration keys.
- 72 undocumented tuning keys are no longer configurable; their former defaults are fixed.

### Fixed

- `luradb --migrate-shards` no longer warns about a missing old layout when the config names the data directory both absolutely and relatively.
- Snapshot reads no longer miss an older version when the key is a prefix of another key or contains bytes above 0xFD.
- Point reads no longer slow down with the size of newer SSTables that do not hold the key.
- Reads no longer miss keys while a MemTable flush or a compaction installs its result.
- Reads no longer fail or return stale values when vLog garbage collection overlaps a MemTable flush or a compaction.
- `expand` no longer returns `null` for a reference whose target was compacted away during the query.
- Disabling the JSON engine no longer permanently clears JSON references in relational tables.
- Startup detects data paths that point to the same location through different spellings or symlinks.
- `lsm.memtable_size_threshold` and the `memtable_size_bytes` metric now measure actual bytes instead of an entry-count estimate.
- The TTL sweeper no longer discards a write that races with it on the same key.
- A write that ties with a TTL sweeper tombstone is no longer lost once both are compacted.
- Value log generations are no longer dropped while a memtable a failed flush handed back still points into them.
- Shutdown saves the manifest before it truncates the WAL, so a flush whose manifest save failed is no longer lost.
- Deleted or expired keys no longer reappear with an older value after compaction.
- Small requests wait less behind concurrent key listings.
- A failed write-ahead log append no longer leaves its partial bytes behind the log's end.
- A write-ahead log whose cleanup after a failed append also failed is cut on the next start, before recovery reads it.
- A write admitted just before its KV domain was deleted is refused with 410 instead of leaving an orphaned key.
- Writes no longer stall for minutes while the SHM snapshot of a large domain is built.
- A restore that replaces a KV or JSON domain no longer clears links to it from relational tables.
- **BREAKING** API: `POST /store-api/domains` answers 400 instead of 500 for an invalid domain name.
- **BREAKING** API: the schema of `default` in the table description now allows the scalar and null values the server returns.
- `--migrate-shards` stops instead of skipping JSON or relational data it cannot find at the configured paths.
- JSON search no longer returns documents that stopped matching the filter while the search ran; results and `total` come from one consistent state.
- The value log, new data files and their directories are synced before the write-ahead log is cleared at start and stop and before compaction or value-log cleanup delete old files, so a power loss loses no confirmed write.
- A flush syncs its directory before the manifest names the new data file, so a power loss right after a flush no longer prevents the next start.
- Each write-ahead log is cut back once it reaches 64 MiB, so it no longer grows until the next restart.
- Recovery reads the write-ahead log buffered and replays it many times faster.
- Value log cleanup no longer counts values still in MemTables as dead, so it no longer copies the whole value log on pure inserts without freeing anything.

### Security

- Upgraded rustls to 0.23.45+, resolving RUSTSEC-2026-0285.
- Upgraded rustls to 0.23.46+, resolving RUSTSEC-2026-0346 to RUSTSEC-2026-0349.
- Upgraded rustls-webpki to 0.103.16+, resolving RUSTSEC-2026-0382.
- Upgraded tokio to 1.54.1, resolving RUSTSEC-2026-0386.
- Reusing an OAuth authorization code on the MCP listener revokes the tokens issued from it; tokens issued for a previous `mcp.public_url` are no longer accepted.
- The MCP sign-in page counts failed sign-ins per IPv6 /64 prefix instead of per address.

## [0.4.0] - 2026-08-29

### Added

- API: added `POST /store-api/rel/{domain}/tables/from-file` — creates a relational table from an uploaded CSV/TSV file with inferred column types (`INTEGER`/`REAL`/`BOOLEAN`/`TIMESTAMP`/`TEXT`) and imports its rows, reporting `imported`/`failed`/per-row errors like the JSON bulk load; new `[rel].import_body_limit_bytes` config key (default 64 MiB).

- **BREAKING** API: `GET /store-api/auth/users` responses now include a `permissions` array per user (`{domain, store_type, access}`), mirroring the write-endpoint vocabulary.
- **BREAKING** API: added `GET /store-api/auth/whoami`, returning the caller's identity (`{name, role}`) for any authenticated caller — not admin-only. `role` is `"Admin"`, `"User"`, or a pseudo-role (`"TrustedPeer"`, `"Disabled"`).
- **BREAKING** API: added `GET /store-api/kv/{domain}/keys/{key}/meta`, returning a key's TTL expiry and last-modified time (`{expires_at, last_modified_at}`) without reading its value. `GET /store-api/kv/{domain}/keys/{key}` now also carries an `X-Expires-At` response header when the key has a TTL.
- **BREAKING** API: added `GET /store-api/kv/{domain}/count` (optional `?prefix=`) and `GET /store-api/rel/{domain}/tables/{table}/count`, each returning `{"count": N}` — a full key/row scan, same cost as listing.
- **BREAKING** API: `GET /store-api/kv/{domain}/watch` SSE events now carry an `id:` field, and the endpoint accepts `Last-Event-ID` (header, takes precedence) or `?last_event_id=` (query) to resume gaplessly from an in-memory replay ring; a new `reset` event type is emitted whenever gapless resume can't be guaranteed (window exceeded, server restart, or a lagged consumer). New `[lsm].watch_replay_buffer_size` config key controls the ring size (`0` disables resume).
- **BREAKING** API: added `GET /store-api/events`, an SSE stream of lifecycle/DDL events across the KV, JSON and relational engines (domain created/deleted/purged; rel table/view/index DDL; JSON index DDL) — admin-only, no per-key data events. Same `id:`/`Last-Event-ID`/`reset` resume mechanism as the KV watch, with its own tag and sequence. New `[events]` config section (`channel_capacity`, `replay_buffer_size`).
- **BREAKING** API: `PUT /store-api/json/{domain}/documents/{key}` now supports create-only writes via `If-None-Match: *`, answering `412 Precondition Failed` if the document already exists; only the literal `*` is supported, and combining it with `If-Match` answers `400`.
- **BREAKING** API: added `DELETE /store-api/kv/{domain}/keys?prefix={p}&contains={s}`, deleting every matching key in one atomic write batch and returning `{"deleted": N}`; `prefix` is required and non-empty (a domain-emptying request still needs the admin-only domain delete), and a selection over the new `[domains].max_bulk_delete_keys` limit (default 10,000) answers `413` with nothing deleted.
- **BREAKING** API: `POST /store-api/json/{domain}/documents`, `PUT /store-api/json/{domain}/documents/{key}`, and `GET /store-api/json/{domain}/documents/{key}` now document their response body as `DocumentResponse` (`_key`, `_version`, plus the document's own fields) in the OpenAPI contract — the JSON returned on the wire is unchanged.
- **BREAKING** API: `GET /store-api/metrics` now includes an `engines` block (`kv`/`json`/`rel`), each with `read_ops`, `write_ops`, `read_latency_us_p50/p95/p99`, `write_latency_us_p50/p95/p99`, and `window_secs` — per-engine op counts and latency percentiles over the rolling metrics window, alongside the existing KV-only `domains[]`.
- Optional CORS support via the new `[cors]` config section — an opt-in `CorsLayer` (exact origin allow-list, or `"*"`) lets browser clients call the API directly without a proxy in front; off by default.
- **BREAKING** API: added `GET /store-api/config`, returning the effective configuration of the running process (`config_path`, `config_file_loaded`, `config`) — admin-only; the admin API key is redacted from `config`, everything else is the same field names as the TOML file.
- Startup now fails fast when `max_value_size` or `max_key_length` of any engine's `[lsm]` block exceed the WAL recovery field cap — previously such a config wrote WAL records that only failed the *next* restart's recovery.
- **BREAKING** API: JSON document-store OpenAPI contract now documents `410 Gone` on all document/index/search/bulk/reindex routes, `If-Match` as a header parameter on `PUT`/`DELETE …/documents/{key}`, the `ETag` response header on `GET …/documents/{key}`, `DocumentListResponse`/`SearchResponse` document lists typed as `DocumentResponse[]`, and `text/plain` string bodies on every 4xx/5xx response in the JSON API.
- **BREAKING** API: every documented 4xx/5xx error response across the rest of the REST API (KV, domains, relational store/browse/rows, auth, backup/restore, logs, metrics, global events) now documents its body as a `text/plain` string in the OpenAPI contract, same as the JSON API above — wire format unchanged, previously undocumented; a new contract test enforces this on every current and future route.
- **BREAKING** API: `POST /store-api/json/{domain}/documents` and `PUT /store-api/json/{domain}/documents/{key}` now reject a top-level `_key`, `_version`, or `_content` field in the request body with `400` — these are reserved store-metadata names that a document could previously carry but never actually round-trip through: shadowed by the same-named metadata on every read, and unsafe across NDJSON export/re-import. `POST /store-api/json/{domain}/bulk` (and restore, which shares the same import path) now counts such a line as a per-document import error (`failed`/`errors`) instead of importing it; nested occurrences (e.g. `{"a": {"_key": 1}}`) are unaffected, and documents written before this change stay stored and readable as before.
- Releases now ship a machine-readable `changelog.json` asset alongside the existing changelog notes.

### Security

- Rel: LIKE matching no longer allocates a table sized by pattern × text length.
- Rel: pathologically self-similar LIKE patterns now abort with an error instead of monopolizing a CPU core per row.
- Auth: rotating an API key now immediately invalidates the previous one — it used to stay valid in the cache until a second restart.
- **BREAKING** Rel: cross-engine KVREF/JSONREF links now require read access to the target KV/JSON domain. `/sql` expand of a column the caller can't read now returns `null` instead of the resolved value; INSERT/UPDATE (via `/sql` or row writes) with such a link now answers 403 instead of succeeding or 409.
- The server refuses to start with authentication disabled on a non-loopback bind — a config without `[auth]`, or a bind to `0.0.0.0`/`::` with `auth.enabled = false`, previously started silently with unauthenticated, network-wide access.
- **BREAKING** API: the Swagger UI and `/api-docs/openapi.json` now require a valid API key when `auth.enabled = true` (previously open regardless — the same server-version fingerprint that `GET /version` was hardened against was still readable from the OpenAPI contract). `server.swagger_enabled` now defaults to `false`.
- The Docker try image no longer embeds a generated admin key in an image layer — the key is now generated in the running container on first start instead.
- Rel: a CSV/TSV import with a huge column header no longer stalls the whole server — the column limit is now enforced before the header is processed.

### Changed

- **BREAKING** API: `POST /store-api/auth/users/{name}/permissions` now checks domain existence for `json`/`rel` store types when their engine is active — a missing domain now answers `404` (previously `200`), matching the existing `kv` behavior. New opt-in query parameter `?allow_missing=true` skips the existence check for all three store types (pre-provisioning), now including `kv` for the first time; domain name validation (`400`) applies to `json`/`rel` unconditionally and to `kv` only when `allow_missing=true`.
- **BREAKING** `server.bind_address` now defaults to `127.0.0.1` (previously `0.0.0.0`). Only affects a start without a config file, or one that omits `bind_address`; both shipped configs (`luradb.toml`, `packaging/luradb.toml`) already bind loopback explicitly.
- **BREAKING** API: `GET /store-api/kv/{domain}/keys` now returns a paginated envelope (`{keys, total, offset, limit}`) instead of a bare array, and accepts new `contains`, `limit` (default 1000, max 10000), and `offset` query parameters.
- JSON document writes on different keys no longer serialize behind one engine-global lock.
- KV: expired keys are now removed proactively and emit a `delete` event — a background TTL sweeper tombstones them instead of leaving them to the next compaction, so watch subscribers see the expiry and the space comes back earlier. New `[ttl_sweeper]` config section (`enabled`, `interval_secs`, `batch_size`); `enabled = false` restores the previous purely lazy behavior.

### Fixed

- SSTable: a corrupted bloom filter block (empty bit array with a non-zero hash count) fails with an error instead of a panic.
- LSM: shutdown with a failed flush no longer truncates the WAL.
- LSM: startup fails loudly instead of silently skipping an unopenable SSTable.
- LSM: a restarted engine now seeds its clock from the recovered WAL and manifest — after a backwards system-clock step it no longer hides existing data or buries a rewritten key under its older version.
- LSM: a concurrent flush/compaction/GC save can no longer persist a stale manifest.
- LSM: a corrupt WAL length field fails recovery instead of allocating up to 4 GiB.
- Rel: a `SELECT … LIMIT` without ORDER BY no longer returns a short page when concurrent inserts land in the capped scan window.
- Rel: reads resolve their candidate rows against the statement snapshot on every access path, so concurrently deleted rows no longer vanish mid-query and the unindexed-join budget counts only visible rows.
- LSM: a MemTable rotation can no longer strand an in-flight write's older version above a newer one, which made reads return stale data.
- KV: watch events are now emitted after the write is applied, narrowing the window in which a delete racing a concurrent set broadcasts a state that never becomes visible.
- LSM: the `/metrics` fields `compaction_runs`, `janitor_runs` and `memtable_size_bytes` report real values instead of constant zero.

## [0.3.1] - 2026-08-13

### Fixed

- KV: a TTL of `n` seconds now holds for at least `n` seconds. Expiry stamps are whole seconds and the sub-second remainder was dropped, so entries expired up to a second early — a 1-second TTL could be gone within milliseconds.

## [0.3.0] - 2026-08-13

### Added

- API: logical backup & restore — consistent NDJSON export per scope (`all`, engine, single domain) with on-demand jobs, cron schedules with retention, download/upload, and restore with optional domain remapping (admin-only, opt-in via `backup.enabled`). Covers the KV and JSON engines only — relational data is not included yet.
- API: read-only log access — `GET /store-api/logs` (tail with `lines`/`q`/`file`) and `GET /store-api/logs/files` (file listing), admin-only, opt-in via `log.http_access`.
- `packaging/docker/`: Docker try-setup (Dockerfile, compose.yaml, entrypoint) that installs a user-provided `.deb` from `target/debian/` to run LuraDB via `docker compose up -d` without a Rust toolchain or Linux host.

### Fixed

- API: `/health` now reports the crate version (previously hardcoded `0.1.0`).

## [0.2.1] - 2026-08-12

### Security

- Replaced the retired `rustls-pemfile` dependency with `rustls-pki-types` PEM loading (RUSTSEC-2025-0134).

## [0.2.0] - 2026-08-12

### Added

- Native HTTPS listener: separate port, opt-in (`server.tls_enabled`).

### Security

- Upgraded rkyv to 0.8.17+, resolving RUSTSEC-2026-0235 and removing the scan exception.

### Changed

- **BREAKING** on-disk format: stores written by v0.1.1 or earlier are incompatible and must be rebuilt.
- API: OpenAPI descriptions and CLI help text are now in English (previously partly German).

### Fixed

- vLog GC no longer loses values that were only MemTable-resident or written concurrently.
- vLog GC now waits for in-flight writes before collecting, closing the last liveness window.
- SSTable: corrupted block handles fail with an error instead of a panic.
- API: `PATCH /store-api/kv/{domain}/keys/{key}/null` now sets a real null value state instead of deleting the key: the key stays registered and listed in scans, `GET` answers `204 No Content` (previously a wrong 404), and only `DELETE`/TTL expiry remove it. **Breaking** status-code Change.
- Storage-thread vLog I/O now validates the generation, and the active generation is routed through the thread after restart.

## [0.1.1] - 2026-08-11

### Security

- Security scans: RUSTSEC-2026-0235 (rkyv 0.7) ignored as not exploitable in LuraDB.

## [0.1.0] - 2026-07-18

### Added

- Initial release of the LuraDB server: key-value, JSON document, and slim-relational engines behind a single REST API, with token-based authentication, TLS/reverse-proxy support, and a Debian package with systemd integration.

### Security

- Removed the unmaintained `bincode` 1.x dependency (declared but unused) and dropped `proc-macro-error` by upgrading utoipa to 5 — resolves the RUSTSEC-2025-0141 and RUSTSEC-2024-0370 scan exceptions.

[unreleased]: https://github.com/hwein/luradb/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/hwein/luradb/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/hwein/luradb/compare/v0.5.1...v0.7.0
[0.5.1]: https://github.com/hwein/luradb/compare/v0.4.0...v0.5.1
[0.4.0]: https://github.com/hwein/luradb/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/hwein/luradb/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/hwein/luradb/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/hwein/luradb/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/hwein/luradb/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/hwein/luradb/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/hwein/luradb/releases/tag/v0.1.0
