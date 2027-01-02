# Installing LuraDB (Debian package)

## Requirements

Linux kernel 6.1 or newer: LuraDB's io_uring rings use `DEFER_TASKRUN`. On an older kernel the service does not start and logs `LuraDB requires Linux kernel 6.1 or newer (io_uring DEFER_TASKRUN)`. Check with `uname -r`.

## Building the package

```sh
cargo deb
```

Produces `target/debian/luradb_<version>-1_amd64.deb`. Requires `cargo-deb` (`cargo install cargo-deb`) and `dpkg-dev` (`sudo apt install dpkg-dev`) to be installed.

## Installing

```sh
sudo apt install ./target/debian/luradb_*.deb
```

`apt` resolves the runtime dependencies automatically. On first install, the following happens:

- The system user `luradb` is created (no login, no home directory).
- `/etc/luradb/luradb.toml` is owned by `root:luradb`, mode `640` (contains the admin API key).
- A random admin API key is generated (see below).
- The systemd service is enabled but not started, so you can review the config (bind address, data paths, admin API key) before LuraDB first runs and creates its data files. A notice at the end of the install says where the config lives and how to start.

Start the service once the config is ready (being enabled, it also starts on the next boot):

```sh
sudo systemctl start luradb
```

## Service status & logs

```sh
systemctl status luradb
journalctl -u luradb
journalctl -u luradb -f    # follow live
```

Stopping the service cancels running backups, restores and JSON re-indexes first: a backup removes its partial file, a re-index keeps the index entries it wrote so far, and a restore is reported at the next start like one a crash interrupted, unless it stopped before it changed any domain. Start them again after the restart. The log names each job the stop waits for.

## Reading the admin API key

```sh
sudo grep api_key /etc/luradb/luradb.toml
```

The key starts with `lura_`. It is generated only on first install (placeholder `@GENERATED_ON_INSTALL@`) and stays unchanged across updates and reinstalls. A key you set yourself needs at least 32 characters; to change it, edit `api_key` and restart the service.

## Smoke test

```sh
curl -fs http://127.0.0.1:3000/health
```

## Changing the config

```sh
sudoedit /etc/luradb/luradb.toml
sudo systemctl restart luradb
```

`luradb.toml` is a dpkg conffile: local changes survive updates (dpkg prompts on conflicts between a local change and the new package version).

Disabling authentication (`auth.enabled = false`) only starts if `server.bind_address` is loopback (`127.0.0.1` / `::1`) — binding wider than loopback with auth off is refused at startup, so an unauthenticated listener can never end up reachable from the network. Enable auth, or keep the bind on loopback.

## Multicore

LuraDB spreads its domains over several data shards; each shard is one thread with its own storage engines. Reads of a domain scale across cores (the connection threads and the reader pool); the writes of one domain run on exactly one core, so write parallelism is at most the number of domains written at the same time.

The `[multicore]` keys size each part; `0` is automatic:

- `frontend_workers`: cores / 6, 2 to 4 (1 below 4 cores).
- `shards`: the count an existing data directory was written with; for a new one cores / 4, 1 to 8.
- `reader_threads`: cores − 2 − frontend workers − shards, at least 1.

On 12 cores with a new data directory that is 2 frontend workers, 3 data shards and 5 reader threads; the start log (`journalctl -u luradb`) reports the split and the memory of each shard.

Memory: the block cache of each engine (64 MiB) is split evenly across the shards; the MemTable threshold (`lsm.memtable_size_threshold`) applies per engine and shard, so MemTable memory grows to engines × shards × threshold (plus MemTables being flushed).

The shard count belongs to the data directory: with `shards = 0` the service keeps the count the data was written with, also after an upgrade or a move to a host with another core count; a different count set explicitly refuses the start. Only the migration tool changes it.

## Changing the shard count

After an update the service keeps the shard count the data directory was written with. If this host would use a different count, the start log (`journalctl -u luradb`) warns and prints the migration command.

The migration tool rewrites the data directory for another number of data shards, more or fewer, down to 1. It works offline, on a stopped service, and moves the key-value, JSON and relational data alike:

```bash
sudo systemctl stop luradb
sudo -u luradb sh -c 'cd /var/lib/luradb && exec /usr/bin/luradb --config /etc/luradb/luradb.toml --migrate-shards 4'
sudo systemctl start luradb
```

- Relative paths in the config count from the current directory, and the service runs in `/var/lib/luradb`; run the tool from there, as above, or it does not find the JSON and relational data and stops without changing anything.
- The service must have been shut down cleanly. If the tool reports writes that are not flushed yet, start the service once, stop it again and rerun the tool.
- It refuses to run while a LuraDB process uses the data: the service keeps a lock file named lock in each directory that holds its data (system_dir and its wal and sstables, each write-ahead log directory, the directory of each value log, each SSTable directory, and the shard_<k> directories in the last two) for as long as it runs. A second LuraDB process whose config shares one of these directories does not start, and the tool runs only while the service is stopped.
- It needs free disk space for a second copy of the data next to the first: the new layout is built in a `migrate_<timestamp>/` directory inside each data directory and only then moved into place. The old layout is removed once the move has finished.
- Leave `shards = 0` in `[multicore]`, or set it to the new count; any other explicit value refuses the start.
- If the tool stops while it moves the new layout into place, the service refuses to start with "shard migration incomplete — rerun the migration tool"; running the same command again finishes the change. A tool stopped earlier leaves the old layout in place.
- The tool converts stores of the previous data format like the first start after an update, one way and also if it stops later; see "Update". It converts the system store before it builds the new layout and every other store when it copies it, so have the room named there on top of the room for the second copy. Without room for the conversion the tool stops with exit code 4 before it changes any data; it does not check the room for the second copy.
- On a data directory of an earlier LuraDB version it checks the free space for converting every store it may rewrite, those of disabled engines included, converts each store it rewrites like the first start of this version, then marks the data directory with its data format; this also finishes a change of the shard count that an earlier version left incomplete. A store it does not rewrite is converted by the next start that opens it, that of a disabled engine by the first start with the engine enabled.
- It refuses data of a newer data format with exit code 5, before it changes anything.
- --migrate-shards also opens the stores of a disabled engine that holds data. A missing or damaged file of any store ends the tool with exit code 5 before it moves anything, see "Data the start cannot use"; put the file back, turning the engine off does not help here.
- Backups are not affected: an archive restores into any shard count. Write-ahead-log positions (`lsn_cut` in a backup manifest) go on across the change.

## Enabling HTTPS (quickstart)

LuraDB can terminate TLS itself, on its own port (`tls_port`, default `3443`), in parallel to the plain HTTP listener. This is a quick start with a self-signed certificate; for a certificate from a public or internal CA (e.g. via `certbot`), just point `tls_cert_path`/`tls_key_path` at those files instead — or keep operating behind a reverse proxy.

1. Generate a self-signed certificate:

   ```sh
   sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
       -keyout /etc/luradb/tls/server.key -out /etc/luradb/tls/server.crt \
       -days 365 -nodes -subj "/CN=localhost" \
       -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
       -addext "basicConstraints=critical,CA:FALSE"
   ```

2. Restrict access to the private key (LuraDB does not enforce this — it's on the operator):

   ```sh
   sudo chown root:luradb /etc/luradb/tls/server.key
   sudo chmod 640 /etc/luradb/tls/server.key
   ```

3. Enable TLS and restart:

   ```sh
   sudoedit /etc/luradb/luradb.toml   # tls_enabled = true
   sudo systemctl restart luradb
   ```

4. Test:

   ```sh
   curl --cacert /etc/luradb/tls/server.crt https://127.0.0.1:3443/health
   curl -k https://127.0.0.1:3443/health   # without pinning the self-signed cert
   ```

5. Certificate rotation has no hot-reload — replace the files under `/etc/luradb/tls/` and run `sudo systemctl restart luradb`. For a CA-issued certificate, keep it renewed there (e.g. via `certbot`), or continue terminating TLS at a reverse proxy instead.

## Enabling CORS for browser clients

Off by default — a plain config change, no restart quirks. A browser-based client running on a different origin (e.g. a web console) needs `Access-Control-*` response headers, or the browser blocks every response regardless of whether the request succeeded server-side.

```toml
[cors]
enabled = true
allowed_origins = ["https://console.example.com", "http://localhost:5173"]
```

`allowed_origins` takes exact origins (`scheme://host[:port]`, lowercase, no path/query) — or the single entry `"*"` to allow any origin. `"*"` does not weaken authentication: `Authorization: Bearer` is still required as usual, it only means the origin allow-list stops being an extra line of defense. Methods, headers and cache lifetime are fixed by the server, not configurable. Apply with:

```sh
sudoedit /etc/luradb/luradb.toml   # [cors] enabled = true
sudo systemctl restart luradb
```

## UDS access

Local clients can also reach LuraDB via the Unix domain socket `/run/luradb/luradb.sock` (mode `0660`, group `luradb`; the directory `/run/luradb` is created by systemd via `RuntimeDirectory=`). To grant another system user access:

```sh
sudo usermod -aG luradb <username>
```

Log in again for the group membership to take effect.

A second LuraDB service on the same host needs its own RuntimeDirectory= and its own socket paths: systemd removes a runtime directory, with every socket in it, whenever a unit using it stops. A server whose socket path another process still serves does not start.

## Disk and memory shortage

Once a second LuraDB reads the free space of every volume its data paths lie on (data files, write-ahead logs, log and backup directories; a hanging volume, such as an unreachable network mount, holds up nothing else: it keeps its last reading and the log shows a WARN line after five seconds) and its own anonymous memory (`RssAnon`), and compares them with `[resources]` in `/etc/luradb/luradb.toml`:

- **Warning:** a volume has less free space than `disk_free_warn` (default 15 % of the volume, at most 10 GB), or the memory reaches 80 % of `memory_budget`. The log shows a WARN line naming the volume or the memory, and `/health` answers 200 with `status: "degraded"` and the states in `resources`. An admin API key reads the volumes, paths and numbers from `/store-api/metrics`. Nothing is refused yet.
- **Writes refused:** a volume has less free space than `disk_free_block` (default 5 %, at most 2 GB), or the memory reaches 95 %. The log shows an ERROR line, repeated every minute while this lasts. Every write answers `507 Insufficient Storage` with `Retry-After: 5`, deletes, DDL, imports, restores and the write tools of MCP included; shared-memory clients get the same error. Reads, searches, SQL `SELECT`, `/health`, the metrics, backup downloads and deletions and sign-ins go on. A new backup runs only into a `backup.dir` on another volume above its warn threshold, and not while memory is short. Compaction and the cleanups of the value log and the write-ahead log go on and free space where they can; while memory is short, the server flushes its MemTables and returns free heap to the kernel, at once and every ten seconds.
- **Back to normal:** once every volume has more free space than `disk_free_resume` (default 10 %, at most 4 GB) and the memory is below 90 % for two seconds in a row, writes are accepted again, with an INFO line.

A delete does not free space at once: it writes a marker that compaction removes later. An open JSON export (`GET /store-api/json/{domain}/export`) keeps every version overwritten or deleted since it started, in the JSON domains of the same data shard, until the download ends or the connection closes. Faster ways out are deleting old backups (`DELETE /store-api/backups/{id}`), moving files off the volume or growing it. To cap the memory of the service on the system side as well, set `MemoryHigh=` in a drop-in (`sudo systemctl edit luradb`).

The service stops with its own exit code in three cases:

- **3:** the disk reported an error while making written data durable (`fsync`), or writes of a data file (write-ahead log, value log, SSTable) failed for good: at once on a read-only file system, otherwise at the third failure in a row of the same log, or of three flushes in a row, a failed `fsync` of a new SSTable included, a full disk or quota excepted. The log shows `data sync failed on <path>` or `data write failed on <path>`; until the stop, `/health` answers `status: "degraded"` and gives the failures in a row in `io`; `/store-api/metrics` names the file in its `io`. systemd starts the service again, and the start recovers every confirmed write from the write-ahead log. A write that failed with an error to the client may be there after the restart. Meanwhile, a failing flush or compaction logs its error once and then every 60th time, and a flush is retried once a second.
- **4:** at the start, a volume has less free space than the recovery or the conversion of an older data directory needs (`not enough free disk space to recover`). systemd does not restart the service; free space, then run `sudo systemctl start luradb`. A start below `disk_free_block` with room for the recovery does not stop: the service starts with writes refused (`507`) and reads going on. --migrate-shards also stops with exit code 4 when a volume lacks the room for the conversion; free space, then run it again.
- **5:** at the start, data the start needs is missing, unreadable or inconsistent (`unusable data in <path>: …`). systemd does not restart the service, and every further start stops the same way; the message names the file or record and the way out, see "Data the start cannot use". --migrate-shards also stops with exit code 5, see "Data the start cannot use".

The unit allows three starts within five minutes, manual ones included; after that systemd refuses further starts until `sudo systemctl reset-failed luradb`.

## Data the start cannot use

A start that finds data it needs missing, unreadable or inconsistent stops with exit code 5 instead of running without that data. The log and stderr show `unusable data in <path>: <what is wrong>; <way out>`. Until it stops, the start deletes no keys, documents or table rows; it does the housekeeping of every start, such as removing leftover temporary files, converting stores of the previous data format, taking over write-ahead logs, recording the shard count and creating the files of new stores. A start that stops over a user, permission or OAuth record has also brought the domain records of the engines in line with those of the system store, and dropped the records and permissions of domains whose deletion had finished. A data directory from before the shard directories also has its files moved into `shard_0/`. Over data of a newer data format or an unreadable data_format file the start stops before it changes anything.

Data of a newer data format (the file data_format, the header of a write-ahead log segment): start the LuraDB version that wrote it or a later one. This version cannot open it; it can restore a backup archive whose format it reads into a new data directory.

An unreadable data_format file: if this version or an earlier one last ran on the data directory, delete the file and start again; the start writes it anew. Otherwise start the version that last ran on it.

A relational catalog entry (the description of a table or view, or the counter a domain takes its table and index ids from) that cannot be read stops the whole server, also when only one domain is affected or a newer LuraDB version wrote the entry. The rows of the table stay on disk. There are two ways out. The unit allows three starts within five minutes, failed ones included: if systemd refuses one, run `sudo systemctl reset-failed luradb` and start again.

**(a) Run without the relational engine.** Keys and documents are served, the relational routes answer 503, and the files of the relational engine stay untouched.

1. If backup schedules are configured, remove their `[[backup.schedule]]` blocks, or copy the last backup that holds relational data out of `backup.dir`. While the engine is off, a backup with scope `all` holds no relational data either, and after `keep_last` runs of a schedule its older backups, the ones that still hold some, are deleted.
2. Set `enabled = false` under `[rel]` in `/etc/luradb/luradb.toml`.
3. Run `sudo systemctl start luradb`.

**(b) Restore backups into a server with a new data directory.** This needs a backup from before the damage. Backups are off by default; without such a backup only (a) remains. A backup that a running server took after the entry was damaged does not contain the table.

1. To keep the current keys and documents, start the service as in (a) with `enabled = true` under `[backup]`, and take a backup with scope `all` and `include_auth: true` (`POST /store-api/backups`). It holds keys, documents and users, but no relational data.
2. Stop the service: `sudo systemctl stop luradb`.
3. In `/etc/luradb/luradb.toml`, move every data path into a new directory under `/var/lib/luradb`, such as `/var/lib/luradb/restored`: each key keeps a file or directory name of its own there, for example `wal_path = "/var/lib/luradb/restored/luradb.wal"`. The unit lets the service write only below `/var/lib/luradb`. The keys are `wal_path`, `vlog_path`, `sstable_dir` and `system_dir` of `[storage]`, and `wal_path`, `vlog_path` and `sstable_dir` of both `[json]` and `[rel]`. The service creates the directory.
4. Under `[backup]`, set `enabled = true` and leave `dir` on the directory that holds the backups; a relative path counts from the working directory `/var/lib/luradb`. Remove the `[[backup.schedule]]` blocks until the restore is done: their retention works on the same directory and could delete the backup you are about to restore.
5. Set `enabled = true` under `[rel]` and run `sudo systemctl start luradb`. `GET /store-api/backups` lists the backups.
6. Restore the backup from before the damage: `POST /store-api/backups/{id}/restore` with `{"mode": "replace", "include_auth": true}`. Wait until `GET /store-api/restores/{id}` reports `complete`.
7. If you took a backup in step 1, restore it afterwards in the same way. It brings back the current keys, documents, users and permissions; of what was added or changed since the older backup, only the relational part is lost.
8. Delete the users and domains and revoke the permissions that were deleted or revoked since the older backup. The older backup brings them back, the users with their old API key, and the one from step 1 does not remove them. Without a backup from step 1, also rotate the API keys that were rotated since then and lower the permissions that were lowered: the older backup makes the old keys valid again and restores the old access.
9. Put the backup schedules back and restart the service. Delete the old data files once you have checked the restored data.

Users, API keys and permissions come along only with `include_auth`, set both for the backup and for the restore; it is off by default. The admins in `[auth]` come from the config.

When the message names a record (`<kind> record '<key>' cannot be read` or `JSON index definition '<key>' cannot be read`), the start found a user, permission, OAuth or domain record or the definition of a JSON index that it cannot read, for example because a newer LuraDB version wrote it. One such record stops the whole server.

- Two kinds of records never stop the start, because it writes them anew and logs a warning that contains `rewritten from`: an engine's record of a domain the system store holds as active and not as being deleted in that engine, and the user records of the admins in `[[auth.admins]]`.
- For a JSON index definition or a JSON domain record, `[json] enabled = false` starts the server without the JSON engine; for a relational domain record, `[rel] enabled = false` starts it without the relational engine. The warnings of (a) apply: while the engine is off, a backup with scope `all` does not hold its data, and after `keep_last` runs of a schedule the older backups that still hold it are deleted. To get the data back, follow (b), for the JSON engine with `[json]` in place of `[rel]`.
- For an OAuth record, `[mcp] oauth_enabled = false` starts the server without OAuth sign-in, and `[mcp] enabled = false` without the MCP listener. A token expires within 30 days and a client without a code within 24 hours; after that the start no longer reads the record, and OAuth can be switched on again. A client that was issued a code does not expire: leave OAuth off, or take a backup with scope `all` and `include_auth: true` while it is off and restore it into a new data directory as in (b), from step 2. Backups hold no OAuth records, so clients register and sign in again after the restore.
- For a user record there is a way out without a backup: add the user's name, the last part of the key in the message, with a new key of at least 32 characters under `[[auth.admins]]` and start the service, which writes the record anew, as an admin. Then remove the entry again and restart the service: the start deletes this admin together with the user's permissions, and you can create the user and its permissions again by hand.
- For a permission record, a key-value domain record and a domain record of the system store (`__sys:meta:domain:…`) there is no switch: follow (b) from step 2 with the newest backup from before the damage. Users and permissions come back with `include_auth`; without it, create them again by hand. Without a backup from before the damage, the server does not start on this data directory.

When the message names a manifest, a value log or an SSTable file, a store has lost that file or the file is damaged. A checksum mismatch in an SSTable, a value or a manifest is damage on the disk or in a copy; the ways out are the same as for a missing file. The start checks the manifest, that no value log which holds values of the SSTables is missing, the header of each value log and the index of each SSTable; damage to a value or a data block shows when it is read: the request answers 500 with the same message. A file the operating system refuses for another reason, such as missing permissions, ends the start with exit code 1 and its path instead. A value log generation whose number is too high to renumber stops the conversion of its store; remove the file if it does not belong to the store.

- Bring the file back first: if it was moved or left out of a copy, put it back; if its disk is not mounted, mount it. Then run `sudo systemctl start luradb`; the start takes over the write-ahead logs as after a crash.
- The path says which store it is: under `system_dir` of `[storage]` the system store (users, API keys, permissions and the shard count; a restore brings users and permissions back only with `include_auth`), under the other paths of `[storage]` the key-value engine, under the paths of `[json]` or `[rel]` that engine.
- For a file of `[json]` or `[rel]`, `[json] enabled = false` or `[rel] enabled = false` starts the server without that engine, as in (a) and with the same warnings about schedules and backups; to get the data back, follow (b). Both (a) and (b) are written for the relational engine. For the JSON engine, follow the same steps with `[json]` in place of `[rel]`: then the documents are what the server does not serve and new backups do not hold, and the relational data stays available.
- If a directory of that engine is not writable, for example because its disk is mounted read-only after an error, the start stops with exit code 1 even with the engine off, because it creates its lock file there. Then also set `sstable_dir` of the engine to a path that does not exist: the start leaves all directories of the engine alone. Put the path back before you turn the engine on again or change the shard count.
- For a file of the system store or the key-value engine there is no start without that store, so (a) and step 1 of (b) do not apply: follow (b) from step 2 with the newest backup from before the damage. What was written since that backup is lost.
- backup.dir lies in the data directory by default: `luradb_backups` under `/var/lib/luradb`. If you move the data directory away, the backups go with it; let `dir` under `[backup]` point to where they are.
- Without a backup, the data of that store cannot be brought back: what remains is to leave its engine off, or to start on a new data directory without that data.
- Never delete the manifest and the SSTable files of a store to force a start: a store directory without both counts as new, and the server starts with that store empty. The same happens when the SSTable directory is empty because its volume is not mounted. No value log is deleted at that start: one that this version cannot open, such as one of the previous data format, is renamed to `<value log>.unreferenced.<generation>` with a WARN line `set aside <n> value log files that no SSTable in <directory> points to`; the others stay in use without a message.
- To get such a store back, stop the service at once: its value log cleanup deletes value logs no SSTable points to as soon as those of the store reach `min_vlog_size_bytes` (64 MiB by default). Put the SSTable directory with its manifest and SSTables back in place of the empty one, and give each value log set aside its old name again, in place of a file the start created there: generation 1 is the configured file name without a suffix, generation `<n>` ends in `.<n>`. Then start the service. What was written into the empty store meanwhile is lost; after a crash, so is what only the write-ahead log held, because the start with the empty directory replays the log into the empty store and truncates it. `--migrate-shards` deletes value logs set aside together with the old layout: copy them elsewhere first, or give them their names back with the SSTable directory and its manifest back in place. Without that manifest the tool sets them aside again and deletes them.

When the message about a write-ahead log says `written by a newer LuraDB version`, the log is not damaged: do not move it aside, but follow the paragraph on data of a newer data format above.

When any other message names a write-ahead log segment or log directory, a segment is missing or the log holds records no crash leaves behind: out of order, with a log sequence number (LSN) above the highest one a log can reach, or with a key of no domain. A write-ahead log record that is unreadable is damage when an intact write follows it, when it lies in a segment before the last, or when the last write of the log is there in full but fails its checksum: a crash hit that write while it was being written, or the disk damaged it later. The ways out above apply; moving the log aside starts the server without the writes of that log since its last flush.

An end of the last segment that a crash or a power loss cut off is no damage: a write that runs past the end of the file or holds a sector of zero bytes. The start skips it from the first unreadable record on, logs a WARN line that names the segment, and cuts it away. Only in a log that an earlier version wrote without checksums does such an end stop the start: with exit code 1 when it cannot be read or what is left of its key has no domain.

- The logs are the directories `storage.wal_path` (key-value engine), `json.wal_path`, `rel.wal_path` and `wal` in `storage.system_dir` (system store: users, API keys, permissions and the list of domains).
- Bring a missing segment back first: if it was moved or left out of a copy, put it back into its directory. Then run `sudo systemctl start luradb`.
- For `json.wal_path` and `rel.wal_path`, `[json] enabled = false` or `[rel] enabled = false` starts the server without that engine, as in (a) and with the same warnings about schedules and backups; the start does not read its log then.
- For every log, also those of the key-value engine and the system store, which have no switch: stop the service and rename the log directory. Moving the log directory aside starts the server without the writes in it that the data files do not hold yet; those writes are lost. Changes to users, API keys and permissions can be among them: a deleted user, a replaced key or a revoked permission is then back. Check them after the start. The directory moved aside can stay for an examination; the server creates a new one.
- A file `<log directory>.migrating` beside the log directory (beside its target if the path is a symlink) is the log of an earlier LuraDB version: every start reads it again until one has taken it over in full, and the message names this file or the log directory. Moving the directory aside is not enough then: move this file aside as well. It holds writes of the earlier version; those the data files do not hold yet are lost in the same way.
- Otherwise follow (b), for the JSON engine with `[json]` in place of `[rel]`, for the key-value engine and the system store from step 2.
- --migrate-shards stops with exit code 5 when a write-ahead log misses a segment or holds a damaged record or a data file holds a key of no domain; the shard count stays unchanged, and switching an engine off does not help it. For a log, put the segment back or start the service without --migrate-shards and follow the way out its start names, with the engine of that log switched on: a start does not read the log of an engine that is off. For a key of no domain, restore backups into a server with a new data directory and the new shard count.

## Backup and restore

Before a restore with mode replace, back up the current state (POST /store-api/backups), and pause backup schedules that cover the target domains or keep a copy of the archive. While the restore runs, clients should not write to its target domains: they see emptied or partly filled domains. A restore checks the whole archive before its first write; if it fails after that (a full disk, an I/O error), the domains it emptied stay empty or partly restored, and the domains it created are deleted together with their permissions. The restore job (GET /store-api/restores/{id}) names each affected domain under _affected_ in errors and the next steps under _next_: fix the cause, then restore the same archive again with mode replace (and the same into_domain). If an engine is switched off, a deleted domain stays in deletion until the server starts with that engine, and a restore onto that name fails at once. After a crash or a stop, the server deletes nothing on its own: the next start logs a warning and reports the interrupted job as failed under its id, naming the domains the restore may have emptied or created. A restore stopped before its first change does not appear after the restart. A restore needs a writable backup directory.

A backup or upload that cannot finish removes what it wrote. If only the final directory sync fails, a backup keeps its archive but counts as failed, and its schedule deletes no older backup; an upload is removed again. When backup.dir accepts no new file, a backup does not start: the server answers 507 if the volume or quota is full and 500 otherwise, and the log names the file. The same answers apply when an upload cannot be stored after its check; an upload that fails while it is received answers 500.

## Update

Take a backup before updating to this version: its first start converts the data files one way, see below.

```sh
sudo apt reinstall ./target/debian/luradb_*.deb
```

Updates the binary and systemd unit — even for the same package version, for which `apt install` would be a no-op. The conffile `/etc/luradb/luradb.toml` stays unchanged (standard dpkg behavior for conffiles), the existing admin API key is kept, and a running service is restarted afterward; a stopped service stays stopped. The restart cancels running backups, restores and JSON re-indexes like any stop; wait for them to end before an update.

The update restarts a running service. It refuses to start while an `[[auth.admins]]` entry breaks the rules in `/etc/luradb/luradb.toml` (name 1-50 characters of `[a-zA-Z0-9_-]`, unique and not the name of an existing user; key at least 32 characters, unique, not the key of an existing user and not the placeholder), so check the entries before updating. After three failed starts within five minutes systemd starts the service again only after `sudo systemctl reset-failed luradb`.

Each write-ahead log of this version is a directory of segment files at its configured path (`wal_path` of `[storage]`, `[json]` and `[rel]`, and `wal` in `system_dir`). The first start of this version replays a write-ahead log file an earlier version left there and puts the directory in its place; the change is one-way. The version before this one refuses a write-ahead log segment of this version with an error that the segment has no header of this version. The first start of this version also replays write-ahead log segments an earlier version wrote without checksums and writes each log in the new format from then on. Stop the earlier version cleanly before the update: an unfinished end of a log it left after a crash stops that first start with exit code 1.

The first start of this version converts the SSTables, value logs and manifest of every store: the system store and each shard of the key-value, JSON and relational engines.

- It converts each store once, one after the other, before the server accepts requests. That takes about as long as reading the data directory twice and writing it once; the log shows a line `converted SSTable <i> of <n> in <directory>` per table.
- It needs free space for the store that takes the most: another copy of its SSTables and value logs, a quarter more for its SSTables, and an eighth of the SSTables of every store converted before it, which those may have grown. On top of that come another copy of the SSTables of the system store and a quarter more, which its first compaction may take meanwhile, and up to 4 KiB for each new file. With less, the start stops with exit code 4 before it changes anything and names the bytes it needs. Free space and start again.
- The stores then compact their SSTables in the background. While these first compactions run, the data directory takes up to about twice the size of the data directory before; afterwards it stays slightly larger than before the update.
- A start that is interrupted, runs out of space or finds damaged data leaves the store it was converting in the old format and converts it again on the next start; stores converted before stay converted, and the next start removes the files an interrupted conversion left.

Each data directory carries the version of its data format in the file data_format in system_dir. The first start of this version, or a run of --migrate-shards, writes it once the stores it opens are in the current format; a store it does not open, such as the store of a disabled engine, is converted when a later start or --migrate-shards opens it. A start refuses a data directory of a newer data format with exit code 5 and names the LuraDB version to start instead. Releases before this one do not read the file; they stop on the converted files instead.

Once this version has started on a data directory, an earlier version refuses to start on it and changes no data. To go back to an earlier version, restore a backup taken before the update into it.

## Uninstallation

```sh
sudo apt remove luradb    # binary + systemd unit gone, conffile stays
sudo apt purge luradb     # additionally removes the conffile /etc/luradb/luradb.toml
```

`/var/lib/luradb` (database files: WAL, VLog, SSTables) and the system user `luradb` are **never deleted automatically** — that's deliberately destructive and stays manual:

```sh
sudo rm -rf /var/lib/luradb
sudo deluser luradb
```
