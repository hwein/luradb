# Try LuraDB with Docker

Run LuraDB in a container built from a `.deb` package you provide — no Rust
toolchain, no package install on the host.

> This is a local dev/try image for exploring LuraDB, not a production
> distribution image — nothing here is meant to be pushed to a registry or
> handed to someone else. The admin key (see below) is generated fresh on
> your own machine at container start, not baked into the image.

## Prerequisites

- Docker with Linux containers (Docker Engine on Linux, or Docker Desktop on
  Windows/macOS/Linux).
- A Linux kernel 6.1 or newer underneath: containers share the host's kernel
  (with Docker Desktop, the kernel of its VM). On an older one LuraDB stops
  at startup with "LuraDB requires Linux kernel 6.1 or newer (io_uring
  DEFER_TASKRUN)"; `docker run --rm ubuntu:24.04 uname -r` shows the version.
- git.

## Quickstart

1. Clone the repo:

   ```sh
   git clone https://github.com/hwein/luradb.git
   ```

2. Download the latest `luradb_*.deb` from the
   [Releases page](https://github.com/hwein/luradb/releases) and drop it
   into the cloned repo under `target/debian/`:

   ```sh
   mkdir -p luradb/target/debian
   ```

   Building it yourself works too — `cargo deb` places the package there
   automatically (toolchain setup: main README, "Build from source").

3. Build the image and start the container:

   ```sh
   cd luradb/packaging/docker
   docker compose up -d
   ```

   The build installs the package like a real target system — nothing is
   compiled, and nothing beyond the `ubuntu:24.04` base image is pulled
   from a registry.

4. Once the container is `healthy`:

   ```sh
   curl http://localhost:3000/health
   ```

   The Swagger UI is enabled in this setup: <http://localhost:3000/test-ui>.
   Auth is on by default too, so the API calls made from the UI need a Bearer
   key — open its "Authorize" button and paste the admin key from the next
   section.

## Admin key

The container generates a fresh admin key on its **first** start only, and
prints it once to the log:

```sh
docker compose logs luradb | grep "admin api key"
```

From then on the key lives in the `etc` volume (`/etc/luradb/luradb.toml`) —
later starts reuse it instead of generating a new one. If you missed the log
line, read it back from there instead:

```sh
docker compose exec luradb grep api_key /etc/luradb/luradb.toml
```

The key starts with `lura_`. Use it for the first authenticated request:

```sh
curl -H "Authorization: Bearer <key>" http://localhost:3000/version
```

To use your own key (at least 32 characters of `A-Z a-z 0-9 _ - . ~ +`)
instead of a generated one, set `LURADB_ADMIN_KEY` in the container's
environment before the first start. The stock `compose.yaml` doesn't forward
host variables into the container, so this needs a `docker run`/`docker
compose run -e` invocation, or your own `environment:` entry.

To change the key in an existing `etc` volume, stop the container, write the
new key (same rules) into the config and start it again:

```sh
docker compose stop
docker compose run --rm --entrypoint sed luradb -i 's/^api_key = .*/api_key = "<new key>"/' /etc/luradb/luradb.toml
docker compose up -d
```

## Why compose

Docker's default seccomp profile blocks the io_uring syscalls LuraDB
requires; `compose.yaml` carries the exemption (`security_opt:
seccomp=unconfined`). A bare `docker run` without that option fails at
startup.

## Stopping

docker compose stop gives LuraDB 90 seconds (stop_grace_period in compose.yaml) to cancel running backups, restores and JSON re-indexes and to flush its data; after that Docker kills it, and the next start recovers from the write-ahead log.

## Update

Take a backup first: the first start of a new version can convert the data in
the `data` volume, and an earlier version does not start on it afterwards.
The server answers no request during the conversion, so the healthcheck
reports the container unhealthy until the conversion ends; Docker does not
restart it for that. `docker compose logs -f luradb` shows the progress. See
"Update" in [INSTALL.md](../INSTALL.md).

## Exit codes and restarts

The stock `compose.yaml` sets no `restart:` policy, so a stopped container
stays stopped. LuraDB stops with its own exit code in three cases:

- **3:** the disk reported an error while making written data durable
  (`fsync`). A new start recovers every confirmed write from the
  write-ahead log, so restarting is right.
- **4:** at the start, a volume has less free space than the recovery or the
  conversion of older data needs (`not enough free disk space to recover`).
  Every further start fails the same way until space is freed.
  --migrate-shards also stops with exit code 4 when a volume lacks the room
  for the conversion.
- **5:** at the start, data the start needs is missing, unreadable or
  inconsistent (`unusable data in <path>: …`). Every further start stops
  the same way; the message names the file or record and the way out, see
  "Data the start cannot use" in [INSTALL.md](../INSTALL.md).
  --migrate-shards also stops with exit code 5, see "Data the start cannot use".
  Data of a newer data format also stops with 5, for example after a
  switch back to an older image tag.

Docker's restart policies cannot leave out an exit code: with `restart:
unless-stopped` or `restart: always`, an exit 4 or 5 restarts in a loop.
`restart: on-failure:3` restarts after an exit 3, and after any failure at
most three times.
