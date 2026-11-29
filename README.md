# vulnscan

Daily container vulnerability scanner and HTML report generator powered by [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype).

- Scans every running container's image (directly from the local Docker daemon by image ID) plus any locally built images in your stacks directory.
- Checks registries (via lightweight `HEAD` requests) for newer image digests (`update available`) and detects locally rebuilt images whose containers haven't restarted yet (`restart needed`).
- Caches SBOMs by image ID or registry digest so daily rescans against an updated vulnerability DB finish in seconds with minimal disk I/O.
- Serves a fast, zero-dependency, read-only HTML report (`vulnscan serve`) with day-over-day deltas, CISA KEV flags, EPSS scores, and an optional **Nightly maintenance** card when paired with [automaint](https://github.com/morellonet/automaint).
- Optionally sends HTML + plain-text email summaries via SMTP.

---

## Quickstart (One-Liner)

```bash
curl -fsSL https://raw.githubusercontent.com/morellonet/vulnscan/main/install.sh | bash
```

This detects your `PUID`, `PGID`, Docker socket GID, timezone, and stacks directory, creates `config/vulnscan.ini` and `.env`, pulls `morello/vulnscan:latest` and `wollomatic/socket-proxy:1`, validates configuration, and starts the stack.

Open the report at `http://<your-host>:8080/` (override with `--port 86` or `VULNSCAN_PORT` in `.env`).

### Manual Docker Compose Setup

```bash
git clone https://github.com/morellonet/vulnscan.git
cd vulnscan
cp env.example .env && chmod 600 .env
cp config/vulnscan.ini.example config/vulnscan.ini
echo '{}' > config/docker-config.json
# Edit .env (DOCKER_GID, PUID, PGID, STACKS_DIR, VULNSCAN_PORT)
docker compose up -d
```

---

## Day-to-Day Commands

| Task | Command |
|---|---|
| Run a scan right now | `docker exec vulnscan python3 /app/vulnscan.py daily` |
| Run a scan without sending email | `docker exec vulnscan python3 /app/vulnscan.py daily --no-email` |
| Validate configuration | `docker exec vulnscan python3 /app/vulnscan.py check-config` |
| Re-send the latest email report | `docker exec vulnscan python3 /app/vulnscan.py email` |
| Watch logs | `docker logs -f vulnscan` |
| Pipe maintenance status (used by automaint) | `docker exec -i vulnscan python3 /app/vulnscan.py daily --maintenance - < status.json` |

---

## Configuration

Settings live in `config/vulnscan.ini` (see [`config/vulnscan.ini.example`](config/vulnscan.ini.example)) and take effect on the next run without restarting the container:

- **`[schedule]`**
  - `mode`: `auto` (default — runs at `time` unless a report was already written within `fallback_hours`, e.g. by `automaint`), `daily` (always run at `time`), or `automaint`.
  - `time`: `HH:MM` in 24-hour format.
  - `fallback_hours`: hours window for `auto` mode (`0`–`168`).
- **`[scan]`**
  - `compose_roots`: space-separated compose root directories mounted inside the container (default `/stacks`).
  - `workers`: concurrent image scans (default `1`).
  - `priority`: `low` (`nice 19` + best-effort I/O), `idle`, or `normal`.
  - `sbom_max_age_days`: refresh cached SBOMs after N days (default `7`).
  - `image_namespace`: optional registry namespace used when matching local builds to pushed images.
- **`[report]`**
  - `url`: public URL linked in summary emails.
  - `snapshot_days`: daily history snapshots retained (default `60`).
  - `update_command`: command shown in pending-update hints (default `docker compose pull && docker compose up -d`).
- **`[email]`** (disabled by default; secrets live separately in `config/smtp.ini` with `chmod 600`)
  - `enabled`: `yes` or `no`.
  - `to`, `from`, `smtp_host`, `smtp_port`, `credentials_file`.

Validate changes anytime with:

```bash
docker exec vulnscan python3 /app/vulnscan.py check-config
```

### Optional Disk I/O Throttling

For hosts sharing slow VM storage, enable the optional blkio overlay in `.env`:

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.blkio.yml
VULNSCAN_DISK=/dev/sda   # whole disk holding /var/lib/docker, not a partition
```

---

## Working with automaint

`vulnscan` and `automaint` are completely independent, and work together automatically when running on the same host:

1. Before updates, `automaint` calls `vulnscan.py baseline` to snapshot pre-update CVE counts.
2. After backups, builds, and container updates, `automaint` pipes its JSON summary into `vulnscan.py daily --maintenance -`.
3. `vulnscan` records CVEs resolved per built/pulled image and renders the **Nightly maintenance** card in both the HTML report and email.
4. `vulnscan`'s `mode = auto` scheduler sees the fresh report and skips redundant fallback scans.

---

## Security Architecture

- **Read-only Docker socket proxy:** `vulnscan` never mounts `/var/run/docker.sock`. All Docker queries go through `wollomatic/socket-proxy` on an internal-only Docker network allowing read-only `GET` endpoints only.
- **Unprivileged, read-only containers:** `vulnscan` (`65532:1000`) and `vulnscan-web` (`65532:65532`) run with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and strict CPU/memory/PID caps.
- **Zero secret leakage when parsing stacks:** Compose files are parsed with `docker compose --env-file /dev/null config --no-interpolate` so other stacks' `.env` secrets are never evaluated.

---

## Building from Source & Testing

Official images (`morello/vulnscan`) are built on Docker Hardened Images (`dhi.io`). Community contributors without `dhi.io` credentials can override base image `ARG`s:

```bash
docker build \
  --build-arg PYTHON_RUNTIME=python:3.13-alpine \
  --build-arg PYTHON_BUILD=python:3.13-alpine \
  --build-arg GRYPE_IMAGE=anchore/grype:latest --build-arg GRYPE_BIN=/grype \
  --build-arg SYFT_IMAGE=anchore/syft:latest --build-arg SYFT_BIN=/syft \
  -t vulnscan:latest .
```

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
