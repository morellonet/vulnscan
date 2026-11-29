# vulnscan Operations Runbook

Operational reference for deploying, validating, operating, and troubleshooting `vulnscan` on a single Docker host.

---

## 1. Deployment & Pre-Flight Validation

### One-Liner Install
```bash
curl -fsSL https://raw.githubusercontent.com/morellonet/vulnscan/main/install.sh | bash
```

### Configuration Verification
Always run `check-config` after editing `config/vulnscan.ini` or `config/smtp.ini`:
```bash
docker exec vulnscan python3 /app/vulnscan.py check-config
```
Exit code `0` confirms all `[paths]`, `[schedule]`, `[log]`, `[scan]`, `[report]`, and `[email]` fields pass type, range, and format checks.

### Optional: Enable Email Digests
1. Copy `config/smtp.ini.example` to `config/smtp.ini` and set `chmod 600 config/smtp.ini`.
2. Populate `[smtp] user` and `password` (e.g., an app password).
3. In `config/vulnscan.ini`, set `[email] enabled = yes`, `to = security@example.com`, `smtp_host`, `smtp_port`, and `[report] url = http://<host>:<port>/`.
4. Validate and send a test digest:
   ```bash
   docker exec vulnscan python3 /app/vulnscan.py check-config
   docker exec vulnscan python3 /app/vulnscan.py daily
   ```

### Optional: Enable Disk I/O Throttling (`docker-compose.blkio.yml`)
On hosts sharing slow VM storage, identify the whole block device holding `/var/lib/docker` (not a partition):
```bash
echo /dev/$(lsblk -no pkname "$(findmnt -no source -T /var/lib/docker)")
```
Add to `.env`:
```ini
COMPOSE_FILE=docker-compose.yml:docker-compose.blkio.yml
VULNSCAN_DISK=/dev/sda
```
Recreate the stack: `docker compose up -d`.

---

## 2. Routine Operations

| Operation | Command |
|---|---|
| Run immediate full scan + report (no email) | `docker exec vulnscan python3 /app/vulnscan.py daily --no-email` |
| Re-render HTML report from existing node JSON | `docker exec vulnscan python3 /app/vulnscan.py report --no-email` |
| Re-send latest email report | `docker exec vulnscan python3 /app/vulnscan.py email` |
| Check web server health endpoint | `curl -fsS http://127.0.0.1:8080/healthz` |
| Run with debug logging for one pass | `docker exec -e VULNSCAN_LOG_LEVEL=debug vulnscan python3 /app/vulnscan.py daily --no-email` |
| Audit an image's scanner attribution | `./scan-coverage <image:tag>` |
| Upgrade to latest published image | `docker compose pull && docker compose up -d` |

---

## 3. Reading the Report

1. **Nightly maintenance card** *(shown when `automaint` is active on the node)*: Reports backup count/sizes, restore-test result, locally built LOB images and CVEs resolved, pulled upstream images and CVEs resolved, and any step errors.
2. **Action summary:** Ranks pending updates (`update available`) and pending container restarts (`restart needed`) by Critical and High CVEs they will eliminate.
3. **New since yesterday:** Highlights newly disclosed Critical/High CVEs compared against the previous day's snapshot in `./data/snapshots/`.
4. **Vulnerabilities by Image:** Interactive table filterable by image/stack/node, Critical/High only, and fixable-only, including CISA KEV badges and EPSS exploit probability.

---

## 4. Backup & Restore

- **What to back up:** `./config/` (contains `vulnscan.ini` and `smtp.ini`) and `./data/` (historical snapshots, node states, and generated reports). Named volumes (`grype-db`, `grype-work`, `sbom-cache`) are ephemeral caches and rebuild automatically.
- **Restore:** Copy `config/`, `data/`, `.env`, and `docker-compose.yml` into the stack directory and run `docker compose up -d`.

---

## 5. Troubleshooting

| Symptom | Likely Cause | Resolution |
|---|---|---|
| `vulnscan` logs `Cannot reach Docker daemon` after host OS update | Host Docker Engine upgraded with `live-restore: true`; `vulnscan-socket-proxy` holds an unlinked `/var/run/docker.sock` inode | Run `docker compose up -d --force-recreate socket-proxy` (or `cc.sh <stacks> -rebind`). |
| `docker compose up -d` fails on `blkio_config` | `VULNSCAN_DISK` points to a non-existent device or partition | Remove `docker-compose.blkio.yml` from `COMPOSE_FILE` or set `VULNSCAN_DISK` to the whole block device. |
| `vulnscan-web` returns `"Initial vulnerability scan is in progress"` | Container started before first scan completed | Wait for initial scan (`docker logs -f vulnscan`) or trigger `daily --no-email`. |
| `401 Unauthorized` checking private registry tags | `DOCKER_CONFIG_FILE` missing or unreadable by group `PGID` | Point `DOCKER_CONFIG_FILE` at a readable Docker `config.json` (mode `640`, group matching `PGID`). |
| `grype db update` slow or OOM-killed | `VULNSCAN_MEM` set too low (< `4g`) causing disk thrashing | Keep `VULNSCAN_MEM=6g` (default) so Grype's DB stays in page cache. |
