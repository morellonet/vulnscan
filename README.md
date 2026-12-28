# vulnscan

**Lightweight, single-node container vulnerability scanner and reporting stack for Docker Compose hosts.**

`vulnscan` gives small and medium-sized organizations clear, daily visibility into vulnerabilities across every running container and locally built line-of-business (LOB) application on a Docker host—deployed in one command and served via a hardened, read-only web UI and optional email digest.

---

## Design Philosophy & Scope Boundaries

Modern engineering teams increasingly build and deploy internal LOB apps using agentic coding workflows. Keeping those services secure over time shouldn't require a Kubernetes cluster, a heavy enterprise security platform, or a dedicated SRE team.

`vulnscan` is intentionally optimized for **operational simplicity on a single node**:

- **What it does:** Continuously catalogs running container images and local builds on a host, checks registries for available upstream updates, surfaces actionable fixes ranked by severity/KEV/EPSS, and tracks day-over-day remediation progress.
- **Explicit non-goals (current scope):** `vulnscan` does **not** currently aggregate results across multiple nodes, manage multi-host fleets, or provide a centralized control plane. Each Docker host runs its own self-contained Compose stack.
- **Zero-trust-footprint scanning:** Never mounts `/var/run/docker.sock` directly into the scanner, never evaluates other stacks' `.env` secrets, and runs unprivileged with read-only root filesystems.

---

## Complementary Ecosystem (Independent by Design)

`vulnscan` is completely standalone—and pairs cleanly with two complementary open-source projects when you want full lifecycle automation for agent-built LOB apps:

| Project | Role | Relationship |
|---|---|---|
| **[vulnscan](https://github.com/morellonet/vulnscan)** | Daily Syft/Grype CVE scanning, registry update detection, HTML report & email digest | Works standalone; optionally ingests `automaint` status over stdin to display CVEs resolved per build/update |
| **[automaint](https://github.com/morellonet/automaint)** | Nightly stack backups, restore tests, local image rebuilds, upstream updates, and healthcheck rollback | Works standalone; auto-detects a running `vulnscan` container to lock pre-update baselines and trigger post-update scans |
| **[containerize](https://github.com/morellonet/skills/tree/main/skills/containerize)** | Agent skill for packaging existing LOB repos onto minimal bases with `image-builder` and hardened Compose | Produces stacks with `scan-coverage` ELF attribution so `vulnscan` sees 100% of binaries and packages |

---

## Single-Node Architecture

```mermaid
flowchart LR
  Host["Docker Host (Single Node)"]
  Sock["/var/run/docker.sock (ro)"]
  Stacks["Compose Stacks (/stacks ro)"]

  subgraph VS["vulnscan Compose Stack"]
    Proxy["vulnscan-socket-proxy (65534:65534, read-only GET API)"]
    Scanner["vulnscan (65532:1000, Syft + Grype, low CPU/IO)"]
    Web["vulnscan-web (vulnscan serve, 65532:65532, :8080)"]
    Cache["Volumes: grype-db, grype-work, sbom-cache"]
    Data["./data (nodes, snapshots, site, logs)"]
  end

  Reg["Container Registries (HEAD digest checks)"]
  Auto["Optional: automaint (baseline + daily --maintenance -)"]
  User["Operator / Architect Browser & SMTP Email"]

  Sock --> Proxy
  Proxy <-->|"internal network: socket"| Scanner
  Stacks --> Scanner
  Scanner <--> Cache
  Scanner --> Data
  Scanner -->|"network: egress"| Reg
  Auto -.->|"optional docker exec"| Scanner
  Data -->|"./data/site (ro)"| Web
  Web -->|"network: web"| User
  Scanner -.->|"optional SMTP"| User
```

For full architectural details, trust boundaries, and sequence diagrams, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). For day-to-day operations and troubleshooting, see [docs/RUNBOOK.md](docs/RUNBOOK.md).

---

## Quickstart (One-Liner)

```bash
curl -fsSL https://raw.githubusercontent.com/morellonet/vulnscan/main/install.sh | bash
```

The installer auto-detects host IDs (`PUID`, `PGID`, `DOCKER_GID`, `TZ`, `STACKS_DIR`), generates `config/vulnscan.ini` and a `600` `.env`, pulls `morello/vulnscan:latest` and `wollomatic/socket-proxy:1`, validates configuration, and starts the stack.

Open the report at `http://<your-host>:8080/` (override port with `--port 86` or `VULNSCAN_PORT` in `.env`).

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
