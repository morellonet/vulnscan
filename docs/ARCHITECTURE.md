# vulnscan Architecture

## 1. Purpose & Design Philosophy

`vulnscan` is designed for small and medium-sized organizations running Docker Compose workloads—especially internal line-of-business (LOB) applications built rapidly with agentic tools. Rather than introducing distributed agents, external databases, or a multi-node control plane, `vulnscan` runs as a self-contained Compose stack on a single node:

- **Single-node simplicity:** Zero external database or orchestrator required. State is stored as compact JSON files (`./data/`) and Docker named volumes (`grype-db`, `grype-work`, `sbom-cache`).
- **Explicit non-goals:** `vulnscan` does **not** currently aggregate vulnerability reports across multiple hosts or provide centralized fleet management. Each host manages and reports its own state locally.
- **Exact ground truth:** Scans the exact image ID of every running container from the local Docker daemon—not just what a tag in a `docker-compose.yml` happens to say—plus any non-running locally built LOB images found under `compose_roots`.

---

## 2. Single-Node Deployment Topology

```mermaid
flowchart LR
  subgraph Host["Single Docker Host"]
    Sock["/var/run/docker.sock (ro)"]
    Stacks["Compose Stacks (STACKS_DIR:/stacks:ro)"]
    HostMeta["/etc/hostname & /etc/localtime (ro)"]
    Cfg["./config (vulnscan.ini, smtp.ini, docker-config.json)"]
    Data["./data (nodes/, snapshots/, site/, logs/)"]
  end

  subgraph NetSocket["Network: socket (internal: true)"]
    Proxy["vulnscan-socket-proxy (wollomatic/socket-proxy:1, 65534:65534)"]
    Scanner["vulnscan (morello/vulnscan:latest, 65532:1000)"]
  end

  subgraph NetEgress["Network: egress"]
    Scanner
    Ext["Grype DB CDN + Registries + Optional SMTP"]
  end

  subgraph NetWeb["Network: web"]
    Web["vulnscan-web (vulnscan serve, 65532:65532)"]
    Browser["LAN / VPN Client (:8080 or :86)"]
  end

  Sock --> Proxy
  Proxy <-->|"HTTP GET allowlist only"| Scanner
  HostMeta --> Scanner
  Stacks --> Scanner
  Cfg --> Scanner
  Scanner <--> Data
  Scanner <-->|"Volumes: grype-db, grype-work, sbom-cache"| Scanner
  Scanner <--> Ext
  Data -->|"./data/site (ro)"| Web
  Web --> Browser
```

### Component Breakdown

| Service | Image | Privileges & Caps | Responsibility |
|---|---|---|---|
| `vulnscan-socket-proxy` | `wollomatic/socket-proxy:1` | `65534:65534` + `DOCKER_GID`, `read_only: true`, `cap_drop: ALL`, `internal` network only | Exposes a strict read-only Docker API allowlist (`/_ping`, `/version`, `/info`, `/containers/*`, `/images/*`) solely to `vulnscan`. |
| `vulnscan` | `morello/vulnscan:latest` | `65532:1000`, `read_only: true`, `cap_drop: ALL`, `nice 19` + best-effort I/O | Catalogs images via Syft, caches SBOMs, updates Grype DB once per run, matches CVEs, checks registry digests, renders `index.html`/`report.json`, and sends optional emails. |
| `vulnscan-web` | `morello/vulnscan:latest` | `65532:65532`, `read_only: true`, `cap_drop: ALL`, `web` network only | Built-in read-only Python HTTP server (`vulnscan.py serve`) serving `./data/site` with `/healthz`, gzip compression, path confinement, and security headers. |

---

## 3. Execution Patterns (Standalone vs. Complementary with `automaint`)

`vulnscan` requires no external orchestrator. When `automaint` is present on the same host, they cooperate cleanly via CLI and stdin JSON while remaining decoupled:

```mermaid
sequenceDiagram
  participant Sched as vulnscan Scheduler (mode=auto)
  participant Auto as automaint (Optional Companion)
  participant Scan as vulnscan Engine (Syft + Grype)
  participant Web as vulnscan-web (:8080)

  alt Complementary Nightly Run (automaint present)
    Auto->>Scan: docker exec vulnscan baseline
    Note over Scan: Locks pre-update CVE baseline (rescans if > 24h old)
    Auto->>Auto: Backup stacks -> Rebuild LOB images -> Pull & Update
    Auto->>Scan: docker exec -i vulnscan daily --maintenance - < last-run.json
    Scan->>Scan: Scan updated images + compute CVEs resolved per build/update
    Scan->>Web: Atomic write data/site/index.html & report.json
    Note over Sched: Later at scheduled time, sees fresh report (< fallback_hours) and skips
  else Standalone Run (no automaint)
    Sched->>Scan: Trigger daily at [schedule] time
    Scan->>Scan: Inspect running containers & compose stacks -> Syft/Grype -> Registry HEAD checks
    Scan->>Web: Atomic write data/site/index.html & report.json
  end
```

---

## 4. Key Technical Mechanisms

### 4.1 SBOM Caching & Low-I/O Scanning
- Exporting and unpacking large container images daily stresses VM storage. `vulnscan` extracts a Syft SBOM **once per unique image ID** (for local images) or **registry digest** (for pending updates) into `/cache/sboms/`.
- On subsequent days, `vulnscan` simply re-runs `grype sbom:<file>` against the updated Grype DB—completing unchanged images in seconds. Cached SBOMs refresh automatically after `sbom_max_age_days` (default `7`).
- `GRYPE_DB_VALIDATE_BY_HASH_ON_START=false` avoids re-hashing the ~3 GB vulnerability database on every invocation.

### 4.2 Zero-Pull Registry Update Checks
- For external images, `vulnscan` performs a single HTTP `HEAD` request against the registry `/v2/<repo>/manifests/<tag>` endpoint (reading optional credentials from `/docker/config.json`) to obtain `Docker-Content-Digest`.
- If the remote digest differs from the running image's `RepoDigests`, `vulnscan` scans the remote digest and surfaces an **Action summary** entry showing exactly how many Critical/High CVEs the update resolves.

### 4.3 Secret-Safe Compose Parsing
- Compose files under `/stacks` are parsed with:
  ```text
  docker compose -f <file> --env-file /dev/null config --no-interpolate --format json
  ```
- Other stacks' `chmod 600` `.env` files, TLS private keys, and runtime credentials are never read or interpolated by `vulnscan`.

### 4.4 Scanner Attribution (`scan-coverage`)
- `vulnscan` ships `scan-coverage`, which inspects an image's Syft SBOM against its exported filesystem to ensure **0 unattributed ELF executables/libraries** and properly versioned Go main modules.
- When paired with the [containerize](https://github.com/morellonet/skills/tree/main/skills/containerize) skill, agent-built LOB apps merge Alpine `apk` metadata into `/lib/apk/db/installed` or compile static Go binaries so `vulnscan` achieves complete package visibility.

---

## 5. Security Threat Model Summary

| Control | Threat Mitigated | Residual / Operational Notes |
|---|---|---|
| `wollomatic/socket-proxy` on `internal: true` network | Compromised scanner reading secrets or executing containers via `docker.sock` | Proxy itself mounts `docker.sock:ro` with `cap_drop: ALL` and `read_only: true`. Keep `docker-compose.yml` mode `644`. |
| `--env-file /dev/null --no-interpolate` | Cross-stack secret exfiltration during Compose discovery | Other stacks' `.env` files stay mode `600` owned by their host UID. |
| `vulnscan-web` isolated on `web` network (`serve` mode) | Path traversal, directory listing, write tampering, or container breakout via web port | Serves `./data/site:ro` as `65532:65532` with `GET`/`HEAD` only; bind behind a reverse proxy/VPN if exposed beyond LAN. |
| Separate `smtp.ini` (`chmod 600`) | Accidental commit or log exposure of SMTP credentials | Never place credentials in `vulnscan.ini`. |
