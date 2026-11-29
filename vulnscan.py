#!/usr/bin/env python3
"""vulnscan.py — daily grype vulnerability report for compose stacks and running containers.

Runs inside the vulnscan container (see docker-compose.yml). Once a
day it scans exactly what is running: the image of every running
container, by image ID, from the local docker daemon. It then checks
what is waiting to be applied:
  - external images: the registry digest for the tag. If it differs from
    the running image's, the newer image is scanned too and reported as
    "update available".
  - images built here: if the tag now points at a newer local build than
    the container runs, that build is scanned and reported as "restart
    needed".
Compose images that aren't running anywhere are listed, not scanned. It
then writes an HTML report and emails a summary.

To keep disk I/O low it caches an SBOM (syft package list) per image ID or
registry digest. An image is only exported or pulled when it is new to the
cache, or when its cached SBOM is older than [scan] sbom_max_age_days.
Otherwise the cached SBOM is rescanned against the day's vulnerability
database, which takes seconds. Scans run one at a time at the lowest CPU
and I/O priority.

ACTIONS
  schedule     (container default) run `daily` at [schedule] time every day,
               and once at start-up if the last report is over a day old.
               With [schedule] mode = auto (or automaint), if an external
               maintenance job already ran the scan within fallback_hours,
               the scheduled run is skipped.
  daily        node + report, once
  node         scan every running container's image (and any newer local build)
  report       merge node results, check registries for updates, write page, email
  email        re-send the latest report
  baseline     ensure a pre-update CVE baseline exists (< 24h old)
  serve        serve the generated HTML report over read-only HTTP
  check-config validate vulnscan.ini (and smtp.ini if email is enabled)

  docker exec vulnscan python3 /app/vulnscan.py daily --no-email
  docker exec -i vulnscan python3 /app/vulnscan.py daily --maintenance - < status.json

Runs never overlap: each takes an exclusive lock on /data/.run.lock, and a
second one waits for the first to finish. --maintenance FILE (- = stdin,
with daily or report) saves automaint's JSON status for this node, which
the report and email then show.

FILES  (inside the container)
  /config/vulnscan.ini     settings (no secrets)
  /config/smtp.ini         SMTP username + app password (chmod 600)
  /data/nodes/<host>.json  per-node running images + scan results
  /data/nodes/<host>.maintenance.json  last automaint status (--maintenance)
  /data/snapshots/*.json   one small snapshot per day, for day-over-day deltas
  /data/site/index.html    the report page (served by `vulnscan serve`)
  /data/site/report.json   the full merged data behind the page
  /data/logs/<host>.log    run log
  /cache/sboms/*.json      cached SBOMs, keyed by image ID or registry digest
"""

import argparse
import base64
import configparser
import ctypes
import datetime as dt
import fcntl
import gzip
import html
import http.server
import json
import mimetypes
import os
import platform
import posixpath
import re
import shlex
import signal
import smtplib
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = os.environ.get("VULNSCAN_CONFIG", str(SCRIPT_DIR / "vulnscan.ini"))
DEFAULT_UPDATE_CMD = "docker compose pull && docker compose up -d"


def _host_name():
    """The Docker node's name, not the container's random hostname. Compose
    mounts the node's /etc/hostname at /etc/host-hostname; otherwise falls back
    to the Docker daemon's node name or socket.gethostname()."""
    name = os.environ.get("VULNSCAN_HOST", "").strip()
    if not name:
        try:
            name = Path("/etc/host-hostname").read_text().strip()
        except OSError:
            name = ""
    if not name and os.environ.get("VULNSCAN_SKIP_DOCKER_HOST") != "1":
        try:
            p = subprocess.run(["docker", "info", "--format", "{{.Name}}"],
                               capture_output=True, text=True, timeout=3)
            if p.returncode == 0:
                name = p.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            name = ""
    if not name:
        name = socket.gethostname()
    return name.split(".")[0]


HOST = _host_name()

SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")

DEFAULTS = {
    "paths": {
        "base_dir": "/data",
    },
    "schedule": {
        "time": "03:30",
        "mode": "auto",
        "fallback_hours": "12",
    },
    "log": {
        "level": "info",
    },
    "scan": {
        "compose_roots": "/stacks",
        "workers": "1",
        "priority": "low",
        "sbom_dir": "/cache/sboms",
        "sbom_max_age_days": "7",
        "scan_timeout": "1800",
        "node_max_age_hours": "36",
        "image_namespace": "",
    },
    "report": {
        "url": "",
        "snapshot_days": "60",
        "update_command": DEFAULT_UPDATE_CMD,
    },
    "email": {
        "enabled": "no",
        "to": "",
        "from": "",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": "587",
        "credentials_file": "/config/smtp.ini",
        "top_images": "0",
    },
}


# ─── Config / logging ────────────────────────────────────────────────────────

class Ctx:
    def __init__(self, config_path):
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        if Path(config_path).is_file():
            cp.read(config_path)
        self.cfg = cp
        self.base = Path(os.path.expanduser(cp["paths"]["base_dir"]))
        self.nodes_dir = self.base / "nodes"
        self.snap_dir = self.base / "snapshots"
        self.site_dir = self.base / "site"
        self.log_dir = self.base / "logs"
        self.sbom_dir = Path(cp["scan"]["sbom_dir"])
        for d in (self.nodes_dir, self.snap_dir, self.site_dir, self.log_dir, self.sbom_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.log_path = self.log_dir / f"{HOST}.log"
        self.errors = 0
        self.warnings = 0
        self.phases = []          # (name, seconds) for the end-of-run summary
        self.db_meta = None       # grype DB is prepared once per run
        self._log_lock = threading.Lock()
        level = os.environ.get("VULNSCAN_LOG_LEVEL") or cp["log"]["level"]
        self.min_level = LOG_LEVELS.get(level.upper(), LOG_LEVELS["INFO"])

    def get(self, section, key):
        return self.cfg[section][key]

    def log(self, msg, level="INFO"):
        if level == "ERROR":
            self.errors += 1
        elif level == "WARN":
            self.warnings += 1
        if LOG_LEVELS[level] < self.min_level:
            return
        line = f"{dt.datetime.now():%Y-%m-%d %H:%M:%S} [{HOST}] {level:5} {msg}"
        with self._log_lock:  # scans log from several threads
            print(line, flush=True)
            with open(self.log_path, "a") as fh:
                fh.write(line + "\n")

    def debug(self, msg):
        self.log(msg, "DEBUG")

    def phase(self, name):
        return _Phase(self, name)


LOG_LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}


class _Phase:
    """`with ctx.phase("x"):` logs the start and duration of a step."""
    def __init__(self, ctx, name):
        self.ctx, self.name = ctx, name

    def __enter__(self):
        self.t = time.monotonic()
        self.ctx.log(f"── {self.name}")
        return self

    def __exit__(self, *exc):
        secs = time.monotonic() - self.t
        self.ctx.phases.append((self.name, secs))
        self.ctx.log(f"   {self.name}: done in {fmt_secs(secs)}")
        return False


def fmt_secs(secs):
    secs = int(round(secs))
    if secs >= 3600:
        return f"{secs // 3600}h{secs % 3600 // 60:02d}m"
    return f"{secs // 60}m{secs % 60:02d}s" if secs >= 60 else f"{secs}s"


def now_iso():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def parse_iso(s):
    return dt.datetime.fromisoformat(s)


def write_atomic(path, text):
    tmp = Path(str(path) + f".tmp-{HOST}")
    tmp.write_text(text)
    os.replace(tmp, path)


def run_watched(ctx, cmd, what, timeout, env=None, heartbeat=60):
    """Like run(), but logs a heartbeat every `heartbeat` seconds so a long
    pull or DB download is visibly alive in `docker logs`."""
    ctx.debug(f"   $ {' '.join(cmd)}")
    started = time.monotonic()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         env={**os.environ, **env} if env else None)
    while True:
        try:
            out, err = p.communicate(timeout=heartbeat)
            break
        except subprocess.TimeoutExpired:
            elapsed = time.monotonic() - started
            if elapsed >= timeout:
                p.kill()
                p.communicate()
                raise subprocess.TimeoutExpired(cmd, timeout)
            ctx.log(f"   … still {what} ({fmt_secs(elapsed)} so far)")
    if p.returncode != 0 and err.strip():
        ctx.debug(f"   {cmd[0]} exited {p.returncode}; stderr tail: {err.strip()[-800:]}")
    return subprocess.CompletedProcess(cmd, p.returncode, out, err)


def run(cmd, timeout=None, check=False, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, **env} if env else None)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} exited {p.returncode}: {p.stderr.strip()[-400:]}")
    return p


# ─── Image references ────────────────────────────────────────────────────────

def normalize_ref(ref):
    """Canonical form so 'nginx', 'docker.io/nginx:latest' and
    'docker.io/library/nginx:latest' all compare equal."""
    if not ref or ref.startswith("sha256:"):
        return ref
    name, _, digest = ref.partition("@")
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, path = parts[0], parts[1:]
    else:
        registry, path = "docker.io", parts
    if registry in ("index.docker.io", "registry-1.docker.io"):
        registry = "docker.io"
    if registry == "docker.io" and len(path) == 1:
        path = ["library"] + path
    last = path[-1]
    if ":" in last:
        repo, tag = last.rsplit(":", 1)
    else:
        repo, tag = last, ("" if digest else "latest")
    out = "/".join([registry] + path[:-1] + [repo])
    if tag:
        out += ":" + tag
    if digest:
        out += "@" + digest
    return out


def compose_images(ctx):
    """Map normalized ref -> {"ref": as written, "projects": [...]} for every
    service image in every compose file under the configured roots."""
    images = {}
    for root in shlex.split(ctx.get("scan", "compose_roots")):
        root = Path(os.path.expanduser(root))
        if not root.is_dir():
            ctx.log(f"Compose root {root} not found, skipping", "WARN")
            continue
        for d in sorted(p for p in root.iterdir() if p.is_dir()):
            cfile = next((d / n for n in COMPOSE_NAMES if (d / n).is_file()), None)
            if not cfile:
                ctx.debug(f"   {d.name}: no compose file, skipped")
                continue
            p = run(["docker", "compose", "-f", str(cfile), "--env-file", "/dev/null", "config", "--no-interpolate", "--format", "json"], timeout=60)
            if p.returncode != 0:
                ctx.log(f"Could not parse {cfile}: {p.stderr.strip()[-300:]}", "ERROR")
                continue
            cfg = json.loads(p.stdout)
            project = cfg.get("name") or d.name
            for svc_name, svc in (cfg.get("services") or {}).items():
                ref = svc.get("image")
                if not ref:
                    # build-only service: compose names the image <project>-<service>
                    ref = f"{project}-{svc_name}"
                entry = images.setdefault(normalize_ref(ref), {
                    "ref": ref, "projects": [], "build": bool(svc.get("build")),
                })
                entry["projects"].append({"project": project, "service": svc_name, "path": str(d)})
                ctx.log(f"   {project}/{svc_name}: {ref}{' (built locally)' if svc.get('build') else ''}")
    ctx.log(f"   {len(images)} distinct images in compose files")
    return images


def compose_images_quiet(ctx):
    level, ctx.min_level = ctx.min_level, LOG_LEVELS["WARN"]
    try:
        return compose_images(ctx)
    finally:
        ctx.min_level = level


def running_containers():
    ids = run(["docker", "ps", "-q"], check=True).stdout.split()
    if not ids:
        return []
    out = []
    for c in json.loads(run(["docker", "inspect"] + ids, check=True).stdout):
        labels = c.get("Config", {}).get("Labels") or {}
        out.append({
            "name": c["Name"].lstrip("/"),
            "image": c["Config"]["Image"],
            "image_id": c["Image"],
            "project": labels.get("com.docker.compose.project", ""),
            "service": labels.get("com.docker.compose.service", ""),
            "working_dir": labels.get("com.docker.compose.project.working_dir", ""),
            "state": c.get("State", {}).get("Status", ""),
        })
    return out


def repo_digests(image_ids):
    """image ID -> the registry digests docker recorded when it pulled the
    image (empty for images built here)."""
    p = run(["docker", "image", "inspect"] + image_ids, timeout=60, check=True)
    return {d["Id"]: [x.partition("@")[2] for x in d.get("RepoDigests") or []]
            for d in json.loads(p.stdout)}


def local_image_id(ref):
    p = run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], timeout=60)
    out = p.stdout.strip()
    return out if p.returncode == 0 and out.startswith("sha256:") else ""


# ─── Low priority ────────────────────────────────────────────────────────────

IOPRIO_SYSCALL = {"x86_64": 251, "aarch64": 30}


def lower_priority(level):
    """Drop this process (and so every syft/grype child) to nice 19 and the
    lowest I/O priority. 'low' = best-effort level 7; 'idle' = only use the
    disk when nothing else wants it (needs the BFQ scheduler to take effect,
    and can stall scans indefinitely on a busy disk). 'normal' = no change."""
    if level == "normal":
        return
    try:
        os.nice(19)
    except OSError:
        pass
    nr = IOPRIO_SYSCALL.get(platform.machine())
    if nr is None:
        return
    ioprio = (3 << 13) if level == "idle" else ((2 << 13) | 7)
    try:
        ctypes.CDLL(None, use_errno=True).syscall(nr, 1, 0, ioprio)  # IOPRIO_WHO_PROCESS, self
    except OSError:
        pass


# ─── Registry digests ────────────────────────────────────────────────────────

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def registry_auth(registry):
    """base64 user:password for a registry from the docker config, if logged in."""
    cfg = Path(os.environ.get("DOCKER_CONFIG", Path.home() / ".docker")) / "config.json"
    try:
        auths = json.loads(cfg.read_text()).get("auths", {})
    except (OSError, json.JSONDecodeError):
        return None
    names = {registry}
    if registry == "docker.io":
        names |= {"index.docker.io", "registry-1.docker.io"}
    for k, v in auths.items():
        if re.sub(r"^https?://", "", k).split("/")[0] in names and v.get("auth"):
            return v["auth"]
    return None


def remote_digest(norm_ref, timeout=20):
    """Digest the tag currently points at, from one HEAD request. Nothing is
    downloaded, and Docker Hub doesn't count HEADs against the pull limit."""
    name, _, tag = norm_ref.partition("@")[0].rpartition(":")
    registry, _, repo = name.partition("/")
    host = "registry-1.docker.io" if registry == "docker.io" else registry
    url = f"https://{host}/v2/{repo}/manifests/{tag}"
    basic = registry_auth(registry)

    def head(authz=None):
        req = urllib.request.Request(url, method="HEAD", headers={"Accept": MANIFEST_TYPES})
        if authz:
            req.add_header("Authorization", authz)
        return urllib.request.urlopen(req, timeout=timeout)

    try:
        r = head()
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        chal = e.headers.get("WWW-Authenticate", "")
        if chal.lower().startswith("basic"):
            r = head(f"Basic {basic}")
        else:
            params = dict(re.findall(r'(\w+)="([^"]*)"', chal))
            q = {"service": params.get("service", ""), "scope": params.get("scope", f"repository:{repo}:pull")}
            treq = urllib.request.Request(params["realm"] + "?" + urllib.parse.urlencode(q))
            if basic:
                treq.add_header("Authorization", f"Basic {basic}")
            tok = json.loads(urllib.request.urlopen(treq, timeout=timeout).read())
            r = head(f"Bearer {tok.get('token') or tok.get('access_token')}")
    return r.headers.get("Docker-Content-Digest")


# ─── syft + grype ────────────────────────────────────────────────────────────

TOOL_ENV = {
    "GRYPE_DB_AUTO_UPDATE": "false",       # refreshed once per run in grype_prepare()
    # grype otherwise re-hashes the whole ~3 GB DB on every start. The download
    # is already checksum-verified, and this was most of a run's disk I/O.
    "GRYPE_DB_VALIDATE_BY_HASH_ON_START": "false",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
}


def grype_db_built(ctx):
    p = run(["grype", "db", "status", "-o", "json"], timeout=120, env=TOOL_ENV)
    try:
        return json.loads(p.stdout).get("built", "") if p.returncode == 0 else ""
    except json.JSONDecodeError:
        return ""


def grype_prepare(ctx):
    """Update the vulnerability DB once per run. Returns grype/db metadata."""
    if ctx.db_meta is not None:
        return ctx.db_meta
    meta = {"grype_version": "", "syft_version": "", "db_built": ""}
    with ctx.phase("Vulnerability database"):
        for tool in ("grype", "syft"):
            p = run([tool, "version", "-o", "json"], timeout=120, env=TOOL_ENV)
            try:
                meta[f"{tool}_version"] = json.loads(p.stdout).get("version", "")
            except json.JSONDecodeError:
                pass
        before = grype_db_built(ctx)
        ctx.log(f"   grype {meta['grype_version']}, syft {meta['syft_version']}; "
                f"current DB built {fmt_when(before) if before else 'never (none cached)'}")
        ctx.log("   checking for a newer DB (a new one is ~3 GB unpacked, written at the disk cap)")
        p = run_watched(ctx, ["grype", "db", "update"], "updating the vulnerability DB", timeout=1800,
                        env={"GRYPE_CHECK_FOR_APP_UPDATE": "false"})
        if p.returncode != 0:
            ctx.log(f"   DB update failed, using the cached DB: {tool_error(p.stderr, p.returncode, 'grype')}", "WARN")
        meta["db_built"] = grype_db_built(ctx)
        if meta["db_built"] and meta["db_built"] != before:
            ctx.log(f"   DB updated: now built {fmt_when(meta['db_built'])}")
        elif meta["db_built"]:
            ctx.log("   DB already current")
        else:
            ctx.log("   No usable vulnerability DB; scans will fail", "ERROR")
    ctx.db_meta = meta
    return meta


def summarize_grype(doc):
    vulns = {}
    for m in doc.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        key = (v["id"], a["name"], a["version"])
        if key in vulns:
            continue
        alias = ""
        if not v["id"].startswith("CVE-"):
            alias = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r["id"].startswith("CVE-")), "")
        epss = [e.get("epss", 0) for e in v.get("epss") or []]
        sev = v.get("severity") or "Unknown"
        vulns[key] = {
            "id": v["id"],
            "alias": alias,
            "severity": sev if sev in SEV_RANK else "Unknown",
            "package": a["name"],
            "version": a["version"],
            "type": a.get("type", ""),
            "fix": (v.get("fix") or {}).get("versions") or [],
            "fix_state": (v.get("fix") or {}).get("state") or "",
            "epss": max(epss) if epss else None,
            "kev": bool(v.get("knownExploited")),
            "risk": v.get("risk"),
            "url": v.get("dataSource") or "",
        }
    vl = sorted(vulns.values(), key=lambda x: (SEV_RANK[x["severity"]], not x["kev"], -(x["risk"] or 0), x["id"]))
    counts = {s: 0 for s in SEVERITIES}
    fixable = {s: 0 for s in SEVERITIES}
    for x in vl:
        counts[x["severity"]] += 1
        if x["fix"]:
            fixable[x["severity"]] += 1
    tgt = (doc.get("source") or {}).get("target") or {}
    distro = doc.get("distro") or {}
    return {
        "counts": counts,
        "fixable": fixable,
        "kev": sum(1 for x in vl if x["kev"]),
        "vulns": vl,
        "distro": " ".join(x for x in (distro.get("name"), distro.get("version")) if x),
        "digest": tgt.get("manifestDigest") or (tgt.get("repoDigests") or [""])[0],
        "image_id": tgt.get("imageID", ""),
        "size": tgt.get("imageSize") or 0,
    }


def tool_error(stderr, rc, tool):
    """The tool's last error line, without its log prefix and progress noise."""
    lines = [l.strip() for l in stderr.splitlines() if l.strip()]
    errs = [l for l in lines if "error" in l.lower() or "failed" in l.lower()]
    msg = (errs or lines or [f"{tool} exited {rc}"])[-1]
    return msg.split("] ", 1)[-1][:300]


def make_sbom(ctx, source, dest):
    """Pull + unpack the image with syft and write its SBOM. This is the only
    heavy step, so it gets one retry for transient registry errors."""
    tmp = dest.with_name(dest.name + ".part")
    err = None
    for attempt in (1, 2):
        started = time.monotonic()
        try:
            p = run_watched(ctx, ["syft", source, "-o", f"syft-json={tmp}", "-q"], "pulling and cataloguing",
                            timeout=int(ctx.get("scan", "scan_timeout")), env=TOOL_ENV)
        except subprocess.TimeoutExpired:
            tmp.unlink(missing_ok=True)
            return f"image pull/unpack timed out after {fmt_secs(int(ctx.get('scan', 'scan_timeout')))}"
        if p.returncode == 0 and tmp.is_file():
            os.replace(tmp, dest)
            try:
                n = len(json.loads(dest.read_text()).get("artifacts", []))
            except (OSError, json.JSONDecodeError):
                n = "?"
            ctx.log(f"   SBOM built in {fmt_secs(time.monotonic() - started)}: {n} packages, "
                    f"{dest.stat().st_size / 1048576:.1f} MB")
            return None
        tmp.unlink(missing_ok=True)
        err = tool_error(p.stderr, p.returncode, "syft")
        if attempt == 1:
            ctx.log(f"   syft failed ({err}); retrying in 10s", "WARN")
            time.sleep(10)
    return err


def scan_one(ctx, kind, ref):
    """kind 'registry' (ref = image reference) or 'docker' (ref = local image name or id; cached by image id)."""
    started = time.monotonic()
    max_age = float(ctx.get("scan", "sbom_max_age_days")) * 86400

    if kind == "registry":
        norm = normalize_ref(ref)
        try:
            digest = remote_digest(norm)
            ctx.log(f"   registry digest {digest[:19]}…")
        except (urllib.error.URLError, OSError, KeyError, ValueError, TypeError) as e:
            ctx.log(f"   could not resolve the registry digest ({e}); pulling by tag, no caching", "WARN")
            digest = None
        source = f"registry:{norm.partition('@')[0].rpartition(':')[0]}@{digest}" if digest else f"registry:{ref}"
    else:
        # Key the SBOM cache by the image ID, never the tag: a rebuilt local
        # image keeps its tag (e.g. my-app:latest), and a tag-keyed cache
        # kept reporting the old image's packages for up to sbom_max_age_days.
        p = run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], timeout=60)
        image_id = p.stdout.strip() if p.returncode == 0 else ""
        pruned_cached = False
        if not image_id.startswith("sha256:"):
            if ref.startswith("sha256:") and (ctx.sbom_dir / f"{ref.replace(':', '-')}.json").is_file():
                image_id = ref
                pruned_cached = True
                ctx.log(f"   pruned local image {ref[:19]}…: using cached SBOM")
            else:
                err = tool_error(p.stderr, p.returncode, "docker image inspect")
                ctx.log(f"   could not resolve local image {ref}: {err}", "ERROR")
                return {"error": err, "scanned_at": now_iso(), "secs": round(time.monotonic() - started, 1)}
        else:
            ctx.log(f"   local image {ref} ({image_id[:19]}…)")
        digest, source = image_id, f"docker:{ref}"

    # No digest means no safe cache key: build a throwaway SBOM.
    sbom = ctx.sbom_dir / (f"{digest.replace(':', '-')}.json" if digest else f"untracked-{os.getpid()}.json")
    age = time.time() - sbom.stat().st_mtime if digest and sbom.is_file() else None
    cached = (age is not None and age < max_age) or (kind != "registry" and pruned_cached)
    if cached:
        ctx.log(f"   image unchanged: using cached SBOM from {age / 86400:.1f} days ago")
    else:
        if age is not None:
            why = f"cached SBOM is {age / 86400:.1f} days old (refresh every {ctx.get('scan', 'sbom_max_age_days')})"
        elif digest:
            why = "new digest, no cached SBOM"
        else:
            why = "no digest to cache by"
        ctx.log(f"   {why}: {'pulling' if kind == 'registry' else 'exporting'} the image to build one")
        err = make_sbom(ctx, source, sbom)
        if err:
            return {"error": err, "scanned_at": now_iso(), "secs": round(time.monotonic() - started, 1)}

    try:
        t = time.monotonic()
        p = run_watched(ctx, ["grype", f"sbom:{sbom}", "-o", "json"], "matching vulnerabilities",
                        timeout=int(ctx.get("scan", "scan_timeout")), env=TOOL_ENV)
        ctx.debug(f"   vulnerability match took {fmt_secs(time.monotonic() - t)}")
    except subprocess.TimeoutExpired:
        return {"error": "vulnerability match timed out", "scanned_at": now_iso()}
    finally:
        if digest is None:
            sbom.unlink(missing_ok=True)
    secs = round(time.monotonic() - started, 1)
    if p.returncode != 0:
        return {"error": tool_error(p.stderr, p.returncode, "grype"), "scanned_at": now_iso(), "secs": secs}
    try:
        res = summarize_grype(json.loads(p.stdout))
    except (json.JSONDecodeError, KeyError) as e:
        return {"error": f"unreadable grype output: {e}", "scanned_at": now_iso(), "secs": secs}
    sbom_at = dt.datetime.fromtimestamp(sbom.stat().st_mtime).astimezone().isoformat(timespec="seconds") if digest else now_iso()
    res.update(scanned_at=now_iso(), secs=secs, cached=cached, sbom_at=sbom_at, ref_digest=digest or "")
    return res


def scan_many(ctx, jobs):
    """jobs: list of (key, kind, ref, label). Returns {key: result}."""
    results = {}

    total = len(jobs)

    def work(numbered):
        i, (key, kind, ref, label) = numbered
        ctx.log(f"[{i}/{total}] {label}")
        r = scan_one(ctx, kind, ref)
        if r.get("error"):
            ctx.log(f"   FAILED: {r['error']}", "ERROR")
        else:
            c = r["counts"]
            how = "cached SBOM" if r["cached"] else "new SBOM"
            ctx.log(f"   result: {c['Critical']} critical, {c['High']} high, {c['Medium']} medium, "
                    f"{c['Low']} low, {r['kev']} known-exploited ({how}, {fmt_secs(r['secs'])})")
        return key, r

    with ThreadPoolExecutor(max_workers=max(1, int(ctx.get("scan", "workers")))) as pool:
        for key, r in pool.map(work, enumerate(jobs, 1)):
            results[key] = r
    return results


def prune_sboms(ctx):
    """Drop SBOMs for digests no scan has used in two refresh periods."""
    cutoff = time.time() - 2 * float(ctx.get("scan", "sbom_max_age_days")) * 86400
    removed, kept, size = 0, 0, 0
    for f in ctx.sbom_dir.glob("*.json*"):
        try:
            if f.stat().st_mtime < cutoff:  # in-use SBOMs are rewritten every max_age
                f.unlink()
                removed += 1
            else:
                kept += 1
                size += f.stat().st_size
        except OSError:
            pass
    ctx.log(f"   SBOM cache: {kept} SBOMs, {size / 1048576:.0f} MB"
            f"{f'; removed {removed} unused' if removed else ''}")


# ─── node ────────────────────────────────────────────────────────────────────

def cmd_node(ctx):
    with ctx.phase("Compose files"):
        compose = compose_images(ctx)
    with ctx.phase("Running containers"):
        containers = running_containers()
        images = {}  # image_id -> {ref, containers, in_compose, build}
        for c in containers:
            norm = normalize_ref(c["image"])
            # When automaint runs cc.sh with -self automaint, the new automaint
            # image is pulled/built in step 2 while the container recreates in
            # step 4 (after vulnscan). Scan the newly pulled/built image ID.
            if c.get("name") == "automaint" or c.get("service") == "automaint":
                latest_id = local_image_id(c["image"])
                if latest_id and latest_id != c["image_id"]:
                    ctx.log(f"   {c['image']}: automaint self-update pending; scanning {latest_id[7:19]} instead of {c['image_id'][7:19]}")
                    c["image_id"] = latest_id
            e = images.setdefault(c["image_id"], {
                "ref": c["image"], "containers": [], "in_compose": norm in compose,
                "build": bool(compose.get(norm, {}).get("build")),
            })
            e["containers"].append({k: c[k] for k in ("name", "project", "service", "working_dir")})
        digests = repo_digests(list(images)) if images else {}
        for iid, e in images.items():
            e["repo_digests"] = digests.get(iid, [])
            names = ", ".join(c["name"] for c in e["containers"])
            where = "" if e["in_compose"] else ", not in any compose file"
            ctx.log(f"   {e['ref']} ({iid[7:19]}): {names}{where}")
            # A rebuild keeps the tag but not the container: until it's
            # recreated, the container still runs the old image.
            if e["build"]:
                current = local_image_id(e["ref"])
                if current and current != iid:
                    e["rebuilt"] = current
                    ctx.log(f"   {e['ref']} was rebuilt ({current[7:19]}) but {names} still runs the old image", "WARN")

        # Also scan locally built images that have no running container.
        known_ids = set(images) | {e["rebuilt"] for e in images.values() if e.get("rebuilt")}
        known_aliases = set()
        for e in images.values():
            known_aliases.update(_cve_aliases(e["ref"]))
            for c in e["containers"]:
                if c.get("project"):
                    known_aliases.update(_cve_aliases(e["ref"], c["project"]))
        for b in _discover_local_builds(ctx):
            iid = local_image_id(b["image"])
            if not iid or iid in known_ids:
                continue
            aliases = set(_cve_aliases(b["image"], b["stack"]))
            if aliases & known_aliases:
                continue
            images[iid] = {
                "ref": b["image"],
                "containers": [],
                "in_compose": normalize_ref(b["image"]) in compose,
                "build": True,
                "local_build": True,
                "stack": b["stack"],
                "repo_digests": [],
            }
            known_ids.add(iid)
            known_aliases.update(aliases)
            ctx.log(f"   {b['image']} ({iid[7:19]}): local build ({b['stack']}, not running)")

        n_local = sum(1 for e in images.values() if not e["containers"])
        ctx.log(f"   {len(containers)} running containers use {len(images) - n_local} image(s)"
                + (f" plus {plural(n_local, 'non-running local build')}" if n_local else ""))

    meta = {}
    results = {}
    if images:
        meta = grype_prepare(ctx)
        jobs = [(iid, "docker", iid,
                 f"{e['ref']} ({iid[7:19]}, running as {', '.join(c['name'] for c in e['containers'])})"
                 if e["containers"] else f"{e['ref']} ({iid[7:19]}, local build, not running)")
                for iid, e in images.items()]
        jobs += [(f"rebuilt:{iid}", "docker", e["rebuilt"], f"{e['ref']} ({e['rebuilt'][7:19]}, newer local build, not running yet)")
                 for iid, e in images.items() if e.get("rebuilt")]
        with ctx.phase(f"Scan {len(jobs)} image(s)"):
            results = scan_many(ctx, jobs)

    doc = {
        "host": HOST,
        "at": now_iso(),
        "containers": containers,
        "images": [dict(image_id=iid, **e, result=results.get(iid, {}),
                        rebuilt_result=results.get(f"rebuilt:{iid}") if e.get("rebuilt") else None)
                   for iid, e in images.items()],
        **meta,
    }
    write_atomic(ctx.nodes_dir / f"{HOST}.json", json.dumps(doc))
    ctx.log(f"Wrote {ctx.nodes_dir / (HOST + '.json')}")


# ─── Maintenance status & CVE baseline tracking ──────────────────────────────

MAINT_FILE = "{}.maintenance.json"
CVES_FILE = "{}.cves.json"
BASELINE_FILE = "{}.baseline.json"
MAINT_MAX_AGE_HOURS = 30
CVE_BASELINE_MAX_AGE_HOURS = 24
CVE_BUCKETS = ("Critical", "High", "Other")


def _bucket_sev(sev):
    if sev in ("Critical", "High"):
        return sev
    if sev in ("Medium", "Low"):
        return "Other"
    return None


def _remaining_from_counts(counts):
    if not counts:
        return None
    if "Other" in counts and "Medium" not in counts:
        return {
            "Critical": int(counts.get("Critical", 0)),
            "High": int(counts.get("High", 0)),
            "Other": int(counts.get("Other", 0)),
        }
    return {
        "Critical": int(counts.get("Critical", 0)),
        "High": int(counts.get("High", 0)),
        "Other": int(counts.get("Medium", 0)) + int(counts.get("Low", 0)),
    }


def _cve_aliases(ref, stack=""):
    """Lookup keys so `app:latest`, `namespace/app:latest`, and
    `docker.io/namespace/app:latest` resolve to the same tracked image."""
    keys = []
    if ref:
        norm = normalize_ref(ref)
        s_norm = short_ref(norm)
        s_ref = short_ref(ref)
        base = s_ref.partition(":")[0].rpartition("/")[2]
        for k in (s_ref, s_norm, norm, ref, f"{base}:latest", base):
            if k and k not in keys:
                keys.append(k)
    if stack:
        for k in (stack, f"{stack}:latest"):
            if k not in keys:
                keys.append(k)
    return keys


def _lookup_cve_entry(state, ref, stack=""):
    if not state or not isinstance(state.get("images"), dict):
        return None
    imgs = state["images"]
    for k in _cve_aliases(ref, stack):
        if k in imgs:
            return imgs[k]
    target_set = set(_cve_aliases(ref, stack))
    for v in imgs.values():
        if not isinstance(v, dict):
            continue
        if target_set & set(_cve_aliases(v.get("ref", ""), v.get("stack", ""))):
            return v
    return None


def _build_cve_entry(ref, res, image_id="", stack=""):
    counts = (res or {}).get("counts") or {}
    rem = _remaining_from_counts(counts) or {"Critical": 0, "High": 0, "Other": 0}
    vulns = [
        {"id": v["id"], "package": v["package"], "severity": v["severity"]}
        for v in ((res or {}).get("vulns") or [])
        if isinstance(v, dict) and _bucket_sev(v.get("severity"))
    ]
    return {
        "ref": short_ref(ref),
        "norm": normalize_ref(ref),
        "stack": stack,
        "image_id": image_id or (res or {}).get("image_id") or (res or {}).get("ref_digest") or "",
        "counts": {
            "Critical": int(counts.get("Critical", 0)),
            "High": int(counts.get("High", 0)),
            "Medium": int(counts.get("Medium", 0)),
            "Low": int(counts.get("Low", 0)),
        },
        "remaining": rem,
        "vulns": vulns,
    }


def save_cves_remaining(ctx, host, report):
    """Persist the number of CVEs remaining after a completed run so the next
    run can compute the delta of CVEs resolved."""
    images = {}
    for img in report.get("images") or []:
        if img.get("idle") or img.get("error") or not img.get("counts"):
            continue
        projs = sorted({p["project"] for p in (img.get("projects") or []) if p.get("project")})
        stack = projs[0] if projs else ""
        entry = _build_cve_entry(img["ref"], img, image_id=img.get("image_id", ""), stack=stack)
        images[entry["ref"]] = entry

    for n in report.get("nodes") or []:
        if n.get("host") != host:
            continue
        m = n.get("maintenance") or {}
        for item in ((m.get("build") or {}).get("builds") or []) + (m.get("cve_items") or []):
            ref = item.get("image")
            if not ref or not (item.get("counts") or item.get("remaining")):
                continue
            key = short_ref(ref)
            existing = _lookup_cve_entry({"images": images}, ref, item.get("stack", ""))
            if existing and existing.get("vulns"):
                continue
            c = item.get("counts") or {}
            rem = item.get("remaining") or _remaining_from_counts(c) or {"Critical": 0, "High": 0, "Other": 0}
            images[key] = {
                "ref": key,
                "norm": normalize_ref(ref),
                "stack": item.get("stack", ""),
                "image_id": item.get("new_id") or item.get("image_id") or "",
                "counts": {
                    "Critical": int(c.get("Critical", rem.get("Critical", 0))),
                    "High": int(c.get("High", rem.get("High", 0))),
                    "Medium": int(c.get("Medium", rem.get("Other", 0))),
                    "Low": int(c.get("Low", 0)),
                },
                "remaining": rem,
                "vulns": existing.get("vulns", []) if existing else [],
            }

    doc = {
        "host": host,
        "at": report.get("generated") or now_iso(),
        "images": images,
    }
    write_atomic(ctx.nodes_dir / CVES_FILE.format(host), json.dumps(doc))
    ctx.log(f"   saved post-run CVEs remaining for {len(images)} image(s) to {ctx.nodes_dir / CVES_FILE.format(host)}")
    return doc


def _overlay_prev_day_snapshot(ctx, state):
    """If `state` was already updated earlier on `today` (from an earlier run on
    the same calendar day), overlay the most recent prior day's snapshot counts
    so a same-day re-run still measures CVEs resolved since the previous day's
    completed run."""
    if not state or not isinstance(state.get("images"), dict) or not state.get("at"):
        return state
    try:
        state_date = parse_iso(state["at"]).astimezone().date().isoformat()
    except ValueError:
        return state
    today = dt.date.today().isoformat()
    if state_date != today:
        return state
    snaps = sorted(ctx.snap_dir.glob("*.json"))
    prev = None
    for f in reversed(snaps):
        if f.stem < today:
            try:
                prev = json.loads(f.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            break
    if not prev or not isinstance(prev.get("images"), dict):
        return state
    out_images = dict(state["images"])
    for snap_key, snap_img in prev["images"].items():
        if not isinstance(snap_img, dict) or not snap_img.get("counts"):
            continue
        ref = snap_img.get("ref") or snap_key.partition("@")[0]
        sref = short_ref(ref)
        rem = snap_img.get("remaining") or _remaining_from_counts(snap_img["counts"])
        existing = _lookup_cve_entry({"images": out_images}, ref)
        if existing:
            merged = dict(existing)
            merged["counts"] = snap_img["counts"]
            merged["remaining"] = rem
            merged.pop("vulns", None)
            merged.pop("image_id", None)
            out_images[merged.get("ref", sref)] = merged
        else:
            out_images[sref] = {
                "ref": sref,
                "norm": normalize_ref(ref),
                "stack": "",
                "image_id": "",
                "counts": snap_img["counts"],
                "remaining": rem,
            }
    return {"host": state.get("host", HOST), "at": prev.get("at") or state["at"], "images": out_images}


def load_cves_state(ctx, host):
    """Load the last completed run's CVE state for `host`, or synthesize it from
    existing report/node/snapshot files if `<host>.cves.json` does not exist yet."""
    f = ctx.nodes_dir / CVES_FILE.format(host)
    if f.is_file():
        try:
            d = json.loads(f.read_text())
            if isinstance(d, dict) and d.get("at") and isinstance(d.get("images"), dict):
                return _overlay_prev_day_snapshot(ctx, d)
        except (OSError, json.JSONDecodeError):
            pass

    images = {}
    at = None
    rep_f = ctx.site_dir / "report.json"
    if rep_f.is_file():
        try:
            rep = json.loads(rep_f.read_text())
            at = rep.get("generated")
            for img in rep.get("images") or []:
                if img.get("idle") or img.get("error") or not img.get("counts"):
                    continue
                projs = sorted({p["project"] for p in (img.get("projects") or []) if p.get("project")})
                entry = _build_cve_entry(img["ref"], img, image_id=img.get("image_id", ""), stack=projs[0] if projs else "")
                images[entry["ref"]] = entry
        except (OSError, json.JSONDecodeError):
            pass

    node_f = ctx.nodes_dir / f"{host}.json"
    if not images and node_f.is_file():
        try:
            nd = json.loads(node_f.read_text())
            at = nd.get("at") or at
            for x in nd.get("images") or []:
                res = x.get("result") or {}
                if res.get("error") or not res.get("counts"):
                    continue
                entry = _build_cve_entry(x["ref"], res, image_id=x.get("image_id", ""))
                images[entry["ref"]] = entry
        except (OSError, json.JSONDecodeError):
            pass

    if not images or not at:
        return None
    return _overlay_prev_day_snapshot(ctx, {"host": host, "at": at, "images": images})


def load_baseline_state(ctx, host):
    """Return the pre-update baseline locked for this maintenance run, falling
    back to the last completed run's CVE state."""
    bf = ctx.nodes_dir / BASELINE_FILE.format(host)
    if bf.is_file():
        try:
            d = json.loads(bf.read_text())
            if isinstance(d, dict) and d.get("at") and isinstance(d.get("images"), dict):
                return _overlay_prev_day_snapshot(ctx, d)
        except (OSError, json.JSONDecodeError):
            pass
    return load_cves_state(ctx, host)


def _scan_current_for_baseline(ctx):
    """Scan all currently running container images and local build images before
    updates run, returning a fresh CVE state dict."""
    grype_prepare(ctx)
    jobs = {}
    ref_meta = {}
    for c in running_containers():
        iid = c["image_id"]
        ref = c["image"]
        stack = c.get("project", "")
        ref_meta[short_ref(ref)] = (ref, iid, stack)
        if iid and iid not in jobs:
            jobs[iid] = (iid, "docker", iid, f"{ref} ({iid[7:19]}, baseline before update)")
    for b in _discover_local_builds(ctx):
        ref = b["image"]
        stack = b["stack"]
        iid = local_image_id(ref)
        if iid:
            ref_meta[short_ref(ref)] = (ref, iid, stack)
            if iid not in jobs:
                jobs[iid] = (iid, "docker", iid, f"{ref} ({iid[7:19]}, local build baseline)")
    results = {}
    if jobs:
        with ctx.phase(f"Baseline scan of {len(jobs)} image(s)"):
            results = scan_many(ctx, list(jobs.values()))
    images = {}
    for key, (ref, iid, stack) in ref_meta.items():
        res = results.get(iid)
        if res and not res.get("error") and res.get("counts"):
            images[key] = _build_cve_entry(ref, res, image_id=iid, stack=stack)
    return {"host": HOST, "at": now_iso(), "images": images}


def cmd_baseline(ctx, max_age_hours=CVE_BASELINE_MAX_AGE_HOURS):
    """Ensure a fresh (< 24h old) CVE baseline exists before automaint runs
    image builds/updates. Rescans before updates if the last run's data is missing
    or older than `max_age_hours`."""
    raw_at = None
    f_cves = ctx.nodes_dir / CVES_FILE.format(HOST)
    if f_cves.is_file():
        try:
            raw_at = json.loads(f_cves.read_text()).get("at")
        except (OSError, json.JSONDecodeError):
            pass
    state = load_cves_state(ctx, HOST)
    age_hours = None
    check_at = raw_at or (state or {}).get("at")
    if check_at:
        try:
            age_hours = (dt.datetime.now().astimezone() - parse_iso(check_at)).total_seconds() / 3600
        except ValueError:
            age_hours = None

    if state is None or age_hours is None or age_hours > max_age_hours:
        why = "missing" if age_hours is None else f"{age_hours:.1f}h old (> {max_age_hours}h)"
        ctx.log(f"Last run CVE data is {why}; rescanning before updates to determine baseline")
        state = _scan_current_for_baseline(ctx)
        write_atomic(ctx.nodes_dir / CVES_FILE.format(HOST), json.dumps(state))
    else:
        # Fill in any local build images that were not part of the running-container report.
        missing_builds = [
            b for b in _discover_local_builds(ctx)
            if _lookup_cve_entry(state, b["image"], b["stack"]) is None and local_image_id(b["image"])
        ]
        if missing_builds:
            grype_prepare(ctx)
            jobs = []
            for b in missing_builds:
                iid = local_image_id(b["image"])
                jobs.append((b["image"], "docker", iid, f"{b['image']} ({iid[7:19]}, baseline fill)"))
            with ctx.phase(f"Baseline scan of {len(jobs)} non-running build image(s)"):
                res_map = scan_many(ctx, jobs)
            for b in missing_builds:
                res = res_map.get(b["image"])
                if res and not res.get("error") and res.get("counts"):
                    entry = _build_cve_entry(b["image"], res, image_id=local_image_id(b["image"]), stack=b["stack"])
                    state["images"][entry["ref"]] = entry
        ctx.log(f"Using last run CVE data from {fmt_when(state['at'])} ({age_hours:.1f}h since last run) as pre-update baseline")
        if not f_cves.is_file():
            write_atomic(f_cves, json.dumps(state))

    write_atomic(ctx.nodes_dir / BASELINE_FILE.format(HOST), json.dumps(state))
    ctx.log(f"Wrote baseline ({len(state.get('images', {}))} image(s)) to {ctx.nodes_dir / BASELINE_FILE.format(HOST)}")


def parse_maintenance(text):
    """automaint's status document -> the fields the report uses. Loose:
    unknown keys are dropped and missing optional ones get defaults. Raises
    ValueError if it isn't usable (not JSON, or no valid `finished` time)."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"not JSON ({e})")
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    times = {}
    for k in ("started", "finished"):
        try:
            d = parse_iso(str(doc[k]))
            times[k] = (d if d.tzinfo else d.astimezone()).isoformat(timespec="seconds")
        except (KeyError, ValueError):
            if k == "finished":
                raise ValueError(f"missing or invalid 'finished' time: {doc.get(k)!r}")
            times[k] = ""
    steps = []
    for st in doc.get("steps") or []:
        if not isinstance(st, dict):
            continue
        lines = st.get("lines") or []
        steps.append({"name": str(st.get("name") or "?"), "ok": bool(st.get("ok", True)),
                      "lines": [str(x) for x in (lines if isinstance(lines, list) else [lines])]})
    ok = doc.get("ok")
    out = {
        "version": doc.get("version", 1),
        "host": str(doc.get("host") or ""),
        **times,
        # No overall flag: failed if any step failed.
        "ok": bool(ok) if ok is not None else all(st["ok"] for st in steps),
        "summary": str(doc.get("summary") or ""),
        "steps": steps,
        "log": str(doc.get("log") or ""),
    }
    for k in ("errors", "backup", "build", "update", "restore_test", "cve_items"):
        if k in doc and doc[k] is not None:
            out[k] = doc[k]
    return out


def save_maintenance(ctx, text):
    """Validate and store this node's maintenance status. A bad document is
    logged and skipped; it never stops the scan. text may be the ValueError
    main() got reading it."""
    try:
        if isinstance(text, ValueError):
            raise text
        m = parse_maintenance(text)
    except ValueError as e:
        ctx.log(f"Maintenance status ignored: {e}", "WARN")
        return
    if m["host"] and m["host"].split(".")[0] != HOST:
        ctx.log(f"Maintenance status is for host {m['host']!r}, not {HOST}; saving it as {HOST}'s", "WARN")
    # If an earlier maintenance run already completed on the same calendar day,
    # carry forward any earlier same-day pulled updates so a manual re-run later
    # the same day still shows images pulled earlier today.
    mf = ctx.nodes_dir / MAINT_FILE.format(HOST)
    if mf.is_file():
        try:
            prev_m = json.loads(mf.read_text())
            prev_day = parse_iso(prev_m["finished"]).astimezone().date()
            new_day = parse_iso(m["finished"]).astimezone().date()
            if prev_day == new_day and isinstance(prev_m.get("update"), dict):
                prev_upd = prev_m["update"]
                cur_upd = m.setdefault("update", {
                    "ok": True, "images_updated": 0, "images_current": 0,
                    "updated_services": [], "updates": [],
                })
                cur_svcs = list(cur_upd.get("updated_services") or [])
                orig_len = len(cur_svcs)
                cur_recs = {f"{u.get('stack')}/{u.get('service')}": u for u in (cur_upd.get("updates") or []) if isinstance(u, dict)}
                for svc in prev_upd.get("updated_services") or []:
                    if svc not in cur_svcs:
                        cur_svcs.append(svc)
                for u in prev_upd.get("updates") or []:
                    if isinstance(u, dict):
                        k = f"{u.get('stack')}/{u.get('service')}"
                        if k not in cur_recs:
                            cur_recs[k] = u
                added_svcs = len(cur_svcs) - orig_len
                cur_upd["updated_services"] = cur_svcs
                cur_upd["updates"] = list(cur_recs.values())
                cur_upd["images_updated"] = len(cur_svcs)
                if added_svcs > 0:
                    cur_upd["images_current"] = max(0, int(cur_upd.get("images_current", 0)) - added_svcs)
            if prev_day == new_day and isinstance(prev_m.get("build"), dict) and isinstance(m.get("build"), dict):
                prev_b_map = {
                    b.get("image"): b.get("old_id")
                    for b in (prev_m["build"].get("builds") or [])
                    if isinstance(b, dict) and b.get("image") and b.get("old_id")
                }
                for b in m["build"].get("builds") or []:
                    if isinstance(b, dict) and b.get("image") in prev_b_map:
                        b["old_id"] = prev_b_map[b["image"]]
        except (OSError, json.JSONDecodeError, KeyError, ValueError):
            pass
    m.update(host=HOST, received=now_iso())
    write_atomic(mf, json.dumps(m))
    failed = [st["name"] for st in m["steps"] if not st["ok"]]
    ctx.log(f"Maintenance status saved: {'OK' if m['ok'] else 'FAILED'}, finished {fmt_when(m['finished'])}"
            f"{'; failed: ' + ', '.join(failed) if failed else ''}")


def load_maintenance(ctx, host):
    """A node's stored maintenance status, flagged stale if it finished over
    MAINT_MAX_AGE_HOURS ago. None if there is none."""
    f = ctx.nodes_dir / MAINT_FILE.format(host)
    if not f.is_file():
        return None
    try:
        m = json.loads(f.read_text())
        m["stale"] = (dt.datetime.now().astimezone() - parse_iso(m["finished"])
                      > dt.timedelta(hours=MAINT_MAX_AGE_HOURS))
    except (OSError, json.JSONDecodeError, KeyError, ValueError) as e:
        ctx.log(f"Unreadable maintenance file {f}: {e}", "WARN")
        return None
    return m


def _repo_candidates(repo, namespace=""):
    """Generate candidate local repository names without hardcoding a specific user."""
    base = repo.rpartition("/")[2]
    cands = [repo]
    ns = (namespace or "").strip().strip("/")
    if ns and f"{ns}/{base}" not in cands:
        cands.append(f"{ns}/{base}")
    p = run(["docker", "image", "ls", "--format", "{{.Repository}}"], timeout=15)
    if p.returncode == 0:
        for line in p.stdout.splitlines():
            r = line.strip()
            if r and r != "<none>" and (r == base or r.endswith(f"/{base}")) and r not in cands:
                cands.append(r)
    return cands


def _previous_build_id(repo, new_id, namespace=""):
    """Find the most recent dated tag (:YYYYMMDD) of `repo` whose image ID
    differs from `new_id`."""
    for candidate in _repo_candidates(repo, namespace):
        p = run(["docker", "image", "ls", "--format", "{{.Tag}}", candidate], timeout=30)
        if p.returncode != 0:
            continue
        dated = sorted((t.strip() for t in p.stdout.splitlines() if re.match(r"^\d{8}$", t.strip())), reverse=True)
        for t in dated:
            iid = local_image_id(f"{candidate}:{t}")
            if iid and iid != new_id:
                return iid
    return ""


def _image_disk_size(image_id="", ref="", cache=None, namespace=""):
    """Return the size of an image on disk in bytes (0 if unknown)."""
    candidates = []
    if image_id:
        candidates.append(image_id)
    if ref:
        s = short_ref(ref)
        base_repo = s.partition(":")[0].rpartition("/")[2]
        candidates.extend([ref, s])
        ns = (namespace or "").strip().strip("/")
        if ns:
            candidates.extend([f"{ns}/{s}", f"{ns}/{base_repo}:latest"])
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        p = run(["docker", "image", "inspect", "--format", "{{.Size}}", "--", cand], timeout=15)
        if p.returncode == 0 and p.stdout.strip().isdigit():
            sz = int(p.stdout.strip())
            if sz > 0:
                return sz
    if cache and image_id and isinstance(cache.get(image_id), dict):
        sz = cache[image_id].get("size") or 0
        if sz > 0:
            return int(sz)
    return 0


def _discover_local_builds(ctx, pushed_names=()):
    """Fallback when buildupdate.json predates per-image build records: inspect
    compose_roots for directories with an executable image-builder or Dockerfile."""
    builds = []
    for root in shlex.split(ctx.get("scan", "compose_roots")):
        root_p = Path(os.path.expanduser(root))
        if not root_p.is_dir():
            continue
        for d in sorted(p for p in root_p.iterdir() if p.is_dir()):
            ib = d / "image-builder"
            df = d / "Dockerfile"
            if not (os.access(ib, os.X_OK) or df.is_file()):
                continue
            img_name = d.name
            if os.access(ib, os.X_OK):
                try:
                    m = re.search(r'IMAGE:?="?([a-zA-Z0-9._-]+)', ib.read_text(errors="ignore"))
                    if m:
                        img_name = m.group(1)
                except OSError:
                    pass
            tag = f"{img_name}:latest"
            builds.append({
                "stack": d.name,
                "image": tag,
                "pushed": d.name in pushed_names or tag in pushed_names,
            })
    return builds


def _compute_cve_delta(prev_entry, old_res, new_res):
    """Compute (`resolved`, `remaining`, `previous_remaining`, `counts`) for an
    image using the tracked baseline CVEs remaining from the previous run (and
    any vulnerability set diff when the image changed)."""
    now_counts = (new_res or {}).get("counts") or {}
    now_rem = _remaining_from_counts(now_counts) or {"Critical": 0, "High": 0, "Other": 0}
    counts_out = {
        "Critical": int(now_counts.get("Critical", 0)),
        "High": int(now_counts.get("High", 0)),
        "Medium": int(now_counts.get("Medium", 0)),
        "Low": int(now_counts.get("Low", 0)),
        "Other": now_rem["Other"],
    }

    entry_rem = (prev_entry.get("remaining") or _remaining_from_counts(prev_entry.get("counts"))) if prev_entry else None
    old_rem = _remaining_from_counts(old_res["counts"]) if (old_res and not old_res.get("error") and old_res.get("counts")) else None
    if entry_rem and old_rem:
        prev_rem = {b: max(int(entry_rem.get(b, 0)), int(old_rem.get(b, 0))) for b in CVE_BUCKETS}
    else:
        prev_rem = entry_rem or old_rem or dict(now_rem)

    res_by_rem = {
        b: max(0, int(prev_rem.get(b, 0)) - int(now_rem.get(b, 0)))
        for b in CVE_BUCKETS
    }

    res_by_vulns = {b: 0 for b in CVE_BUCKETS}
    now_vulns = (new_res or {}).get("vulns") if new_res and not new_res.get("error") else None
    if now_vulns is not None:
        new_v = {(v["id"], v["package"]): _bucket_sev(v.get("severity")) for v in now_vulns if isinstance(v, dict) and _bucket_sev(v.get("severity"))}
        for cand_vulns in ((prev_entry or {}).get("vulns"), (old_res or {}).get("vulns") if old_res and not old_res.get("error") else None):
            if not cand_vulns:
                continue
            old_v = {(v["id"], v["package"]): _bucket_sev(v.get("severity")) for v in cand_vulns if isinstance(v, dict) and _bucket_sev(v.get("severity"))}
            for b in CVE_BUCKETS:
                cnt = sum(1 for k, b_sev in old_v.items() if b_sev == b and k not in new_v)
                if cnt > res_by_vulns[b]:
                    res_by_vulns[b] = cnt

    resolved = {b: max(res_by_rem[b], res_by_vulns[b]) for b in CVE_BUCKETS}
    return resolved, now_rem, prev_rem, counts_out


def enrich_maintenance(ctx, m, host, scanned_by_id=None):
    """Attach structured backup/build/update details (from automaint's state
    files if missing) and compute image size on disk, CVEs resolved
    (Critical/High/Other), and CVEs remaining for built and pulled images on
    this host."""
    if not m or host != HOST:
        return m
    changed = False
    roots = [Path(os.path.expanduser(r)) for r in shlex.split(ctx.get("scan", "compose_roots"))]
    state_dir = next((r / "automaint" / "state" for r in roots if (r / "automaint" / "state").is_dir()), None)

    if state_dir and (not m.get("backup") or not m.get("build") or not m.get("update")):
        def _load_state(name):
            p = state_dir / name
            try:
                return json.loads(p.read_text()) if p.is_file() else None
            except (OSError, json.JSONDecodeError):
                return None

        b = _load_state("backup.json")
        u = _load_state("buildupdate.json")
        rt = _load_state("restore-test.json")
        if b and not m.get("backup"):
            snap = b.get("snapshot", "")
            broot = b.get("backup_root", "")
            if snap and broot and snap.startswith(broot + "/"):
                snap = snap[len(broot) + 1:]
            m["backup"] = {
                "ok": b.get("errors", 0) == 0,
                "backups_done": b.get("backups_done", 0),
                "backed_up": b.get("backed_up", []),
                "failed_backups": b.get("failed_backups", []),
                "backup_size_bytes": b.get("backup_size_bytes", 0),
                "backup_sizes": b.get("backup_sizes", {}),
                "backup_bytes": b.get("backup_bytes", 0),
                "backup_root": broot,
                "snapshot": snap,
                "snapshots_removed": b.get("snapshots_removed", []),
                "seconds": b.get("seconds", 0),
                "errors": b.get("errors", 0),
            }
            changed = True
        if u and not m.get("build"):
            failed = u.get("failed_builds", [])
            m["build"] = {
                "ok": not failed,
                "images_built": u.get("images_built", 0),
                "built_images": u.get("built_images", []),
                "pushed_images": u.get("pushed_images", []),
                "builds": u.get("builds", []),
                "failed_builds": failed,
                "cleanup_bytes": u.get("cleanup_bytes", 0),
                "tags_removed": u.get("tags_removed", []),
            }
            changed = True
        if u and not m.get("update"):
            upd = u.get("updated_services", [])
            down = u.get("stacks_not_started", [])
            rb = u.get("rolled_back", [])
            failed = u.get("failed_builds", [])
            other = max(0, u.get("errors", 0) - len(failed) - len(down) - len(rb))
            m["update"] = {
                "ok": not down and not rb and other <= 0,
                "images_updated": u.get("images_updated", len(upd)),
                "images_current": u.get("images_current", 0),
                "updated_services": upd,
                "updates": u.get("updates", []),
                "rolled_back": rb,
                "stacks_not_started": down,
                "other_errors": other,
            }
            changed = True
        if rt and not m.get("restore_test"):
            m["restore_test"] = rt
            changed = True

    bld = m.get("build")
    if bld and bld.get("images_built", 0) > 0 and not bld.get("builds"):
        pushed_hint = set(bld.get("pushed_images") or [])
        if not pushed_hint and any("Published with --push" in l for st in m.get("steps", []) if st.get("name") == "Build" for l in st.get("lines", [])):
            pushed_hint = {"vulnscan", "automaint"}
        failed_set = set(bld.get("failed_builds") or [])
        bld["builds"] = [x for x in _discover_local_builds(ctx, pushed_hint) if x["stack"] not in failed_set]
        bld["built_images"] = [x["image"] for x in bld["builds"]]
        bld["pushed_images"] = [x["image"] for x in bld["builds"] if x.get("pushed")]
        changed = True

    baseline = load_baseline_state(ctx, host)
    ns = ctx.get("scan", "image_namespace")
    cache = dict(scanned_by_id or {})
    # Also index scanned_by_id by short_ref and normalize_ref for quick lookup.
    by_ref = {}
    for iid, img_data in list(cache.items()):
        if isinstance(img_data, dict) and img_data.get("ref"):
            for alias in _cve_aliases(img_data["ref"]):
                by_ref.setdefault(alias, img_data)

    local_build_aliases = set()
    local_build_stacks = set()
    if bld and bld.get("builds"):
        grype_prepare(ctx)
        jobs = {}
        for x in bld["builds"]:
            img_ref = x["image"]
            stack_name = x.get("stack", "")
            if stack_name:
                local_build_stacks.add(stack_name)
            local_build_aliases.update(_cve_aliases(img_ref, stack_name))
            repo = img_ref.partition(":")[0]
            new_id = x.get("new_id") or local_image_id(img_ref)
            old_id = x.get("old_id") or ""
            dated_prev_id = _previous_build_id(repo, new_id, namespace=ns)
            if dated_prev_id:
                old_id = dated_prev_id
            elif not old_id or old_id == new_id or (not local_image_id(old_id) and not (ctx.sbom_dir / f"{old_id.replace(':', '-')}.json").is_file()):
                prev_b = _lookup_cve_entry(baseline, img_ref, stack_name)
                if prev_b and prev_b.get("image_id") and prev_b["image_id"] != new_id:
                    old_id = prev_b["image_id"]
            x["new_id"] = new_id
            x["old_id"] = old_id
            if new_id and new_id not in cache and new_id not in jobs:
                jobs[new_id] = (new_id, "docker", new_id, f"{img_ref} ({new_id[7:19]}, built image)")
            if old_id and old_id != new_id and old_id not in cache and old_id not in jobs:
                if local_image_id(old_id) or (ctx.sbom_dir / f"{old_id.replace(':', '-')}.json").is_file():
                    jobs[old_id] = (old_id, "docker", old_id, f"{img_ref} ({old_id[7:19]}, previous build)")
        if jobs:
            with ctx.phase(f"Scan {len(jobs)} build comparison image(s)"):
                cache.update(scan_many(ctx, list(jobs.values())))
        for x in bld["builds"]:
            new_res = cache.get(x.get("new_id")) or next((by_ref[a] for a in _cve_aliases(x["image"], x.get("stack", "")) if a in by_ref), None)
            old_res = cache.get(x.get("old_id")) if x.get("old_id") and x.get("old_id") != x.get("new_id") else None
            prev_entry = _lookup_cve_entry(baseline, x["image"], x.get("stack", ""))
            resolved, now_rem, prev_rem, counts_out = _compute_cve_delta(prev_entry, old_res, new_res)
            x["size_bytes"] = _image_disk_size(x.get("new_id"), x.get("image"), cache, namespace=ns)
            x["counts"] = counts_out
            x["remaining"] = now_rem
            x["previous_remaining"] = prev_rem
            x["resolved"] = resolved
            changed = True

    upd = m.get("update")
    if isinstance(upd, dict):
        raw_svcs = list(upd.get("updated_services") or [])
        upd_records = {f"{u.get('stack')}/{u.get('service')}": u for u in (upd.get("updates") or []) if isinstance(u, dict)}
        for k in upd_records:
            if k not in raw_svcs:
                raw_svcs.append(k)
        pulled_svcs = []
        pulled_items = []
        removed_local_count = 0
        for svc_key in raw_svcs:
            stack_name, _, svc_name = svc_key.partition("/")
            rec = upd_records.get(svc_key) or {}
            img_ref = rec.get("image") or ""
            # Locally built images belong under Builds, not Updates.
            if stack_name in local_build_stacks or (img_ref and (set(_cve_aliases(img_ref, stack_name)) & local_build_aliases)):
                removed_local_count += 1
                continue
            img_data = None
            if img_ref:
                img_data = next((by_ref[a] for a in _cve_aliases(img_ref, stack_name) if a in by_ref), None)
            if not img_data:
                for cand in cache.values():
                    if not isinstance(cand, dict):
                        continue
                    projs = {p.get("project") for p in (cand.get("projects") or [])}
                    runs = {r.get("name") for r in (cand.get("running") or [])}
                    if stack_name in projs or svc_name in runs or stack_name in runs:
                        img_data = cand
                        img_ref = img_ref or cand.get("ref", "")
                        break
            if not img_ref or re.search(r":\d{8}$", img_ref):
                if img_data and img_data.get("ref"):
                    img_ref = img_data["ref"]
                elif not img_ref:
                    img_ref = f"{svc_name or stack_name}:latest"
            old_id = rec.get("old_id") or ""
            new_id = rec.get("new_id") or (img_data or {}).get("image_id") or local_image_id(img_ref)
            prev_entry = _lookup_cve_entry(baseline, img_ref, stack_name)
            if (not old_id or old_id == new_id) and prev_entry and prev_entry.get("image_id") and prev_entry["image_id"] != new_id:
                old_id = prev_entry["image_id"]
            old_res = None
            if old_id and old_id != new_id:
                if old_id in cache:
                    old_res = cache[old_id]
                elif local_image_id(old_id) or (ctx.sbom_dir / f"{old_id.replace(':', '-')}.json").is_file():
                    grype_prepare(ctx)
                    old_res = scan_one(ctx, "docker", old_id)
                    cache[old_id] = old_res
            if not img_data and new_id:
                if new_id in cache:
                    img_data = cache[new_id]
                elif local_image_id(new_id) or (ctx.sbom_dir / f"{new_id.replace(':', '-')}.json").is_file():
                    grype_prepare(ctx)
                    img_data = scan_one(ctx, "docker", new_id)
                    cache[new_id] = img_data
            resolved, now_rem, prev_rem, counts_out = _compute_cve_delta(prev_entry, old_res, img_data)
            pulled_svcs.append(svc_key)
            pulled_items.append({
                "stack": stack_name,
                "service": svc_name or stack_name,
                "image": short_ref(img_ref),
                "old_id": old_id,
                "new_id": new_id,
                "size_bytes": _image_disk_size(new_id, img_ref, cache, namespace=ns),
                "counts": counts_out,
                "remaining": now_rem,
                "previous_remaining": prev_rem,
                "resolved": resolved,
            })
        upd["updated_services"] = pulled_svcs
        upd["images_updated"] = len(pulled_svcs)
        if removed_local_count:
            upd["images_current"] = int(upd.get("images_current", 0)) + removed_local_count
        upd["updates"] = pulled_items
        if m.get("summary"):
            m["summary"] = re.sub(r"updated \d+", f"updated {len(pulled_svcs)}", m["summary"])
        changed = True

    m.pop("cve_items", None)
    if changed:
        try:
            save_copy = {k: v for k, v in m.items() if k != "stale"}
            write_atomic(ctx.nodes_dir / MAINT_FILE.format(host), json.dumps(save_copy))
        except OSError:
            pass
    return m


# ─── report ──────────────────────────────────────────────────────────────────

def load_nodes(ctx):
    max_age = dt.timedelta(hours=float(ctx.get("scan", "node_max_age_hours")))
    nodes = []
    for f in sorted(ctx.nodes_dir.glob("*.json")):
        if f.name.endswith((".maintenance.json", ".cves.json", ".baseline.json")):
            continue
        try:
            d = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError) as e:
            ctx.log(f"Unreadable node file {f}: {e}", "ERROR")
            continue
        d["stale"] = dt.datetime.now().astimezone() - parse_iso(d["at"]) > max_age
        nodes.append(d)
    return nodes


def image_sort_key(img):
    c = img.get("counts")
    if not c:
        return (1, 0, 0, 0, 0, img["ref"])
    return (0, -c["Critical"], -c["High"], -c["Medium"], -c["Low"], img["ref"])


def build_report(ctx):
    if ctx.phases and ctx.phases[0][0] == "Compose files":
        compose = compose_images_quiet(ctx)  # already listed by the node scan
    else:
        with ctx.phase("Compose files"):
            compose = compose_images(ctx)
    nodes = load_nodes(ctx)
    for n in nodes:
        if "images" not in n:
            ctx.log(f"   node {n['host']}: report from an older vulnscan without running-image scans; "
                    f"its containers are left out until it runs `node` again", "WARN")
            continue
        ctx.log(f"   node {n['host']}: reported {fmt_when(n['at'])}, {len(n.get('containers', []))} containers, "
                f"{len(n['images'])} image(s){' (STALE)' if n['stale'] else ''}",
                "WARN" if n["stale"] else "INFO")

    meta = grype_prepare(ctx)

    # Every image running on any node (plus non-running local builds), keyed by image ID.
    merged = {}
    for n in nodes:
        for x in n.get("images", []):
            is_local_only = bool(x.get("local_build")) and not x.get("containers")
            norm = normalize_ref(x["ref"])
            ce = compose.get(norm)
            img = merged.get(x["image_id"])
            if not img:
                kind = "local_build" if is_local_only else ("compose" if ce else "running")
                projects = ce["projects"] if ce else ([{"project": x["stack"], "service": x["stack"]}] if is_local_only and x.get("stack") else [])
                img = merged[x["image_id"]] = {
                    **(x.get("result") or {"error": "not scanned"}),
                    "ref": x["ref"], "norm": norm, "image_id": x["image_id"],
                    "kind": kind, "projects": projects,
                    "build": x.get("build", False), "repo_digests": x.get("repo_digests", []),
                    "running": [], "built_on": [],
                }
            if x.get("containers"):
                img["running"] += [{"node": n["host"], "name": c["name"], "project": c.get("project", "")}
                                   for c in x["containers"]]
                if img["kind"] == "local_build":
                    img["kind"] = "compose" if ce else "running"
            if is_local_only and n["host"] not in img["built_on"]:
                img["built_on"].append(n["host"])
            if x.get("rebuilt"):
                img["rebuilt"] = {"image_id": x["rebuilt"], **(x.get("rebuilt_result") or {"error": "not scanned"})}

    # External images: is the registry's image for the tag the one running?
    # Images built here (or loaded) have no registry digest to compare with.
    with ctx.phase("Check registries for updates"):
        remote = {}
        for img in merged.values():
            norm = img["norm"]
            if img["build"] or not img["repo_digests"] or "@" in norm or norm.startswith("sha256:"):
                continue
            if norm not in remote:
                try:
                    remote[norm] = (remote_digest(norm), None)
                except (urllib.error.URLError, OSError, KeyError, ValueError, TypeError) as e:
                    remote[norm] = (None, str(e))
            digest, err = remote[norm]
            if err or not digest:
                img["update_check"] = err or "the registry returned no digest"
                ctx.log(f"   {img['ref']}: could not check the registry: {img['update_check']}", "WARN")
            elif digest in img["repo_digests"]:
                ctx.debug(f"   {img['ref']}: running image is the registry's current one")
            else:
                img["update"] = {"digest": digest}
                ctx.log(f"   {img['ref']}: update available ({digest[:19]}…); running {img['image_id'][7:19]}")
        ctx.log(f"   {len(remote)} external image(s) checked, "
                f"{sum(1 for i in merged.values() if i.get('update'))} with an update available")

    # Scan each available update once, so the report can say what it would change.
    jobs = {img["norm"]: (img["norm"], "registry", img["ref"], f"{img['ref']} (update available, not running)")
            for img in merged.values() if img.get("update")}
    results = {}
    if jobs:
        with ctx.phase(f"Scan {len(jobs)} available update(s)"):
            results = scan_many(ctx, list(jobs.values()))
    for img in merged.values():
        if img.get("update"):
            img["update"].update(results.get(img["norm"]) or {"error": "not scanned"})
    with ctx.phase("SBOM cache"):
        prune_sboms(ctx)
    scans = [i for i in merged.values()] + [i["update"] for i in merged.values() if i.get("update")] \
        + [i["rebuilt"] for i in merged.values() if i.get("rebuilt")]
    failed = sum(1 for r in scans if r.get("error"))
    pulled = sum(1 for r in scans if not r.get("error") and not r.get("cached"))
    ctx.stats = {"pulled": pulled, "cached": len(scans) - pulled - failed, "failed": failed}

    # One row per running image. A ref running as more than one image (one
    # stack updated, another not) gets one row per image ID.
    per_ref = {}
    for img in merged.values():
        per_ref.setdefault(img["norm"], []).append(img)
    for norm, imgs in per_ref.items():
        for img in imgs:
            img["key"] = norm if len(imgs) == 1 else f"{norm}@{img['image_id']}"
    images = list(merged.values())

    update_cmd = ctx.get("report", "update_command") or DEFAULT_UPDATE_CMD
    actions, idle_pending = pending_actions(merged.values(), update_cmd=update_cmd)

    # Compose images that nothing runs: listed, not scanned (nothing is exposed).
    for norm, e in compose.items():
        if norm not in per_ref:
            images.append({"key": norm, "ref": e["ref"], "norm": norm, "kind": "compose", "idle": True,
                           "projects": e["projects"], "running": []})
    images.sort(key=image_sort_key)

    totals = {s: 0 for s in SEVERITIES}
    fixable = {s: 0 for s in SEVERITIES}
    for img in images:
        for s in SEVERITIES:
            totals[s] += (img.get("counts") or {}).get(s, 0)
            fixable[s] += (img.get("fixable") or {}).get(s, 0)

    return {
        "generated": now_iso(),
        "report_host": HOST,
        "actions": actions,
        "other_pending": idle_pending,
        "grype_version": meta.get("grype_version", ""),
        "syft_version": meta.get("syft_version", ""),
        "db_built": meta.get("db_built", ""),
        "totals": totals,
        "fixable": fixable,
        "images": images,
        "nodes": [{"host": n["host"], "at": n["at"], "stale": n["stale"],
                   "containers": len(n.get("containers", [])), "images": len(n.get("images", [])),
                   "maintenance": enrich_maintenance(ctx, load_maintenance(ctx, n["host"]), n["host"], merged)}
                  for n in nodes],
        "url": ctx.get("report", "url"),
        "update_command": update_cmd,
    }


def ch_findings(res):
    """Critical/high findings, one per vulnerability and package (as counted in the totals)."""
    return [v for v in res.get("vulns", []) if v["severity"] in ("Critical", "High")]


def pending_actions(images, update_cmd=DEFAULT_UPDATE_CMD):
    """Waiting updates and rebuilds that would remove critical/high findings,
    worst first, plus the refs of waiting ones that wouldn't."""
    pending_defs = (("update", "update", update_cmd or DEFAULT_UPDATE_CMD),
                    ("restart", "rebuilt", "docker compose up -d"))
    actions, other = [], []
    for img in images:
        for kind, key, how in pending_defs:
            new = img.get(key)
            if not new:
                continue
            if img.get("error") or new.get("error") or "vulns" not in new:
                other.append({"ref": img["ref"], "kind": kind, "why": "couldn't be compared"})
                continue
            now, after = ch_findings(img), ch_findings(new)
            now_keys = {(v["id"], v["package"]) for v in now}
            after_keys = {(v["id"], v["package"]) for v in after}
            fixed = [v for v in now if (v["id"], v["package"]) not in after_keys]
            added = [v for v in after if (v["id"], v["package"]) not in now_keys]
            if not fixed:
                other.append({"ref": img["ref"], "kind": kind, "why": "fixes no critical or high"})
                continue
            count = lambda vs, sev: sum(1 for v in vs if v["severity"] == sev)
            stacks = sorted({p["project"] for p in img["projects"]})
            actions.append({
                "ref": img["ref"], "key": img["key"], "kind": kind,
                "how": how + (f" (in {', '.join(stacks)})" if kind == "restart" and stacks else ""),
                "fixes": {"Critical": count(fixed, "Critical"), "High": count(fixed, "High")},
                "fixes_kev": len({v["id"] for v in fixed if v["kev"]}),
                "adds": {"Critical": count(added, "Critical"), "High": count(added, "High")},
                "after": {s: new["counts"][s] for s in ("Critical", "High")},
                "now": {s: img["counts"][s] for s in ("Critical", "High")},
            })
    actions.sort(key=lambda a: (-a["fixes"]["Critical"], -a["fixes"]["High"], a["ref"]))
    return actions, other


def action_line(a, fmt=lambda sev, text: text):
    """One plain-text sentence per action; fmt wraps the fix counts (e.g. for colour)."""
    f, n = a["fixes"], a["adds"]
    what = "Update available" if a["kind"] == "update" else "Rebuilt, restart needed"
    fixes = " and ".join(fmt(sev, f"{f[sev]} {sev.lower()}") for sev in ("Critical", "High") if f[sev])
    kev = f", {a['fixes_kev']} known exploited" if a["fixes_kev"] else ""
    adds = (f"; adds {n['Critical']} critical, {n['High']} high" if n["Critical"] or n["High"] else "")
    return (f"{what}: fixes {fixes}{kev}{adds}. Critical/high {a['now']['Critical']}/{a['now']['High']} now, "
            f"{a['after']['Critical']}/{a['after']['High']} after. Run: {a['how']}")


def snapshot_of(report):
    return {
        "at": report["generated"],
        "totals": report["totals"],
        "images": {
            i["key"]: {
                "ref": i["ref"],
                "counts": i.get("counts"),
                "remaining": _remaining_from_counts(i.get("counts")),
                "ch": sorted({v["id"] for v in i.get("vulns", []) if v["severity"] in ("Critical", "High")}),
            } for i in report["images"]
        },
    }


def apply_history(ctx, report):
    """Save today's snapshot, compare with the most recent earlier day, and
    attach deltas + a 14-day trend to the report."""
    today = dt.date.today().isoformat()
    snaps = sorted(ctx.snap_dir.glob("*.json"))
    prev = None
    for f in reversed(snaps):
        if f.stem < today:
            try:
                prev = json.loads(f.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            break

    report["baseline"] = prev["at"] if prev else None
    new_ch = []
    for img in report["images"]:
        if not prev or not img.get("counts"):
            img["delta"] = None
            continue
        old = prev["images"].get(img["key"])
        if not old or not old.get("counts"):
            img["delta"] = "new"
            old_ids = set()
        else:
            img["delta"] = {s: img["counts"][s] - old["counts"].get(s, 0) for s in ("Critical", "High")}
            old_ids = set(old.get("ch", []))
        seen = set()
        for v in img.get("vulns", []):
            if v["severity"] in ("Critical", "High") and v["id"] not in old_ids and v["id"] not in seen:
                seen.add(v["id"])
                new_ch.append({"image": img["ref"], **{k: v[k] for k in ("id", "alias", "severity", "package", "fix", "kev", "url")}})
    new_ch.sort(key=lambda v: (SEV_RANK[v["severity"]], not v["kev"], v["image"]))
    report["new_ch"] = new_ch if prev else []
    report["totals_delta"] = ({s: report["totals"][s] - prev["totals"].get(s, 0) for s in SEVERITIES}
                              if prev else None)

    write_atomic(ctx.snap_dir / f"{today}.json", json.dumps(snapshot_of(report)))
    keep = int(ctx.get("report", "snapshot_days"))
    snaps = sorted(ctx.snap_dir.glob("*.json"))
    for f in snaps[:-keep]:
        f.unlink(missing_ok=True)

    trend = []
    for f in snaps[-14:]:
        try:
            s = json.loads(f.read_text())
            trend.append({"date": f.stem, "Critical": s["totals"]["Critical"], "High": s["totals"]["High"]})
        except (OSError, json.JSONDecodeError, KeyError):
            pass
    report["trend"] = trend


def cmd_report(ctx, send=True):
    report = build_report(ctx)
    with ctx.phase("Report"):
        apply_history(ctx, report)
        save_cves_remaining(ctx, HOST, report)
        write_atomic(ctx.site_dir / "report.json", json.dumps(report))
        write_atomic(ctx.site_dir / "index.html", render_page(report))
        t, td = report["totals"], report.get("totals_delta")
        ctx.log(f"   {len(report['images'])} images: {t['Critical']} critical, {t['High']} high, "
                f"{t['Medium']} medium, {t['Low']} low")
        if td:
            ctx.log(f"   since {fmt_when(report['baseline'], False)}: critical {signed(td['Critical'])}, "
                    f"high {signed(td['High'])}; {len(report['new_ch'])} new critical/high finding(s)")
        else:
            ctx.log("   no earlier day to compare with yet")
        top_imgs = [i for i in report["images"] if i.get("counts")][:3]
        for i in top_imgs:
            ctx.log(f"   top image: {short_ref(i['ref'])} ({i['counts']['Critical']} critical, {i['counts']['High']} high)")
        for _, head, _ in maintenance_lines(report):
            ctx.log(f"   {head}")
        ctx.log(f"   wrote {ctx.site_dir / 'index.html'} and report.json")
    ctx.report_totals = report["totals"]
    if send:
        with ctx.phase("Email"):
            send_email(ctx, report)
    else:
        ctx.log("Email skipped (--no-email)")


def cmd_email(ctx):
    f = ctx.site_dir / "report.json"
    if not f.is_file():
        ctx.log("No report.json yet; run `vulnscan.py report` first", "ERROR")
        return
    send_email(ctx, json.loads(f.read_text()))


# ─── Formatting helpers ──────────────────────────────────────────────────────

E = html.escape


def fmt_when(iso, with_time=True):
    if not iso:
        return "unknown"
    d = parse_iso(iso)
    s = f"{d.day} {d:%b %Y}"
    return f"{s}, {d:%H:%M}" if with_time else s


def fmt_size(b):
    for unit, n in (("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if b >= n:
            return f"{b / n:.1f} {unit}"
    return f"{b} B"


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def signed(n):
    return f"+{n}" if n > 0 else ("−" + str(-n) if n < 0 else "0")


def used_by(img):
    projs = sorted({p["project"] for p in img["projects"]})
    if img.get("kind") == "local_build":
        name_bit = f" ({', '.join(projs)})" if projs else ""
        hosts = ", ".join(sorted(img.get("built_on") or []))
        where = f" on {hosts}" if hosts else ""
        return f"Local build{name_bit}{where}, not running"
    bits = []
    if projs:
        bits.append("Used by " + ", ".join(projs))
    if img["running"]:
        by_node = {}
        for r in img["running"]:
            by_node.setdefault(r["node"], []).append(r["name"])
        where = "; ".join(f"{n} ({', '.join(sorted(set(c)))})" for n, c in sorted(by_node.items()))
        bits.append(("Running on " if img["kind"] == "compose" else "Not in any compose file. Running on ") + where)
    elif img["kind"] == "compose":
        bits.append("Not running on any node, so not scanned")
    return ". ".join(bits)


def pending_text(img, update_cmd=DEFAULT_UPDATE_CMD):
    """What applying a waiting update or rebuild would change, as plain text."""
    out = []
    for key, what, how in (("update", "A newer image is available from the registry", update_cmd or DEFAULT_UPDATE_CMD),
                           ("rebuilt", "This image was rebuilt here, but the container still runs the old build",
                            "docker compose up -d in the stack")):
        new = img.get(key)
        if not new:
            continue
        if new.get("error") or not new.get("counts") or not img.get("counts"):
            out.append(f"{what} ({how} applies it). It couldn't be scanned: {new.get('error', 'no result')}.")
            continue
        c, n = img["counts"], new["counts"]
        d = (n["Critical"] + n["High"]) - (c["Critical"] + c["High"])
        change = (f"{-d} fewer critical/high" if d < 0 else f"{d} more critical/high" if d > 0 else "no change in critical/high")
        out.append(f"{what} ({how} applies it): {n['Critical']} critical, {n['High']} high, "
                   f"{n['Medium']} medium after it, {change}.")
    if img.get("update_check"):
        out.append(f"Couldn't check the registry for a newer image: {img['update_check']}.")
    return out


def short_ref(ref):
    """Drop docker.io/library noise for display."""
    for p in ("docker.io/library/", "docker.io/"):
        if ref.startswith(p):
            return ref[len(p):]
    return ref


# ─── HTML page ───────────────────────────────────────────────────────────────

PAGE_CSS = r"""
:root{
  --paper:#EEF1F4; --panel:#FFFFFF; --ink:#1D2A38; --ink-2:#4B5B6C; --ink-3:#7C8A98;
  --rule:#D5DCE3; --track:#E2E7EC; --link:#1F5C99;
  --crit:#B0123A; --high:#D9600C; --med:#B8930A; --low:#5E7D98; --neg:#A9B5C0;
  --crit-bg:#F9E3E8; --high-bg:#FCEADD; --ok:#2E7D5B; --ok-bg:#E6F4ED;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    --paper:#141A21; --panel:#1B232C; --ink:#E4E9EE; --ink-2:#A9B6C2; --ink-3:#77869A;
    --rule:#2C3743; --track:#26313C; --link:#7FB2E5;
    --crit:#F0476E; --high:#F5873D; --med:#DDB631; --low:#86A4BE; --neg:#5A6876;
    --crit-bg:#3A1A24; --high-bg:#3A2616; --ok:#5CC795; --ok-bg:#173328;
  }
}
:root[data-theme="dark"]{
  --paper:#141A21; --panel:#1B232C; --ink:#E4E9EE; --ink-2:#A9B6C2; --ink-3:#77869A;
  --rule:#2C3743; --track:#26313C; --link:#7FB2E5;
  --crit:#F0476E; --high:#F5873D; --med:#DDB631; --low:#86A4BE; --neg:#5A6876;
  --crit-bg:#3A1A24; --high-bg:#3A2616; --ok:#5CC795; --ok-bg:#173328;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);
  font-family:"Archivo",system-ui,-apple-system,"Segoe UI",sans-serif;font-size:16px;line-height:1.5;
  font-variant-numeric:tabular-nums}
a{color:var(--link)}
a:focus-visible,button:focus-visible,summary:focus-visible,input:focus-visible{outline:2px solid var(--link);outline-offset:2px;border-radius:3px}
.wrap{max-width:1180px;margin:0 auto;padding:0 16px}

header.top{padding:48px 0 28px}
.kicker{font-size:15px;color:var(--ink-2);margin:0 0 10px;font-weight:500}
h1{margin:0;font-weight:800;font-stretch:125%;font-size:clamp(28px,4.2vw,46px);line-height:1.05;letter-spacing:-.02em;max-width:26ch}
h1 .c{color:var(--crit)} h1 .h{color:var(--high)}
.lede{margin:16px 0 0;color:var(--ink-2);max-width:72ch}
.lede b{color:var(--ink);font-weight:600}
.facts{display:flex;flex-wrap:wrap;gap:28px 44px;margin-top:28px;align-items:flex-end}
.fact .n{font-size:30px;font-weight:700;font-stretch:112%;line-height:1}
.fact .l{font-size:14px;color:var(--ink-2);margin-top:4px}
.fact .d{font-size:13px;color:var(--ink-3)}
.fact.crit .n{color:var(--crit)} .fact.high .n{color:var(--high)} .fact.med .n{color:var(--med)} .fact.low .n{color:var(--low)}
.trend svg{display:block}
.trend .l{font-size:14px;color:var(--ink-2);margin-top:4px}

.maint-card{margin:0 0 22px;background:var(--panel);border:1px solid var(--rule);border-radius:8px;overflow:hidden;font-size:15px}
.maint-card.warn-box{padding:14px 18px;border-color:var(--high);background:var(--high-bg);color:var(--ink)}
.maint-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px 16px;padding:12px 18px;background:var(--track);border-bottom:1px solid var(--rule)}
.maint-title{font-size:16px;font-weight:700;display:flex;align-items:center;gap:8px;margin:0}
.maint-when{font-size:13.5px;color:var(--ink-2)}
.pill{display:inline-block;font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:10px;letter-spacing:.02em;line-height:1.3}
.pill.ok{background:var(--ok-bg);color:var(--ok)}
.pill.bad{background:var(--crit-bg);color:var(--crit)}
.pill.tag-pill{background:var(--track);color:var(--ink-2);font-weight:600;margin-left:6px}
table.maint-tasks{width:100%;border-collapse:collapse;font-size:14.5px}
table.maint-tasks td{padding:10px 12px;border-bottom:1px solid var(--track);vertical-align:top}
table.maint-tasks tr:last-child td{border-bottom:none}
table.maint-tasks tr.has-sub td{border-bottom:1px solid var(--rule)}
table.maint-tasks td.k{width:110px;padding-left:18px;font-weight:600;color:var(--ink)}
table.maint-tasks td.st{width:70px}
table.maint-tasks td.v{padding-right:18px;color:var(--ink)}
.maint-sub{font-size:13px;color:var(--ink-2);margin-top:3px;line-height:1.45}
.maint-err{color:var(--crit);font-weight:600;margin-bottom:2px}
table.maint-cves{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:8px;border:1px solid var(--rule);border-radius:6px;overflow:hidden}
table.maint-cves th{background:var(--track);padding:6px 10px;border-bottom:1px solid var(--rule);font-size:11.5px;font-weight:700;color:var(--ink-2);text-transform:uppercase;letter-spacing:.03em;text-align:right}
table.maint-cves th:first-child{text-align:left;padding-left:12px}
table.maint-cves th:last-child{padding-right:12px}
table.maint-cves td{padding:7px 10px;border-bottom:1px solid var(--track);text-align:right;vertical-align:middle;width:70px}
table.maint-cves td.sz{width:84px;color:var(--ink-2);font-size:13px;white-space:nowrap}
table.maint-cves td:first-child{text-align:left;padding-left:12px;width:auto}
table.maint-cves td:last-child{padding-right:12px}
table.maint-cves tr:last-child td{border-bottom:none}
.res-zero{color:var(--ink-3)}
.new-box{margin:0 0 22px;padding:14px 18px;background:var(--panel);border:1px solid var(--rule);border-radius:8px;font-size:14.5px}
.new-box h2{margin:0 0 8px;font-size:16px}
.new-box ul{margin:0;padding-left:20px}
.new-box li{margin:4px 0}
.new-box p.clean-delta{margin:0;color:var(--ok);font-weight:600}
.sec-head{display:flex;align-items:baseline;justify-content:space-between;margin:26px 0 6px}
.sec-head h2{margin:0;font-size:20px;font-weight:750;letter-spacing:-.01em}
.notes{margin:0 0 20px;padding:12px 16px;border-left:3px solid var(--high);background:var(--panel);border-radius:0 6px 6px 0;font-size:15px}
.notes p{margin:2px 0}

.tools{position:sticky;top:0;z-index:5;background:var(--paper);padding:12px 0;border-bottom:1px solid var(--rule);
  display:flex;flex-wrap:wrap;gap:10px 22px;align-items:center}
.tools input[type=search]{font:inherit;font-size:15px;padding:8px 12px;border:1px solid var(--rule);border-radius:6px;
  background:var(--panel);color:var(--ink);width:min(340px,100%)}
.tools label{font-size:15px;color:var(--ink-2);display:flex;gap:6px;align-items:center;cursor:pointer}
.tools .count{margin-left:auto;font-size:14px;color:var(--ink-3)}

.list{margin:14px 0 40px;padding:0;list-style:none}
.img{background:var(--panel);border-radius:8px;margin:0 0 8px;border:1px solid var(--rule);border-left:4px solid var(--rule)}
.img.sev-c{border-left-color:var(--crit)} .img.sev-h{border-left-color:var(--high)}
.img summary{list-style:none;cursor:pointer;display:grid;gap:4px 20px;align-items:center;padding:14px 18px;
  grid-template-columns:2.2em minmax(0,1fr) auto minmax(120px,26%)}
.img summary::-webkit-details-marker{display:none}
.rank{font-size:15px;color:var(--ink-3);font-weight:600;text-align:right}
.name{min-width:0}
.name .ref{font-weight:650;font-size:17px;overflow-wrap:anywhere}
.name .ref .tag{color:var(--ink-3);font-weight:500}
.name .where{font-size:13.5px;color:var(--ink-2);margin-top:2px}
.chip{display:inline-block;font-size:12px;font-weight:600;padding:1px 7px;border-radius:10px;margin-left:8px;vertical-align:2px}
.chip.kev{background:var(--crit-bg);color:var(--crit)}
.chip.extra{background:var(--high-bg);color:var(--high)}
.chip.up{background:var(--crit-bg);color:var(--crit)} .chip.down{background:transparent;color:var(--ok);border:1px solid var(--ok)}
.chip.new{background:var(--track);color:var(--ink-2)}
.chip.pend{background:transparent;color:var(--high);border:1px solid var(--high)}
.idle{color:var(--ink-3);font-size:14px}
p.pend{margin:12px 0 0;font-size:14px;color:var(--ink)}
.counts{display:flex;gap:14px;text-align:center}
.counts div{min-width:38px}
.counts .n{font-size:20px;font-weight:700;font-stretch:110%;line-height:1.1}
.counts .f{font-size:11.5px;color:var(--ink-3)}
.counts .c .n{color:var(--crit)} .counts .h .n{color:var(--high)} .counts .m .n{color:var(--med)} .counts .l .n{color:var(--low)}
.counts .z .n{color:var(--neg);font-weight:500}
.bar{display:flex;height:12px;border-radius:3px;overflow:hidden;background:var(--track)}
.bar span{display:block;height:100%}
.bar .c{background:var(--crit)} .bar .h{background:var(--high)} .bar .m{background:var(--med)} .bar .l{background:var(--low)}
.err{color:var(--crit);font-size:14px}
.clean{color:var(--ok);font-size:14px;font-weight:600}

.body{padding:0 18px 18px 18px;border-top:1px solid var(--rule)}
.meta{display:flex;flex-wrap:wrap;gap:4px 24px;font-size:13.5px;color:var(--ink-2);padding:12px 0}
.meta b{color:var(--ink);font-weight:600}
.meta code{font-family:inherit;font-stretch:80%;overflow-wrap:anywhere}
table.v{width:100%;border-collapse:collapse;font-size:14px}
table.v th{text-align:left;font-weight:600;color:var(--ink-2);font-size:13px;padding:6px 8px;border-bottom:1px solid var(--rule)}
table.v td{padding:6px 8px;border-bottom:1px solid var(--track);vertical-align:top}
table.v td.pkg{font-stretch:82%;overflow-wrap:anywhere}
table.v td.fix{font-stretch:82%;overflow-wrap:anywhere}
table.v td.id a{font-weight:600;text-decoration:none}
table.v td.id a:hover{text-decoration:underline}
table.v .alias{display:block;font-size:12px;color:var(--ink-3)}
.sev{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:0}
.sev.Critical{background:var(--crit)} .sev.High{background:var(--high)} .sev.Medium{background:var(--med)} .sev.Low{background:var(--low)}
.sev.Negligible,.sev.Unknown{background:var(--neg)}
.nofix{color:var(--ink-3)}
table.v tr.lo{display:none}
table.v.all tr.lo{display:table-row}
.onlyfix table.v tr[data-fix="0"]{display:none!important}
.more{margin-top:10px;font:inherit;font-size:14px;padding:6px 12px;border-radius:6px;border:1px solid var(--rule);
  background:transparent;color:var(--link);cursor:pointer}
.hidden{display:none!important}

footer{border-top:1px solid var(--rule);padding:22px 0 48px;color:var(--ink-2);font-size:14px}
footer p{margin:4px 0;max-width:80ch}

@media (max-width:760px){
  header.top{padding-top:28px}
  .img summary{grid-template-columns:1.6em minmax(0,1fr);padding:12px 14px}
  .img summary .counts,.img summary .bar,.img summary .err,.img summary .clean,.img summary .idle{grid-column:2}
  .counts{gap:10px}
  .body{padding:0 12px 14px}
  table.v .hide-sm{display:none}
  .tools .count{margin-left:0}
}
@media (prefers-reduced-motion:no-preference){
  .bar span{transition:width .2s}
}
"""

PAGE_JS = r"""
(function(){
  const q=document.getElementById('q'), fix=document.getElementById('fix'), ch=document.getElementById('ch');
  const items=[...document.querySelectorAll('.img')], count=document.getElementById('count');
  function apply(){
    const t=(q.value||'').trim().toLowerCase(); let shown=0;
    document.body.classList.toggle('onlyfix',fix.checked);
    for(const el of items){
      const hit=(!t||el.dataset.search.includes(t)||el.textContent.toLowerCase().includes(t))
        &&(!ch.checked||el.dataset.ch!=='0');
      el.classList.toggle('hidden',!hit); if(hit) shown++;
    }
    count.textContent=shown===items.length?`${items.length} images`:`${shown} of ${items.length} images`;
    try{localStorage.setItem('vulnscan.prefs',JSON.stringify({fix:fix.checked,ch:ch.checked}))}catch(e){}
  }
  try{const p=JSON.parse(localStorage.getItem('vulnscan.prefs')||'{}');fix.checked=!!p.fix;ch.checked=!!p.ch}catch(e){}
  q.addEventListener('input',apply); fix.addEventListener('change',apply); ch.addEventListener('change',apply);
  document.querySelectorAll('button.more').forEach(b=>b.addEventListener('click',()=>{
    const t=b.previousElementSibling; const on=t.classList.toggle('all');
    b.textContent=on?b.dataset.less:b.dataset.more;
  }));
  apply();
})();
"""


def sparkline(trend, w=150, h=38):
    if len(trend) < 3:
        return ""
    vals = [t["Critical"] + t["High"] for t in trend]
    crit = [t["Critical"] for t in trend]
    top = max(max(vals), 1)
    step = w / (len(vals) - 1)

    def pts(series):
        return " ".join(f"{i * step:.1f},{h - 3 - (v / top) * (h - 6):.1f}" for i, v in enumerate(series))
    label = f"Critical and high over the last {len(trend)} scans: " + ", ".join(
        f"{t['date']} {t['Critical']}/{t['High']}" for t in trend)
    return (f'<div class="fact trend"><svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{E(label)}">'
            f'<polyline points="{pts(vals)}" fill="none" stroke="var(--high)" stroke-width="2" stroke-linejoin="round"/>'
            f'<polyline points="{pts(crit)}" fill="none" stroke="var(--crit)" stroke-width="2" stroke-linejoin="round"/>'
            f'</svg><div class="l">Critical and high, last {len(trend)} days</div></div>')


def ref_html(ref):
    r = short_ref(ref)
    name, sep, tag = r.rpartition(":")
    if sep and "/" not in tag:
        return f'{E(name)}<span class="tag">:{E(tag)}</span>'
    return E(r)


def delta_chip(img):
    d = img.get("delta")
    if d == "new":
        return '<span class="chip new">new since last scan</span>'
    if not d:
        return ""
    total = d["Critical"] + d["High"]
    if total > 0:
        return f'<span class="chip up" title="Critical and high change since the previous day">{signed(total)} since yesterday</span>'
    if total < 0:
        return f'<span class="chip down" title="Critical and high change since the previous day">{signed(total)} since yesterday</span>'
    return ""


def vuln_rows(img):
    rows = []
    for v in img["vulns"]:
        lo = v["severity"] not in ("Critical", "High")
        fix = ", ".join(v["fix"]) if v["fix"] else f'<span class="nofix">{E(v["fix_state"] or "no fix")}</span>'
        epss = f'{v["epss"] * 100:.1f}%' if v["epss"] is not None else ""
        alias = f'<span class="alias">{E(v["alias"])}</span>' if v["alias"] else ""
        kev = ' <span class="chip kev" title="In CISA Known Exploited Vulnerabilities">exploited</span>' if v["kev"] else ""
        rows.append(
            f'<tr class="{"lo" if lo else ""}" data-fix="{1 if v["fix"] else 0}">'
            f'<td><span class="sev {v["severity"]}"></span>{v["severity"]}</td>'
            f'<td class="id"><a href="{E(v["url"])}" rel="noopener" target="_blank">{E(v["id"])}</a>{alias}{kev}</td>'
            f'<td class="pkg">{E(v["package"])}</td>'
            f'<td class="pkg hide-sm">{E(v["version"])}</td>'
            f'<td class="fix">{fix}</td>'
            f'<td class="hide-sm">{epss}</td></tr>')
    return "".join(rows)


def image_item(img, rank, max_total, update_cmd=DEFAULT_UPDATE_CMD):
    c = img.get("counts")
    search = " ".join([img["ref"], short_ref(img["ref"])] + [p["project"] for p in img["projects"]]
                      + [r["node"] + " " + r["name"] for r in img["running"]]
                      + list(img.get("built_on") or [])).lower()
    chips = ""
    if img["kind"] == "running":
        chips += '<span class="chip extra">not in compose</span>'
    elif img["kind"] == "local_build":
        chips += '<span class="chip new">local build · not running</span>'
    if img.get("update"):
        chips += f'<span class="chip pend" title="A newer image is available from the registry; {E(update_cmd)} applies it">update available</span>'
    if img.get("rebuilt"):
        chips += '<span class="chip pend" title="Rebuilt here, but the container still runs the old build">restart needed</span>'
    if img.get("kev"):
        chips += f'<span class="chip kev">{img["kev"]} exploited</span>'
    chips += delta_chip(img)

    head = (f'<span class="rank">{rank}</span>'
            f'<div class="name"><div class="ref">{ref_html(img["ref"])}{chips}</div>'
            f'<div class="where">{E(used_by(img))}</div></div>')

    if img.get("idle"):
        return (f'<li><details class="img" data-search="{E(search)}" data-ch="0"><summary>{head}'
                f'<div class="idle">Not running</div><div></div></summary>'
                f'<div class="body"><p class="idle">No container runs this image, so it isn\'t scanned. '
                f'It is scanned once its stack is started.</p></div></details></li>')

    if img.get("error"):
        return (f'<li><details class="img" data-search="{E(search)}" data-ch="1"><summary>{head}'
                f'<div class="err">Scan failed</div><div></div></summary>'
                f'<div class="body"><p class="err">{E(img["error"])}</p></div></details></li>')

    f = img["fixable"]
    cells = ""
    for cls, s in (("c", "Critical"), ("h", "High"), ("m", "Medium"), ("l", "Low")):
        z = " z" if c[s] == 0 else ""
        sub = f"{f[s]} fixable" if c[s] else "&nbsp;"
        cells += f'<div class="{cls}{z}" title="{s}"><div class="n">{c[s]}</div><div class="f">{sub}</div></div>'
    counts = f'<div class="counts" aria-label="{c["Critical"]} critical, {c["High"]} high, {c["Medium"]} medium, {c["Low"]} low">{cells}</div>'

    total = c["Critical"] + c["High"] + c["Medium"] + c["Low"]
    if total:
        segs = "".join(f'<span class="{cls}" style="width:{c[s] / max_total * 100:.2f}%"></span>'
                       for cls, s in (("c", "Critical"), ("h", "High"), ("m", "Medium"), ("l", "Low")) if c[s])
        bar = f'<div class="bar" aria-hidden="true">{segs}</div>'
    else:
        bar = '<div class="clean">No known vulnerabilities</div>'

    meta_bits = []
    if img.get("distro"):
        meta_bits.append(f'Base <b>{E(img["distro"])}</b>')
    if img.get("size"):
        meta_bits.append(f'Size <b>{fmt_size(img["size"])}</b>')
    if img.get("digest"):
        meta_bits.append(f'Digest <code>{E(img["digest"][:19])}…</code>')
    meta_bits.append(f'Scanned {fmt_when(img.get("scanned_at"))}')
    src_label = "the local build" if img.get("kind") == "local_build" else "the running image"
    if img.get("cached"):
        meta_bits.append(f'Package list from {src_label}, {fmt_when(img.get("sbom_at"))}; image unchanged since')
    else:
        meta_bits.append(f"Package list read from {src_label}")

    n_all, n_ch = len(img["vulns"]), c["Critical"] + c["High"]
    body = "".join(f'<p class="pend">{E(t)}</p>' for t in pending_text(img, update_cmd=update_cmd))
    body += f'<div class="meta">{"".join(f"<span>{b}</span>" for b in meta_bits)}</div>'
    if n_all:
        cls = "v" + (" all" if n_ch == 0 else "")
        body += (f'<table class="{cls}"><thead><tr><th>Severity</th><th>Vulnerability</th><th>Package</th>'
                 f'<th class="hide-sm">Installed</th><th>Fixed in</th><th class="hide-sm" title="Exploit prediction score">EPSS</th>'
                 f'</tr></thead><tbody>{vuln_rows(img)}</tbody></table>')
        if n_ch and n_all > n_ch:
            more = f"Show all {n_all} vulnerabilities"
            less = "Show critical and high only"
            body += f'<button type="button" class="more" data-more="{more}" data-less="{less}">{more}</button>'

    worst = " sev-c" if c["Critical"] else (" sev-h" if c["High"] else "")
    return (f'<li><details class="img{worst}" data-search="{E(search)}" data-ch="{n_ch}"><summary>{head}{counts}{bar}</summary>'
            f'<div class="body">{body}</div></details></li>')


def running_images(report):
    return [i for i in report["images"] if not i.get("idle")]


def scanned_scope_text(report):
    imgs = running_images(report)
    n_local = sum(1 for i in imgs if i.get("kind") == "local_build")
    n_run = len(imgs) - n_local
    if n_local:
        return f"{plural(len(imgs), 'image')} ({n_run} running, {plural(n_local, 'local build')})"
    return plural(n_run, "running image")


def headline(report):
    t = report["totals"]
    n = len(running_images(report))
    if t["Critical"] == 0 and t["High"] == 0:
        return f"No critical or high vulnerabilities across {plural(n, 'image')}"
    return (f'<span class="c">{t["Critical"]} critical</span> and <span class="h">{t["High"]} high</span> '
            f'vulnerabilities across {plural(n, "image")}')


def actions_html(report):
    acts = report.get("actions") or []
    other = report.get("other_pending") or []
    color = lambda sev, t: f'<b class="{"c" if sev == "Critical" else "h"}">{E(t)}</b>'
    if acts:
        items = "".join(f'<li><span class="who">{E(short_ref(a["ref"]))}</span> {action_line(a, color).replace(a["how"], "<code>" + E(a["how"]) + "</code>")}</li>'
                        for a in acts)
        body = f"<ol>{items}</ol>"
    else:
        body = "<p>No waiting update or rebuild fixes a critical or high vulnerability.</p>"
    if other:
        body += ('<p class="other">Also waiting, without fixing any critical or high: '
                 + ", ".join(f'{E(short_ref(o["ref"]))} ({"update" if o["kind"] == "update" else "restart"}, {E(o["why"])})' for o in other)
                 + ".</p>")
    return f'<section class="actions"><h2>Action summary</h2>{body}</section>'


def maint_when(m):
    """'Ran 26 Oct 2026, 02:00–02:24 (24m39s)', in the container's local time."""
    end = parse_iso(m["finished"]).astimezone()
    if not m.get("started"):
        return f"Finished {fmt_when(end.isoformat())}"
    start = parse_iso(m["started"]).astimezone()
    return f"Ran {fmt_when(start.isoformat())}–{end:%H:%M} ({fmt_secs((end - start).total_seconds())})"


def maint_status(n):
    """(maintenance doc, or None if missing/stale, and the warning to show instead)."""
    m = n.get("maintenance")
    if not m:
        return None, f"No maintenance run in the last {MAINT_MAX_AGE_HOURS} hours (none recorded)."
    if m.get("stale"):
        return None, (f"No maintenance run in the last {MAINT_MAX_AGE_HOURS} hours "
                      f"(last one finished {fmt_when(parse_iso(m['finished']).astimezone().isoformat())}).")
    return m, ""


def _web_cve_subtable(items, failed_builds=(), header_label="Image — CVEs resolved"):
    """Render a nested HTML table of built or pulled images with disk size and
    Critical / High / Other CVEs resolved for the web maintenance card."""
    if not items and not failed_builds:
        return ""
    rows = ""
    for item in items:
        img_disp = short_ref(item.get("image") or item.get("stack") or "?")
        img_html = f'<span style="font-weight:600">{ref_html(img_disp)}</span>'
        if item.get("pushed"):
            img_html += '<span class="pill tag-pill">pushed</span>'
        sz = item.get("size_bytes") or 0
        sz_html = E(fmt_size(sz)) if sz > 0 else '<span class="res-zero">—</span>'
        res = item.get("resolved") or {}
        res_other = res.get("Other", res.get("Medium", 0) + res.get("Low", 0))

        def fmt_res(val):
            return f'<span class="pill ok">{val}</span>' if val > 0 else '<span class="res-zero">0</span>'

        rows += (
            f'<tr>'
            f'<td>{img_html}</td>'
            f'<td class="sz">{sz_html}</td>'
            f'<td>{fmt_res(res.get("Critical", 0))}</td>'
            f'<td>{fmt_res(res.get("High", 0))}</td>'
            f'<td>{fmt_res(res_other)}</td>'
            f'</tr>'
        )
    for fb in failed_builds:
        rows += (
            f'<tr>'
            f'<td style="font-weight:600;color:var(--crit)">{E(fb)}</td>'
            f'<td colspan="4" style="text-align:right;font-size:12.5px;font-weight:700;color:var(--crit)">Build failed</td>'
            f'</tr>'
        )
    return (
        f'<table class="maint-cves">'
        f'<thead><tr>'
        f'<th>{E(header_label)}</th>'
        f'<th title="Image size on disk">Size</th>'
        f'<th title="Critical CVEs resolved">Crit</th>'
        f'<th title="High CVEs resolved">High</th>'
        f'<th title="Medium and Low CVEs resolved">Other</th>'
        f'</tr></thead>'
        f'<tbody>{rows}</tbody></table>'
    )


def maintenance_html(report):
    blocks = []
    many = len(report["nodes"]) > 1
    for n in report["nodes"]:
        title = f"Nightly maintenance · {E(n['host'])}" if many else "Nightly maintenance"
        m, warn = maint_status(n)
        if not m:
            blocks.append(f'<div class="maint-card warn-box"><b>{title}:</b> {E(warn)}</div>')
            continue
        ok = m.get("ok", True)
        badge = f'<span class="pill {"ok" if ok else "bad"}">{"OK" if ok else "FAILED"}</span>'
        when_txt = E(maint_when(m))

        def status_pill(step_ok, label_ok="OK", label_bad="FAILED"):
            return f'<span class="pill {"ok" if step_ok else "bad"}">{label_ok if step_ok else label_bad}</span>'

        task_rows = ""

        # 1. Backups
        bk = m.get("backup")
        if bk:
            bk_ok = bk.get("ok", True)
            sz = bk.get("backup_size_bytes") or bk.get("backup_bytes") or 0
            tx = bk.get("backup_bytes") or 0
            snap = bk.get("snapshot") or ""
            meta_bits = []
            if tx and sz and tx != sz:
                meta_bits.append(f"{fmt_size(tx)} transferred")
            if snap:
                meta_bits.append(f"snapshot {E(snap)}")
            meta_str = f' <span style="color:var(--ink-2);font-size:13px">({", ".join(meta_bits)})</span>' if meta_bits else ""
            sz_str = f' · <b>{fmt_size(sz)}</b> total' if sz else ""
            head_line = f'<b>{plural(bk.get("backups_done", 0), "stack")}</b>{sz_str}{meta_str}'
            sizes_map = bk.get("backup_sizes") or {}
            stacks_list = bk.get("backed_up") or []
            if sizes_map and stacks_list:
                ordered = sorted(stacks_list, key=lambda s: (-sizes_map.get(s, 0), s))
                stack_items = [f"{E(s)} ({fmt_size(sizes_map[s])})" if s in sizes_map else E(s) for s in ordered]
                sub_line = f'<div class="maint-sub">{", ".join(stack_items)}</div>'
            elif stacks_list:
                sub_line = f'<div class="maint-sub">{", ".join(E(s) for s in stacks_list)}</div>'
            else:
                sub_line = ""
            bk_cell = head_line + sub_line
        else:
            st = next((s for s in (m.get("steps") or []) if s.get("name") == "Backup"), None)
            bk_ok = st.get("ok", True) if st else True
            bk_cell = "<br>".join(E(l) for l in (st.get("lines") if st else []) or ["Recorded"])
        task_rows += f'<tr><td class="k">Backups</td><td class="st">{status_pill(bk_ok)}</td><td class="v">{bk_cell}</td></tr>'

        # 2. Restore test (when present)
        rt = m.get("restore_test") or next((s for s in (m.get("steps") or []) if s.get("name") == "Restore test"), None)
        if rt:
            rt_ok = rt.get("ok", True)
            rt_lines = rt.get("lines") or []
            rt_cell = "<br>".join(E(l) for l in rt_lines) if rt_lines else ("Passed" if rt_ok else "Failed")
            task_rows += f'<tr><td class="k">Restore test</td><td class="st">{status_pill(rt_ok)}</td><td class="v">{rt_cell}</td></tr>'

        # 3. Builds (with nested table of locally built images)
        bld = m.get("build")
        if bld:
            bld_ok = bld.get("ok", True)
            n_built = bld.get("images_built", 0)
            pushed = [short_ref(x).partition(":")[0] for x in (bld.get("pushed_images") or [])]
            reclaimed = bld.get("cleanup_bytes") or 0
            bits = [f'<b>{plural(n_built, "image")} built</b>']
            if pushed:
                bits.append(f'pushed {", ".join(E(p) for p in pushed)}')
            if reclaimed:
                bits.append(f'<span style="color:var(--ink-2);font-size:13px">{fmt_size(reclaimed)} reclaimed</span>')
            bld_cell = " · ".join(bits)
            bld_cell += _web_cve_subtable(bld.get("builds") or [], bld.get("failed_builds") or (), "Image built — CVEs resolved")
        else:
            st = next((s for s in (m.get("steps") or []) if s.get("name") in ("Build", "Build and update")), None)
            bld_ok = st.get("ok", True) if st else True
            bld_cell = " · ".join(E(l) for l in (st.get("lines") if st else []) or ["0 images built"])
        task_rows += f'<tr><td class="k">Builds</td><td class="st">{status_pill(bld_ok)}</td><td class="v">{bld_cell}</td></tr>'

        # 4. Updates (with nested table of pulled images)
        upd = m.get("update")
        if upd:
            upd_ok = upd.get("ok", True)
            if upd.get("skipped"):
                upd_cell = f'<span style="color:var(--crit)">{E(upd.get("reason") or "Skipped")}</span>'
            else:
                svcs = upd.get("updated_services") or []
                cur = upd.get("images_current", 0)
                if svcs:
                    upd_cell = (f'<b>{plural(len(svcs), "image")} updated</b>: {", ".join(E(s) for s in svcs)}'
                                + (f' <span style="color:var(--ink-2);font-size:13px">· {cur} already current</span>' if cur else ""))
                else:
                    upd_cell = f'All {plural(cur, "image")} already current'
                upd_cell += _web_cve_subtable(upd.get("updates") or [], (), "Image pulled — CVEs resolved")
        else:
            st = next((s for s in (m.get("steps") or []) if s.get("name") == "Update"), None)
            upd_ok = st.get("ok", True) if st else True
            upd_cell = " · ".join(E(l) for l in (st.get("lines") if st else []) or ["Recorded"])
        task_rows += f'<tr><td class="k">Updates</td><td class="st">{status_pill(upd_ok)}</td><td class="v">{upd_cell}</td></tr>'

        # 5. Errors
        errs = _collect_maint_errors(m)
        err_count = m.get("errors", len(errs))
        has_err = bool(errs) or err_count > 0 or not ok
        if not has_err:
            err_pill = status_pill(True, label_ok="0")
            err_cell = '<span style="color:var(--ink-2)">None</span>'
        else:
            err_pill = status_pill(False, label_bad=str(max(err_count, len(errs), 1)))
            err_lines = "".join(f'<div class="maint-err">{E(e)}</div>' for e in errs)
            log_note = f'<div class="maint-sub">Log: <code>{E(m["log"])}</code></div>' if m.get("log") else ""
            err_cell = (err_lines or '<span class="maint-err">Maintenance reported errors</span>') + log_note
        task_rows += f'<tr><td class="k">Errors</td><td class="st">{err_pill}</td><td class="v">{err_cell}</td></tr>'

        blocks.append(
            f'<section class="maint-card">'
            f'<div class="maint-head"><h2 class="maint-title">{title} {badge}</h2>'
            f'<div class="maint-when">{when_txt}</div></div>'
            f'<table class="maint-tasks">{task_rows}</table>'
            f'</section>'
        )
    return "".join(blocks)


def new_since_html(report):
    new = report.get("new_ch") or []
    if new:
        items = ""
        for v in new[:10]:
            fix = f'fixed in {E(", ".join(v["fix"]))}' if v["fix"] else "no fix yet"
            kev = ' <span class="chip kev">exploited</span>' if v["kev"] else ""
            sev_cls = "c" if v["severity"] == "Critical" else "h"
            items += (f'<li><b class="{sev_cls}" style="color:var(--{"crit" if sev_cls == "c" else "high"})">{v["severity"]}</b> '
                      f'<a href="{E(v["url"])}" rel="noopener" target="_blank">{E(v["id"])}</a>{kev} in {E(v["package"])} '
                      f'<span style="color:var(--ink-2)">({E(short_ref(v["image"]))}, {fix})</span></li>')
        extra = f'<p style="margin:6px 0 0;font-size:13px;color:var(--ink-2)">And {len(new) - 10} more in the image list below.</p>' if len(new) > 10 else ""
        return f'<section class="new-box"><h2>New since yesterday</h2><ul>{items}</ul>{extra}</section>'
    if report.get("baseline"):
        return '<section class="new-box"><p class="clean-delta">No new critical or high vulnerabilities since yesterday.</p></section>'
    return ""


def notes_html(report):
    notes = []
    for n in report["nodes"]:
        if n["stale"]:
            notes.append(f'Node {E(n["host"])} last reported {fmt_when(n["at"])}. Its running containers may be out of date here.')
    failed = [i for i in report["images"] if i.get("error")]
    if failed:
        notes.append(f'{plural(len(failed), "image")} could not be scanned: '
                     + ", ".join(E(short_ref(i["ref"])) for i in failed) + ". Details are in each row below.")
    upd = [i for i in report["images"] if i.get("update")]
    update_cmd = report.get("update_command") or DEFAULT_UPDATE_CMD
    if upd:
        notes.append(f'{plural(len(upd), "image")} running older than the registry\'s current one '
                     f'(<code>{E(update_cmd)}</code> applies it): ' + ", ".join(E(short_ref(i["ref"])) for i in upd) + ".")
    reb = [i for i in report["images"] if i.get("rebuilt")]
    if reb:
        notes.append(f'{plural(len(reb), "image")} rebuilt here but not restarted, so the old build is still running: '
                     + ", ".join(E(short_ref(i["ref"])) for i in reb) + ".")
    unchecked = [i for i in report["images"] if i.get("update_check")]
    if unchecked:
        notes.append("Couldn't check the registry for a newer image of: "
                     + ", ".join(E(short_ref(i["ref"])) for i in unchecked) + ".")
    if not report["nodes"]:
        notes.append("No node has reported yet, so nothing running has been scanned. Check the vulnscan container log.")
    return f'<div class="notes">{"".join(f"<p>{x}</p>" for x in notes)}</div>' if notes else ""


def render_page(report):
    t, f = report["totals"], report["fixable"]
    td = report.get("totals_delta")
    imgs = report["images"]
    max_total = max([sum((i.get("counts") or {}).get(s, 0) for s in ("Critical", "High", "Medium", "Low")) for i in imgs] + [1])

    facts = ""
    for cls, s in (("crit", "Critical"), ("high", "High"), ("med", "Medium"), ("low", "Low")):
        d = f'<div class="d">{signed(td[s])} since {parse_iso(report["baseline"]).day} {parse_iso(report["baseline"]):%b}</div>' if td else ""
        facts += (f'<div class="fact {cls}"><div class="n">{t[s]}</div>'
                  f'<div class="l">{s.lower()}, {f[s]} fixable</div>{d}</div>')
    facts += sparkline(report.get("trend") or [])

    nodes = report["nodes"]
    node_txt = (", ".join(E(n["host"]) for n in nodes)) if nodes else "no nodes yet"
    run_imgs = running_images(report)
    n_local = sum(1 for i in run_imgs if i.get("kind") == "local_build")
    n_run = len(run_imgs) - n_local
    n_extra = sum(1 for i in run_imgs if i["kind"] == "running")
    n_idle = len(imgs) - len(run_imgs)
    local_txt = f" and {plural(n_local, 'local build')}" if n_local else ""
    lede = (f'Scanned <b>{fmt_when(report["generated"])}</b>: the {plural(n_run, "image")} running on {node_txt}'
            f'{f" ({n_extra} not in any compose file)" if n_extra else ""}{local_txt}, exactly as built/running. '
            f'{f"{n_idle} compose image(s) not running, so not scanned. " if n_idle else ""}'
            f'Ranked by critical, then high findings.')

    update_cmd = report.get("update_command") or DEFAULT_UPDATE_CMD
    items = "".join(image_item(img, i + 1, max_total, update_cmd=update_cmd) for i, img in enumerate(imgs))
    db = f', vulnerability database built {fmt_when(report["db_built"], False)}' if report.get("db_built") else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Container Vulnerabilities</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,400..800&display=swap" rel="stylesheet">
<style>{PAGE_CSS}</style>
</head>
<body>
<div class="wrap">
<header class="top">
  <p class="kicker">Container vulnerabilities, {fmt_when(report["generated"], False)}</p>
  <h1>{headline(report)}</h1>
  <p class="lede">{lede}</p>
  <div class="facts">{facts}</div>
</header>
{maintenance_html(report)}
{notes_html(report)}
{new_since_html(report)}
{actions_html(report) if (report.get("actions") or report.get("other_pending")) else ""}
<div class="sec-head"><h2>Vulnerabilities by Image</h2></div>
<div class="tools">
  <input id="q" type="search" placeholder="Filter by image, project or node" aria-label="Filter images">
  <label><input id="ch" type="checkbox"> Only images with critical or high</label>
  <label><input id="fix" type="checkbox"> Only vulnerabilities with a fix</label>
  <span class="count" id="count"></span>
</div>
<ol class="list">{items}</ol>
<footer>
  <p>Running container images are scanned directly from each node's local Docker daemon, and registries are checked for newer digests.</p>
  <p>Grype {E(report.get("grype_version") or "")}{db}. Built on {E(report["report_host"])}.
  Raw data is in <a href="report.json">report.json</a>.</p>
</footer>
</div>
<script>{PAGE_JS}</script>
</body>
</html>
"""


# ─── Email ───────────────────────────────────────────────────────────────────

# Email clients ignore CSS variables and most <style> blocks, so the email
# uses inline styles with the light palette.
EC = {"paper": "#EEF1F4", "panel": "#FFFFFF", "ink": "#1D2A38", "ink2": "#4B5B6C", "ink3": "#7C8A98",
      "rule": "#D5DCE3", "track": "#E2E7EC", "link": "#1F5C99",
      "Critical": "#B0123A", "High": "#D9600C", "Medium": "#B8930A", "Low": "#5E7D98", "ok": "#2E7D5B"}
FONT = "Archivo,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"


def render_email(report, top_n=None):
    t, f = report["totals"], report["fixable"]
    td = report.get("totals_delta")
    url = report.get("url") or ""
    imgs = [i for i in report["images"] if i.get("counts")]
    worst = imgs
    max_total = max([i["counts"]["Critical"] + i["counts"]["High"] + i["counts"]["Medium"] + i["counts"]["Low"] for i in worst] + [1])

    def tile(s):
        d = (f'<div style="font-size:12px;color:{EC["ink3"]}">{signed(td[s])} since yesterday</div>' if td else "")
        return (f'<td style="padding:0 18px 0 0;vertical-align:top">'
                f'<div style="font-size:28px;font-weight:700;color:{EC[s]};line-height:1">{t[s]}</div>'
                f'<div style="font-size:13px;color:{EC["ink2"]};margin-top:4px">{s.lower()}, {f[s]} fixable</div>{d}</td>')

    rows = ""
    for i, img in enumerate(worst):
        c = img["counts"]
        other_cnt = c["Medium"] + c["Low"]
        cw = c["Critical"] / max_total * 100
        hw = c["High"] / max_total * 100
        mw = c["Medium"] / max_total * 100
        lw = c["Low"] / max_total * 100
        bar = ""
        if cw:
            bar += f'<td style="background:{EC["Critical"]};width:{cw:.0f}%;height:8px;font-size:0;line-height:0">&nbsp;</td>'
        if hw:
            bar += f'<td style="background:{EC["High"]};width:{hw:.0f}%;height:8px;font-size:0;line-height:0">&nbsp;</td>'
        if mw:
            bar += f'<td style="background:{EC["Medium"]};width:{mw:.0f}%;height:8px;font-size:0;line-height:0">&nbsp;</td>'
        if lw:
            bar += f'<td style="background:{EC["Low"]};width:{lw:.0f}%;height:8px;font-size:0;line-height:0">&nbsp;</td>'
        rest = max(0, 100 - round(cw) - round(hw) - round(mw) - round(lw))
        if rest > 0:
            bar += f'<td style="background:{EC["track"]};width:{rest}%;height:8px;font-size:0;line-height:0">&nbsp;</td>'
        d = img.get("delta")
        dtxt = ""
        if d == "new":
            dtxt = "new"
        elif d and d["Critical"] + d["High"]:
            dtxt = signed(d["Critical"] + d["High"])
        if img.get("kind") == "local_build":
            stack = ", ".join(sorted({p["project"] for p in img["projects"]}))
            where = f"{stack} · local build (not running)" if stack else "local build (not running)"
        else:
            where = ", ".join(sorted({p["project"] for p in img["projects"]})) or \
                ", ".join(sorted({f'{r["node"]}/{r["name"]}' for r in img["running"]}))
        rows += (f'<tr><td style="padding:9px 8px 9px 0;border-bottom:1px solid {EC["track"]};color:{EC["ink3"]};font-size:13px;vertical-align:top">{i + 1}</td>'
                 f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};vertical-align:top">'
                 f'<div style="font-weight:600;font-size:14px;color:{EC["ink"]};word-break:break-all">{E(short_ref(img["ref"]))}</div>'
                 f'<div style="font-size:12px;color:{EC["ink2"]}">{E(where)}</div>'
                 f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:6px;border-collapse:collapse"><tr>{bar}</tr></table></td>'
                 f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};text-align:right;font-weight:700;color:{EC["Critical"] if c["Critical"] else EC["ink3"]};vertical-align:top">{c["Critical"]}</td>'
                 f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};text-align:right;font-weight:700;color:{EC["High"] if c["High"] else EC["ink3"]};vertical-align:top">{c["High"]}</td>'
                 f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};text-align:right;font-weight:600;color:{EC["ink2"] if other_cnt else EC["ink3"]};vertical-align:top">{other_cnt}</td>'
                 f'<td style="padding:9px 0 9px 8px;border-bottom:1px solid {EC["track"]};text-align:right;font-size:12px;color:{EC["ink2"]};vertical-align:top">{dtxt}</td></tr>')

    new = report.get("new_ch") or []
    new_html = ""
    if new:
        items = ""
        for v in new[:10]:
            fix = f'fixed in {E(", ".join(v["fix"]))}' if v["fix"] else "no fix yet"
            kev = f' <b style="color:{EC["Critical"]}">known exploited</b>' if v["kev"] else ""
            items += (f'<li style="margin:0 0 6px"><span style="color:{EC[v["severity"]]};font-weight:700">{v["severity"]}</span> '
                      f'<a href="{E(v["url"])}" style="color:{EC["link"]}">{E(v["id"])}</a>{kev} in {E(v["package"])} '
                      f'<span style="color:{EC["ink2"]}">({E(short_ref(v["image"]))}, {fix})</span></li>')
        extra = f'<p style="margin:4px 0 0;font-size:13px;color:{EC["ink2"]}">And {len(new) - 10} more in the full report.</p>' if len(new) > 10 else ""
        new_html = (f'<h2 style="font-size:16px;margin:28px 0 8px;color:{EC["ink"]}">New since yesterday</h2>'
                    f'<ul style="margin:0;padding-left:18px;font-size:14px;color:{EC["ink"]}">{items}</ul>{extra}')
    elif report.get("baseline"):
        new_html = f'<p style="margin:24px 0 0;font-size:14px;color:{EC["ok"]};font-weight:600">No new critical or high vulnerabilities since yesterday.</p>'

    warn = []
    for n in report["nodes"]:
        if n["stale"]:
            warn.append(f'Node {E(n["host"])} has not reported since {fmt_when(n["at"])}.')
    failed = [i for i in report["images"] if i.get("error")]
    if failed:
        warn.append(f'{plural(len(failed), "image")} failed to scan: ' + ", ".join(E(short_ref(i["ref"])) for i in failed) + ".")

    warn_html = "".join(f'<p style="margin:0 0 4px;font-size:13px;color:{EC["High"]}">{w}</p>' for w in warn)
    if warn_html:
        warn_html = f'<div style="margin:0 0 16px">{warn_html}</div>'

    button = (f'<p style="margin:28px 0 0"><a href="{E(url)}" style="display:inline-block;background:{EC["ink"]};color:#FFFFFF;'
              f'text-decoration:none;font-weight:600;font-size:14px;padding:10px 18px;border-radius:6px">Open the full report</a></p>'
              if url else "")

    scope_txt = E(scanned_scope_text(report))
    if t["Critical"] or t["High"]:
        h1 = (f'<span style="color:{EC["Critical"]}">{t["Critical"]} critical</span> and '
              f'<span style="color:{EC["High"]}">{t["High"]} high</span> across {scope_txt}')
    else:
        h1 = f'No critical or high vulnerabilities across {scope_txt}'

    return f"""<!doctype html><html><body style="margin:0;padding:0;background:{EC["paper"]}">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{EC["paper"]}"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:660px;background:{EC["panel"]};border-radius:8px;border:1px solid {EC["rule"]}">
<tr><td style="padding:28px 28px 30px;font-family:{FONT};color:{EC["ink"]}">
<p style="margin:0 0 8px;font-size:13px;color:{EC["ink2"]}">Container vulnerabilities, {fmt_when(report["generated"], False)}</p>
<h1 style="margin:0 0 20px;font-size:24px;line-height:1.2;font-weight:800">{h1}</h1>
{email_maintenance(report)}
{warn_html}
<table role="presentation" cellpadding="0" cellspacing="0"><tr>{tile("Critical")}{tile("High")}{tile("Medium")}{tile("Low")}</tr></table>
{new_html}
<h2 style="font-size:16px;margin:28px 0 6px;color:{EC["ink"]}">Vulnerabilities by Image</h2>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:14px">
<tr><td></td><td></td>
<td style="text-align:right;font-size:12px;color:{EC["ink3"]};padding:0 8px">Crit</td>
<td style="text-align:right;font-size:12px;color:{EC["ink3"]};padding:0 8px">High</td>
<td style="text-align:right;font-size:12px;color:{EC["ink3"]};padding:0 8px">Other</td>
<td style="text-align:right;font-size:12px;color:{EC["ink3"]};padding:0 0 0 8px">Change</td></tr>
{rows}</table>
{button}
</td></tr></table>
<p style="font-family:{FONT};font-size:12px;color:{EC["ink3"]};margin:14px 0 0">Sent by vulnscan.py on {E(report["report_host"])}</p>
</td></tr></table></body></html>"""


def maintenance_lines(report):
    """Per node: ('OK'|'FAILED'|None, headline, [failed steps' lines]); None = no
    recent run. The node name is only added when there is more than one."""
    out = []
    many = len(report["nodes"]) > 1
    for n in report["nodes"]:
        label = f"Maintenance on {n['host']}" if many else "Maintenance"
        m, warn = maint_status(n)
        if not m:
            out.append((None, f"{label}: {warn}", []))
            continue
        state = "OK" if m["ok"] else "FAILED"
        bad = [f"{st['name']}: {l}" for st in m["steps"] if not st["ok"] for l in (st["lines"] or ["failed"])]
        out.append((state, f"{label}: {state}" + (f" — {m['summary']}" if m.get("summary") else ""), bad))
    return out


def _collect_maint_errors(m):
    """Collect all error messages across backup, restore_test, build, update, and steps."""
    errs = []
    bk = m.get("backup") or {}
    if bk.get("error_msg"):
        errs.append(f"Backup: {bk['error_msg']}")
    if bk.get("failed_backups"):
        errs.append(f"Backup failed for: {', '.join(bk['failed_backups'])}")
    elif bk.get("errors", 0) > 0:
        errs.append(f"Backup had {plural(bk['errors'], 'error')}")

    rt = m.get("restore_test") or {}
    if rt and not rt.get("ok", True):
        bad_lines = [l for l in (rt.get("lines") or [])[1:]] or rt.get("lines") or ["restore test failed"]
        for l in bad_lines:
            errs.append(f"Restore test: {l}")

    bld = m.get("build") or {}
    if bld.get("error_msg"):
        errs.append(f"Build: {bld['error_msg']}")
    if bld.get("failed_builds"):
        errs.append(f"Build failed for: {', '.join(bld['failed_builds'])}")

    upd = m.get("update") or {}
    if upd.get("skipped") and upd.get("reason"):
        errs.append(f"Update: {upd['reason']}")
    if upd.get("rolled_back"):
        errs.append(f"Rolled back (unhealthy update): {', '.join(upd['rolled_back'])}")
    if upd.get("stacks_not_started"):
        errs.append(f"Stacks not started: {', '.join(upd['stacks_not_started'])}")
    if upd.get("other_errors", 0) > 0:
        errs.append(f"Update had {plural(upd['other_errors'], 'other error')}")

    if not errs and not m.get("ok", True):
        for st in m.get("steps") or []:
            if not st.get("ok", True):
                for l in st.get("lines") or ["failed"]:
                    errs.append(f"{st.get('name', 'Step')}: {l}")
    return errs


def _email_cve_subtable(items, failed_builds=(), header_label="Image — CVEs resolved"):
    """Render a nested HTML table of built or pulled images with disk size and
    Critical / High / Other CVEs resolved for the email maintenance card."""
    if not items and not failed_builds:
        return ""
    b_rows = ""
    total_rows = len(items) + len(failed_builds)
    idx = 0
    for item in items:
        idx += 1
        bdr = f'border-bottom:1px solid {EC["track"]};' if idx < total_rows else ""
        img_disp = short_ref(item.get("image") or item.get("stack") or "?")
        name_part, sep, tag_part = img_disp.rpartition(":")
        if sep and "/" not in tag_part:
            img_html = f'<span style="font-weight:600;color:{EC["ink"]}">{E(name_part)}</span><span style="color:{EC["ink3"]}">:{E(tag_part)}</span>'
        else:
            img_html = f'<span style="font-weight:600;color:{EC["ink"]}">{E(img_disp)}</span>'
        if item.get("pushed"):
            img_html += f' <span style="display:inline-block;background:{EC["paper"]};color:{EC["ink2"]};font-size:11px;font-weight:600;padding:1px 6px;border-radius:8px;margin-left:4px">pushed</span>'

        sz = item.get("size_bytes") or 0
        sz_html = E(fmt_size(sz)) if sz > 0 else f'<span style="color:{EC["ink3"]}">—</span>'
        res = item.get("resolved") or {}
        res_other = res.get("Other", res.get("Medium", 0) + res.get("Low", 0))

        def fmt_res(val):
            if val > 0:
                return (f'<span style="display:inline-block;background:#E6F4ED;color:{EC["ok"]};'
                        f'font-weight:700;padding:1px 7px;border-radius:9px">{val}</span>')
            return f'<span style="color:{EC["ink3"]}">0</span>'

        b_rows += (
            f'<tr>'
            f'<td style="padding:6px 8px 6px 10px;{bdr}font-size:13px">{img_html}</td>'
            f'<td style="padding:6px 8px;{bdr}text-align:right;font-size:12.5px;color:{EC["ink2"]};width:68px;white-space:nowrap">{sz_html}</td>'
            f'<td style="padding:6px 8px;{bdr}text-align:right;font-size:12.5px;width:48px">{fmt_res(res.get("Critical", 0))}</td>'
            f'<td style="padding:6px 8px;{bdr}text-align:right;font-size:12.5px;width:48px">{fmt_res(res.get("High", 0))}</td>'
            f'<td style="padding:6px 10px 6px 8px;{bdr}text-align:right;font-size:12.5px;width:52px">{fmt_res(res_other)}</td>'
            f'</tr>'
        )
    for fb in failed_builds:
        idx += 1
        bdr = f'border-bottom:1px solid {EC["track"]};' if idx < total_rows else ""
        b_rows += (
            f'<tr>'
            f'<td style="padding:6px 8px 6px 10px;{bdr}font-size:13px;font-weight:600;color:{EC["Critical"]}">{E(fb)}</td>'
            f'<td colspan="4" style="padding:6px 10px 6px 8px;{bdr}text-align:right;font-size:12px;font-weight:700;color:{EC["Critical"]}">Build failed</td>'
            f'</tr>'
        )
    return (
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:8px;border-collapse:collapse;border:1px solid {EC["rule"]};border-radius:5px;overflow:hidden">'
        f'<tr style="background:{EC["paper"]}">'
        f'<td style="padding:5px 8px 5px 10px;border-bottom:1px solid {EC["rule"]};font-size:11px;font-weight:700;color:{EC["ink2"]};text-transform:uppercase;letter-spacing:0.03em">{E(header_label)}</td>'
        f'<td style="padding:5px 8px;border-bottom:1px solid {EC["rule"]};text-align:right;font-size:11px;font-weight:600;color:{EC["ink2"]};width:68px">Size</td>'
        f'<td style="padding:5px 8px;border-bottom:1px solid {EC["rule"]};text-align:right;font-size:11px;font-weight:600;color:{EC["ink2"]};width:48px">Crit</td>'
        f'<td style="padding:5px 8px;border-bottom:1px solid {EC["rule"]};text-align:right;font-size:11px;font-weight:600;color:{EC["ink2"]};width:48px">High</td>'
        f'<td style="padding:5px 10px 5px 8px;border-bottom:1px solid {EC["rule"]};text-align:right;font-size:11px;font-weight:600;color:{EC["ink2"]};width:52px">Other</td>'
        f'</tr>'
        f'{b_rows}</table>'
    )


def email_maintenance(report):
    blocks = []
    many = len(report["nodes"]) > 1
    for n in report["nodes"]:
        title = f"Nightly maintenance · {E(n['host'])}" if many else "Nightly maintenance"
        m, warn = maint_status(n)
        if not m:
            blocks.append(
                f'<div style="margin:0 0 22px;padding:12px 14px;border:1px solid {EC["High"]};'
                f'background:#FCEADD;border-radius:6px;font-size:13.5px;color:{EC["ink"]}">'
                f'<b style="color:{EC["High"]}">{title}:</b> {E(warn)}</div>'
            )
            continue

        ok = m.get("ok", True)
        badge_bg = "#E6F4ED" if ok else "#F9E3E8"
        badge_fg = EC["ok"] if ok else EC["Critical"]
        badge_txt = "OK" if ok else "FAILED"
        when_txt = E(maint_when(m))

        def status_pill(step_ok, label_ok="OK", label_bad="FAILED"):
            bg = "#E6F4ED" if step_ok else "#F9E3E8"
            fg = EC["ok"] if step_ok else EC["Critical"]
            txt = label_ok if step_ok else label_bad
            return (f'<span style="display:inline-block;background:{bg};color:{fg};'
                    f'font-size:11px;font-weight:700;padding:2px 7px;border-radius:10px;'
                    f'letter-spacing:0.02em">{txt}</span>')

        task_rows = ""

        # 1. Backups row
        bk = m.get("backup")
        if bk:
            bk_ok = bk.get("ok", True)
            sz = bk.get("backup_size_bytes") or bk.get("backup_bytes") or 0
            tx = bk.get("backup_bytes") or 0
            snap = bk.get("snapshot") or ""
            meta_bits = []
            if tx and sz and tx != sz:
                meta_bits.append(f"{fmt_size(tx)} transferred")
            if snap:
                meta_bits.append(f"snapshot {E(snap)}")
            meta_str = f' <span style="color:{EC["ink2"]};font-size:12px">({", ".join(meta_bits)})</span>' if meta_bits else ""
            sz_str = f' · <b>{fmt_size(sz)}</b> total' if sz else ""
            head_line = f'<b>{plural(bk.get("backups_done", 0), "stack")}</b>{sz_str}{meta_str}'
            sizes_map = bk.get("backup_sizes") or {}
            stacks_list = bk.get("backed_up") or []
            if sizes_map and stacks_list:
                ordered = sorted(stacks_list, key=lambda s: (-sizes_map.get(s, 0), s))
                stack_items = [f"{E(s)} ({fmt_size(sizes_map[s])})" if s in sizes_map else E(s) for s in ordered]
                sub_line = f'<div style="font-size:12px;color:{EC["ink2"]};margin-top:3px;line-height:1.4">{", ".join(stack_items)}</div>'
            elif stacks_list:
                sub_line = f'<div style="font-size:12px;color:{EC["ink2"]};margin-top:3px;line-height:1.4">{", ".join(E(s) for s in stacks_list)}</div>'
            else:
                sub_line = ""
            bk_cell = head_line + sub_line
        else:
            st = next((s for s in (m.get("steps") or []) if s.get("name") == "Backup"), None)
            bk_ok = st.get("ok", True) if st else True
            bk_cell = "<br>".join(E(l) for l in (st.get("lines") if st else []) or ["Recorded"])

        task_rows += (
            f'<tr>'
            f'<td style="padding:9px 8px 9px 14px;border-bottom:1px solid {EC["track"]};font-weight:600;color:{EC["ink"]};width:88px;vertical-align:top">Backups</td>'
            f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};width:58px;vertical-align:top">{status_pill(bk_ok)}</td>'
            f'<td style="padding:9px 14px 9px 6px;border-bottom:1px solid {EC["track"]};color:{EC["ink"]};vertical-align:top">{bk_cell}</td>'
            f'</tr>'
        )

        # 2. Restore test row (when present, e.g. Sundays)
        rt = m.get("restore_test") or next((s for s in (m.get("steps") or []) if s.get("name") == "Restore test"), None)
        if rt:
            rt_ok = rt.get("ok", True)
            rt_lines = rt.get("lines") or []
            rt_cell = "<br>".join(E(l) for l in rt_lines) if rt_lines else ("Passed" if rt_ok else "Failed")
            task_rows += (
                f'<tr>'
                f'<td style="padding:9px 8px 9px 14px;border-bottom:1px solid {EC["track"]};font-weight:600;color:{EC["ink"]};vertical-align:top">Restore test</td>'
                f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};vertical-align:top">{status_pill(rt_ok)}</td>'
                f'<td style="padding:9px 14px 9px 6px;border-bottom:1px solid {EC["track"]};color:{EC["ink"]};vertical-align:top">{rt_cell}</td>'
                f'</tr>'
            )

        # 3. Builds row (with nested table of built images and CVEs resolved)
        bld = m.get("build")
        if bld:
            bld_ok = bld.get("ok", True)
            n_built = bld.get("images_built", 0)
            pushed = [short_ref(x).partition(":")[0] for x in (bld.get("pushed_images") or [])]
            reclaimed = bld.get("cleanup_bytes") or 0
            bits = [f'<b>{plural(n_built, "image")} built</b>']
            if pushed:
                bits.append(f'pushed {", ".join(E(p) for p in pushed)}')
            if reclaimed:
                bits.append(f'<span style="color:{EC["ink2"]};font-size:12px">{fmt_size(reclaimed)} reclaimed</span>')
            bld_cell = " · ".join(bits)
            bld_cell += _email_cve_subtable(bld.get("builds") or [], bld.get("failed_builds") or (), "Image built — CVEs resolved")
        else:
            st = next((s for s in (m.get("steps") or []) if s.get("name") in ("Build", "Build and update")), None)
            bld_ok = st.get("ok", True) if st else True
            bld_cell = " · ".join(E(l) for l in (st.get("lines") if st else []) or ["0 images built"])

        task_rows += (
            f'<tr>'
            f'<td style="padding:9px 8px 9px 14px;border-bottom:1px solid {EC["track"]};font-weight:600;color:{EC["ink"]};vertical-align:top">Builds</td>'
            f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};vertical-align:top">{status_pill(bld_ok)}</td>'
            f'<td style="padding:9px 14px 9px 6px;border-bottom:1px solid {EC["track"]};color:{EC["ink"]};vertical-align:top">{bld_cell}</td>'
            f'</tr>'
        )

        # 4. Updates row (with nested table of pulled images and CVEs resolved)
        upd = m.get("update")
        if upd:
            upd_ok = upd.get("ok", True)
            if upd.get("skipped"):
                upd_cell = f'<span style="color:{EC["Critical"]}">{E(upd.get("reason") or "Skipped")}</span>'
            else:
                svcs = upd.get("updated_services") or []
                cur = upd.get("images_current", 0)
                if svcs:
                    upd_cell = (f'<b>{plural(len(svcs), "image")} updated</b>: {", ".join(E(s) for s in svcs)}'
                                + (f' <span style="color:{EC["ink2"]};font-size:12px">· {cur} already current</span>' if cur else ""))
                else:
                    upd_cell = f'All {plural(cur, "image")} already current'
                upd_cell += _email_cve_subtable(upd.get("updates") or [], (), "Image pulled — CVEs resolved")
        else:
            st = next((s for s in (m.get("steps") or []) if s.get("name") == "Update"), None)
            upd_ok = st.get("ok", True) if st else True
            upd_cell = " · ".join(E(l) for l in (st.get("lines") if st else []) or ["Recorded"])

        task_rows += (
            f'<tr>'
            f'<td style="padding:9px 8px 9px 14px;border-bottom:1px solid {EC["track"]};font-weight:600;color:{EC["ink"]};vertical-align:top">Updates</td>'
            f'<td style="padding:9px 8px;border-bottom:1px solid {EC["track"]};vertical-align:top">{status_pill(upd_ok)}</td>'
            f'<td style="padding:9px 14px 9px 6px;border-bottom:1px solid {EC["track"]};color:{EC["ink"]};vertical-align:top">{upd_cell}</td>'
            f'</tr>'
        )

        # 5. Errors row
        errs = _collect_maint_errors(m)
        err_count = m.get("errors", len(errs))
        has_err = bool(errs) or err_count > 0 or not ok
        if not has_err:
            err_pill = status_pill(True, label_ok="0")
            err_cell = f'<span style="color:{EC["ink2"]}">None</span>'
        else:
            err_pill = status_pill(False, label_bad=str(max(err_count, len(errs), 1)))
            err_lines = "".join(f'<div style="color:{EC["Critical"]};font-weight:600;margin-bottom:2px">{E(e)}</div>' for e in errs)
            log_note = f'<div style="font-size:12px;color:{EC["ink2"]};margin-top:2px">Log: <code>{E(m["log"])}</code></div>' if m.get("log") else ""
            err_cell = (err_lines or f'<span style="color:{EC["Critical"]};font-weight:600">Maintenance reported errors</span>') + log_note

        task_rows += (
            f'<tr>'
            f'<td style="padding:9px 8px 9px 14px;font-weight:600;color:{EC["ink"]};vertical-align:top">Errors</td>'
            f'<td style="padding:9px 8px;vertical-align:top">{err_pill}</td>'
            f'<td style="padding:9px 14px 9px 6px;color:{EC["ink"]};vertical-align:top">{err_cell}</td>'
            f'</tr>'
        )

        blocks.append(
            f'<div style="margin:0 0 22px;border:1px solid {EC["rule"]};border-radius:6px;overflow:hidden;background:{EC["panel"]}">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;background:{EC["paper"]};border-bottom:1px solid {EC["rule"]}">'
            f'<tr>'
            f'<td style="padding:10px 14px;font-size:14.5px;font-weight:700;color:{EC["ink"]}">{title} '
            f'<span style="display:inline-block;background:{badge_bg};color:{badge_fg};font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:6px;vertical-align:1px">{badge_txt}</span></td>'
            f'<td style="padding:10px 14px;text-align:right;font-size:12px;color:{EC["ink2"]}">{when_txt}</td>'
            f'</tr></table>'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:13.5px">{task_rows}</table>'
            f'</div>'
        )
    return "".join(blocks)


def render_email_text(report, top_n=None):
    t, f = report["totals"], report["fixable"]
    lines = [f"Container vulnerabilities, {fmt_when(report['generated'], False)}", "",
             f"{t['Critical']} critical ({f['Critical']} fixable), {t['High']} high ({f['High']} fixable), "
             f"{t['Medium']} medium, {t['Low']} low across {scanned_scope_text(report)}.", ""]
    many = len(report["nodes"]) > 1
    for n in report["nodes"]:
        label = f"Nightly maintenance ({n['host']})" if many else "Nightly maintenance"
        m, warn = maint_status(n)
        if not m:
            lines.append(f"{label}: {warn}")
            lines.append("")
            continue
        state = "OK" if m.get("ok", True) else "FAILED"
        lines.append(f"{label}: {state} ({maint_when(m)})")
        bk = m.get("backup")
        if bk:
            sz = bk.get("backup_size_bytes") or bk.get("backup_bytes") or 0
            sz_s = f", {fmt_size(sz)} total" if sz else ""
            lines.append(f"  Backups: {plural(bk.get('backups_done', 0), 'stack')}{sz_s}"
                         + (f" ({', '.join(bk.get('backed_up', []))})" if bk.get("backed_up") else ""))
        rt = m.get("restore_test")
        if rt:
            lines.append(f"  Restore test: {'OK' if rt.get('ok') else 'FAILED'} — {'; '.join(rt.get('lines') or [])}")
        bld = m.get("build")
        if bld:
            lines.append(f"  Builds: {plural(bld.get('images_built', 0), 'image')} built")
            for b_item in bld.get("builds") or []:
                res = b_item.get("resolved") or {}
                res_other = res.get("Other", res.get("Medium", 0) + res.get("Low", 0))
                sz = b_item.get("size_bytes") or 0
                sz_txt = f" [{fmt_size(sz)}]" if sz else ""
                lines.append(
                    f"    - {short_ref(b_item['image'])}{sz_txt}: resolved {res.get('Critical', 0)} critical, "
                    f"{res.get('High', 0)} high, {res_other} other"
                )
        upd = m.get("update")
        if upd:
            svcs = upd.get("updated_services") or []
            lines.append(f"  Updates: {plural(len(svcs), 'image')} updated"
                         + (f" ({', '.join(svcs)})" if svcs else f" (all {upd.get('images_current', 0)} current)"))
            for u_item in upd.get("updates") or []:
                res = u_item.get("resolved") or {}
                res_other = res.get("Other", res.get("Medium", 0) + res.get("Low", 0))
                sz = u_item.get("size_bytes") or 0
                sz_txt = f" [{fmt_size(sz)}]" if sz else ""
                lines.append(
                    f"    - {short_ref(u_item['image'])}{sz_txt}: resolved {res.get('Critical', 0)} critical, "
                    f"{res.get('High', 0)} high, {res_other} other"
                )
        errs = _collect_maint_errors(m)
        lines.append(f"  Errors: { '; '.join(errs) if errs else '0' }")
        lines.append("")
    new = report.get("new_ch") or []
    if new:
        lines.append("New since yesterday:")
        for v in new[:10]:
            lines.append(f"  {v['severity']:8} {v['id']} in {v['package']} ({short_ref(v['image'])})")
        lines.append("")
    lines.append("Vulnerabilities by Image (critical / high / other):")
    for i, img in enumerate([i for i in report["images"] if i.get("counts")]):
        c = img["counts"]
        suffix = " (local build, not running)" if img.get("kind") == "local_build" else ""
        lines.append(f"  {i + 1:2}. {short_ref(img['ref'])}{suffix}  {c['Critical']} / {c['High']} / {c['Medium'] + c['Low']}")
    failed = [i for i in report["images"] if i.get("error")]
    if failed:
        lines += ["", "Failed to scan: " + ", ".join(short_ref(i["ref"]) for i in failed)]
    if report.get("url"):
        lines += ["", f"Full report: {report['url']}"]
    return "\n".join(lines) + "\n"


def send_email(ctx, report):
    if ctx.get("email", "enabled").lower() not in ("yes", "true", "1", "on"):
        ctx.log("Email disabled in config; not sending")
        return
    cred_path = Path(os.path.expanduser(ctx.get("email", "credentials_file")))
    if not cred_path.is_file():
        ctx.log(f"No SMTP credentials at {cred_path}; not sending email. See vulnscan.ini for the format.", "ERROR")
        return
    if cred_path.stat().st_mode & 0o077:
        ctx.log(f"{cred_path} is readable by other users; run: chmod 600 {cred_path}", "WARN")
    creds = configparser.ConfigParser()
    creds.read(cred_path)
    user = creds.get("smtp", "user", fallback="")
    password = creds.get("smtp", "password", fallback="").replace(" ", "")
    if not user or not password:
        ctx.log(f"{cred_path} needs [smtp] user and password", "ERROR")
        return

    t = report["totals"]
    new = len(report.get("new_ch") or [])
    subject = f"Vulnerabilities: {t['Critical']} critical, {t['High']} high"
    if new:
        subject += f" ({new} new)"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = ctx.get("email", "from") or f"vulnscan <{user}>"
    msg["To"] = ctx.get("email", "to")
    msg.set_content(render_email_text(report))
    msg.add_alternative(render_email(report), subtype="html")

    host, port = ctx.get("email", "smtp_host"), int(ctx.get("email", "smtp_port"))
    ctx.log(f"   sending \"{subject}\" to {msg['To']} via {host}:{port} as {user}")
    try:
        if port == 465:
            s = smtplib.SMTP_SSL(host, port, timeout=60)
        else:
            s = smtplib.SMTP(host, port, timeout=60)
            s.starttls()
        with s:
            s.login(user, password)
            s.send_message(msg)
        ctx.log(f"Emailed summary to {msg['To']}")
    except (smtplib.SMTPException, OSError) as e:
        ctx.log(f"Email failed: {e}", "ERROR")


# ─── schedule / main ─────────────────────────────────────────────────────────

def run_lock(ctx):
    """Exclusive lock on <data>/.run.lock, so runs never overlap: the
    scheduler's, automaint's `docker exec`, or a start-up catch-up in a
    container recreated mid-maintenance. Waits for a run already going.
    The lock is released when the returned file is closed (or we exit)."""
    lock = open(ctx.base / ".run.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        ctx.log("Waiting for the scan already running")
        fcntl.flock(lock, fcntl.LOCK_EX)
    return lock


def report_age_hours(ctx):
    """Hours since site/report.json was written, or None if there is none."""
    f = ctx.site_dir / "report.json"
    return (time.time() - f.stat().st_mtime) / 3600 if f.is_file() else None


def run_action(config, action, send=True, maintenance=None, skip_if_newer=None):
    """maintenance: automaint's status text to save first. skip_if_newer:
    hours; don't run if the last report is newer than that once we hold the
    lock (the scheduler's fallback and catch-up runs)."""
    ctx = Ctx(config)
    lock = run_lock(ctx)
    age = report_age_hours(ctx)
    if skip_if_newer is not None and age is not None and age < skip_if_newer:
        at = dt.datetime.fromtimestamp((ctx.site_dir / "report.json").stat().st_mtime)
        ctx.log(f"automaint ran today's scan at {at:%H:%M}; skipping")
        lock.close()
        return 0

    started = time.monotonic()
    ctx.log("═" * 60)
    ctx.log(f"vulnscan {action} started (log level {ctx.get('log', 'level')}, "
            f"workers {ctx.get('scan', 'workers')}, priority {ctx.get('scan', 'priority')})")
    try:
        if maintenance is not None:
            save_maintenance(ctx, maintenance)
        if action == "baseline":
            cmd_baseline(ctx)
        if action in ("node", "daily"):
            cmd_node(ctx)
        if action in ("report", "daily"):
            cmd_report(ctx, send=send)
        if action == "email":
            cmd_email(ctx)
    except Exception as e:  # keep scheduled runs from dying silently
        ctx.log(f"Run aborted: {type(e).__name__}: {e}", "ERROR")
        import traceback
        ctx.debug(traceback.format_exc())
    ctx.log(f"vulnscan {action} finished in {fmt_secs(time.monotonic() - started)}: "
            f"{ctx.errors} error(s), {ctx.warnings} warning(s)")
    if ctx.phases:
        ctx.log("   time per step: " + ", ".join(f"{n} {fmt_secs(s)}" for n, s in ctx.phases))
    stats = getattr(ctx, "stats", None)
    if stats:
        ctx.log(f"   images: {stats['pulled']} pulled, {stats['cached']} cached, {stats['failed']} failed")
    ctx.log("═" * 60)
    lock.close()  # after the summary, so a waiting run's log doesn't interleave with it
    return 1 if ctx.errors else 0


def next_run(at):
    h, m = (int(x) for x in at.split(":"))
    now = dt.datetime.now()
    t = now.replace(hour=h, minute=m, second=0, microsecond=0)
    return t if t > now else t + dt.timedelta(days=1)


# ─── config validation / HTTP server / schedule / main ───────────────────────

BOOL_TRUE = {"yes", "true", "1", "on"}
BOOL_VALUES = BOOL_TRUE | {"no", "false", "0", "off"}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_config(config_path, check_files=True):
    """Validate vulnscan.ini (and smtp.ini when email is enabled).
    Returns (errors, warnings) as lists of human-readable strings."""
    errors, warnings = [], []
    cfg_file = Path(config_path)
    cp = configparser.ConfigParser()
    cp.read_dict(DEFAULTS)

    if cfg_file.exists():
        raw = configparser.ConfigParser()
        try:
            raw.read(cfg_file)
        except configparser.Error as e:
            errors.append(f"Could not parse {cfg_file}: {e}")
            return errors, warnings
        for sec in raw.sections():
            if sec not in DEFAULTS:
                warnings.append(f"Unknown section [{sec}] in {cfg_file}")
                continue
            for key in raw[sec]:
                if key not in DEFAULTS[sec]:
                    warnings.append(f"Unknown key '{key}' in [{sec}] of {cfg_file}")
        cp.read(cfg_file)
    elif check_files and str(config_path) != str(DEFAULT_CONFIG):
        errors.append(f"Config file not found: {cfg_file}")
        return errors, warnings

    def get(sec, key):
        return cp.get(sec, key, fallback="").strip()

    if not get("paths", "base_dir"):
        errors.append("[paths] base_dir must not be empty")

    mode = get("schedule", "mode").lower()
    if mode not in ("auto", "daily", "automaint"):
        errors.append(f"[schedule] mode must be auto, daily, or automaint (got {mode!r})")

    sched_time = get("schedule", "time")
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", sched_time):
        errors.append(f"[schedule] time must be HH:MM in 24-hour format (got {sched_time!r})")

    try:
        fh = float(get("schedule", "fallback_hours"))
        if not (0 <= fh <= 168):
            errors.append(f"[schedule] fallback_hours must be between 0 and 168 (got {fh})")
    except ValueError:
        errors.append(f"[schedule] fallback_hours must be a number (got {get('schedule', 'fallback_hours')!r})")

    lvl = get("log", "level").upper()
    if lvl not in LOG_LEVELS:
        errors.append(f"[log] level must be one of {', '.join(k.lower() for k in LOG_LEVELS)} (got {get('log', 'level')!r})")

    try:
        roots = shlex.split(get("scan", "compose_roots"))
    except ValueError as e:
        roots = []
        errors.append(f"[scan] compose_roots has invalid shell quoting: {e}")
    if not roots:
        errors.append("[scan] compose_roots must list at least one directory")

    try:
        workers = int(get("scan", "workers"))
        if not (1 <= workers <= 16):
            errors.append(f"[scan] workers must be between 1 and 16 (got {workers})")
    except ValueError:
        errors.append(f"[scan] workers must be an integer (got {get('scan', 'workers')!r})")

    prio = get("scan", "priority").lower()
    if prio not in ("low", "idle", "normal"):
        errors.append(f"[scan] priority must be low, idle, or normal (got {prio!r})")

    if not get("scan", "sbom_dir"):
        errors.append("[scan] sbom_dir must not be empty")

    try:
        sbom_age = int(get("scan", "sbom_max_age_days"))
        if sbom_age < 0:
            errors.append(f"[scan] sbom_max_age_days must be >= 0 (got {sbom_age})")
    except ValueError:
        errors.append(f"[scan] sbom_max_age_days must be an integer (got {get('scan', 'sbom_max_age_days')!r})")

    try:
        scan_timeout = int(get("scan", "scan_timeout"))
        if scan_timeout < 30:
            errors.append(f"[scan] scan_timeout must be >= 30 seconds (got {scan_timeout})")
    except ValueError:
        errors.append(f"[scan] scan_timeout must be an integer (got {get('scan', 'scan_timeout')!r})")

    try:
        max_age_h = float(get("scan", "node_max_age_hours"))
        if max_age_h <= 0:
            errors.append(f"[scan] node_max_age_hours must be > 0 (got {max_age_h})")
    except ValueError:
        errors.append(f"[scan] node_max_age_hours must be a number (got {get('scan', 'node_max_age_hours')!r})")

    ns = get("scan", "image_namespace")
    if ns and not re.match(r"^[a-z0-9._/-]+$", ns):
        errors.append(f"[scan] image_namespace contains invalid characters: {ns!r}")

    rep_url = get("report", "url")
    if rep_url:
        parsed = urllib.parse.urlparse(rep_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            errors.append(f"[report] url must be a valid http(s) URL (got {rep_url!r})")

    try:
        snap_days = int(get("report", "snapshot_days"))
        if snap_days < 1:
            errors.append(f"[report] snapshot_days must be >= 1 (got {snap_days})")
    except ValueError:
        errors.append(f"[report] snapshot_days must be an integer (got {get('report', 'snapshot_days')!r})")

    if not get("report", "update_command"):
        errors.append("[report] update_command must not be empty")

    enabled_raw = get("email", "enabled").lower()
    if enabled_raw not in BOOL_VALUES:
        errors.append(f"[email] enabled must be yes/no/true/false/1/0 (got {enabled_raw!r})")
    email_on = enabled_raw in BOOL_TRUE

    try:
        top_imgs = int(get("email", "top_images"))
        if top_imgs < 0:
            errors.append(f"[email] top_images must be >= 0 (got {top_imgs})")
    except ValueError:
        errors.append(f"[email] top_images must be an integer (got {get('email', 'top_images')!r})")

    try:
        smtp_port = int(get("email", "smtp_port"))
        if not (1 <= smtp_port <= 65535):
            errors.append(f"[email] smtp_port must be between 1 and 65535 (got {smtp_port})")
    except ValueError:
        errors.append(f"[email] smtp_port must be an integer (got {get('email', 'smtp_port')!r})")

    if email_on:
        to_val = get("email", "to")
        if not to_val:
            errors.append("[email] to is required when email is enabled")
        else:
            from email.utils import getaddresses
            addrs = [addr for _, addr in getaddresses([to_val]) if addr]
            if not addrs or any(not _EMAIL_RE.match(a) for a in addrs):
                errors.append(f"[email] to has invalid email address(es): {to_val!r}")
        if not get("email", "smtp_host"):
            errors.append("[email] smtp_host is required when email is enabled")
        cred_raw = get("email", "credentials_file")
        if not cred_raw:
            errors.append("[email] credentials_file is required when email is enabled")
        elif check_files:
            cred_path = Path(os.path.expanduser(cred_raw))
            if not cred_path.is_file():
                errors.append(f"[email] credentials_file not found: {cred_path}")
            else:
                try:
                    if cred_path.stat().st_mode & 0o077:
                        warnings.append(f"{cred_path} is readable by group/others; recommend chmod 600")
                    creds = configparser.ConfigParser()
                    creds.read(cred_path)
                    if not creds.get("smtp", "user", fallback="").strip() or not creds.get("smtp", "password", fallback="").strip():
                        errors.append(f"[smtp] user and password must be non-empty in {cred_path}")
                except (OSError, configparser.Error) as e:
                    errors.append(f"Could not read credentials_file {cred_path}: {e}")

    return errors, warnings


def cmd_check_config(config_path):
    errors, warnings = validate_config(config_path, check_files=True)
    for w in warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    if not errors:
        print(f"OK: configuration valid ({config_path})")
        return 0
    return 1


_PENDING_HTML = b"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="15">
<title>vulnscan</title>
<style>body{font-family:system-ui,sans-serif;max-width:540px;margin:12vh auto;padding:0 20px;color:#1d2a38}
h1{font-size:22px;margin:0 0 8px}p{color:#4b5b6c;line-height:1.5}</style></head>
<body><h1>vulnscan</h1><p>Initial vulnerability scan is in progress. This page will refresh automatically once the first report is ready.</p></body></html>
"""
_GZIP_EXTS = {".html", ".htm", ".json", ".css", ".js", ".svg", ".txt"}


def make_report_handler(site_dir):
    root = Path(site_dir).resolve()

    class ReportHandler(http.server.BaseHTTPRequestHandler):
        server_version = "vulnscan"
        sys_version = ""

        def log_message(self, fmt, *args):
            pass

        def _send_headers(self, status, ctype, length, extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()

        def _serve(self, send_body):
            raw_path = self.path.split("?", 1)[0].split("#", 1)[0]
            if raw_path == "/healthz":
                body = b"ok\n"
                self._send_headers(200, "text/plain; charset=utf-8", len(body))
                if send_body:
                    self.wfile.write(body)
                return

            decoded = urllib.parse.unquote(raw_path)
            if "\x00" in decoded or "\\" in decoded:
                self._send_headers(400, "text/plain; charset=utf-8", 11)
                if send_body:
                    self.wfile.write(b"Bad request")
                return
            parts = [p for p in decoded.split("/") if p]
            if any(p in (".", "..") for p in parts):
                self._send_headers(403, "text/plain; charset=utf-8", 9)
                if send_body:
                    self.wfile.write(b"Forbidden")
                return
            rel = "index.html" if not parts else posixpath.join(*parts)
            target = (root / rel).resolve()
            try:
                target.relative_to(root)
            except ValueError:
                self._send_headers(403, "text/plain; charset=utf-8", 9)
                if send_body:
                    self.wfile.write(b"Forbidden")
                return

            if not target.is_file():
                if rel == "index.html":
                    self._send_headers(200, "text/html; charset=utf-8", len(_PENDING_HTML),
                                       {"Retry-After": "15"})
                    if send_body:
                        self.wfile.write(_PENDING_HTML)
                    return
                self._send_headers(404, "text/plain; charset=utf-8", 9)
                if send_body:
                    self.wfile.write(b"Not found")
                return

            data = target.read_bytes()
            ctype, _ = mimetypes.guess_type(target.name)
            if not ctype:
                ctype = "application/octet-stream"
            if ctype.startswith("text/") or ctype == "application/json":
                ctype += "; charset=utf-8"
            extra = {}
            ae = self.headers.get("Accept-Encoding", "")
            if target.suffix.lower() in _GZIP_EXTS and "gzip" in ae.lower():
                data = gzip.compress(data, compresslevel=6)
                extra["Content-Encoding"] = "gzip"
                extra["Vary"] = "Accept-Encoding"
            self._send_headers(200, ctype, len(data), extra)
            if send_body:
                self.wfile.write(data)

        def do_GET(self):
            self._serve(True)

        def do_HEAD(self):
            self._serve(False)

        def _method_not_allowed(self):
            self._send_headers(405, "text/plain; charset=utf-8", 18, {"Allow": "GET, HEAD"})
            self.wfile.write(b"Method not allowed")

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed

    return ReportHandler


def cmd_serve(host="0.0.0.0", port=8080, site_dir="/data/site"):
    srv = http.server.ThreadingHTTPServer((host, port), make_report_handler(site_dir))
    print(f"vulnscan web server listening on {host}:{port} serving {site_dir}", flush=True)
    try:
        srv.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        srv.server_close()
    return 0


def schedule_mode(ctx):
    """(mode, fallback hours). auto/automaint = skip scheduled run if a report
    was already written within fallback_hours (e.g. by automaint)."""
    mode = ctx.get("schedule", "mode").strip().lower()
    if mode not in ("auto", "daily", "automaint"):
        ctx.log(f"Unknown [schedule] mode {mode!r}; using auto", "WARN")
        mode = "auto"
    return mode, float(ctx.get("schedule", "fallback_hours"))


def cmd_schedule(config, send=True):
    ctx = Ctx(config)
    mode, fallback = schedule_mode(ctx)
    how = (f"at {ctx.get('schedule', 'time')} if no report was written in {fallback:g}h"
           if mode in ("auto", "automaint") else f"daily at {ctx.get('schedule', 'time')}")
    ctx.log(f"vulnscan scheduler started on {HOST}: {how}, "
            f"config {config}, data {ctx.base}, SBOM cache {ctx.sbom_dir}")
    age = report_age_hours(ctx)
    if age is None or age > 24:
        ctx.log("Last report is missing or over a day old; running now")
        # Rechecked under the lock: a recreated container can start while
        # automaint's scan is running, and then waits for it instead.
        run_action(config, "daily", send, skip_if_newer=24)
    while True:
        # Re-read the settings each loop so an edit to vulnscan.ini applies after the next run.
        at = Ctx(config).get("schedule", "time")
        t = next_run(at)
        ctx.log(f"Idle. Next run at {t:%Y-%m-%d %H:%M} {dt.datetime.now().astimezone().tzname()} "
                f"(in {fmt_secs((t - dt.datetime.now()).total_seconds())})")
        while (left := (t - dt.datetime.now()).total_seconds()) > 0:
            time.sleep(min(left, 300))
        mode, fallback = schedule_mode(Ctx(config))
        run_action(config, "daily", send, skip_if_newer=fallback if mode in ("auto", "automaint") else None)


def main():
    os.umask(0o002)
    # PID 1 in a container ignores SIGTERM unless it has a handler.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["schedule", "daily", "node", "report", "email", "baseline", "serve", "check-config"])
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--no-email", action="store_true", help="write the report but don't send email")
    ap.add_argument("--maintenance", metavar="FILE",
                    help="automaint's JSON status to save and report (- = stdin); with daily or report")
    ap.add_argument("--host", default="0.0.0.0", help="bind host for 'serve' (default: 0.0.0.0)")
    ap.add_argument("--port", type=int, default=8080, help="bind port for 'serve' (default: 8080)")
    ap.add_argument("--dir", default="/data/site", help="site directory for 'serve' (default: /data/site)")
    a = ap.parse_args()
    if a.maintenance and a.action not in ("daily", "report"):
        ap.error("--maintenance only goes with daily or report")

    if a.action == "check-config":
        return cmd_check_config(a.config)
    if a.action == "serve":
        return cmd_serve(host=a.host, port=a.port, site_dir=a.dir)

    # Read it now, before waiting for the lock, so automaint's pipe isn't left
    # blocked. An unreadable file is reported in the run log, not fatal.
    maintenance = None
    if a.maintenance:
        try:
            maintenance = sys.stdin.read() if a.maintenance == "-" else Path(a.maintenance).read_text()
        except (OSError, UnicodeDecodeError) as e:
            maintenance = ValueError(f"could not read {a.maintenance}: {e}")

    # Children (syft, grype) inherit this.
    lower_priority(Ctx(a.config).get("scan", "priority"))

    if a.action == "schedule":
        cmd_schedule(a.config, send=not a.no_email)
        return 0
    return run_action(a.config, a.action, send=not a.no_email, maintenance=maintenance)


if __name__ == "__main__":
    sys.exit(main())
