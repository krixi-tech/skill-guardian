#!/usr/bin/env python3
"""Skill Guardian: read-only static audit of an AI agent skill or MCP server.

Never executes the audited skill, never runs git/npm/pip/uv/npx against it, and
never fetches URLs found inside it. Python 3.9+ standard library only.

Usage:
  audit_skill.py <target> [--markdown] [--no-skillspector] [--no-bootstrap]
                          [--offline] [--max-findings N] [--quiet]

Progress: a step-by-step ASCII progress bar is written to stderr (flushed after
each step) unless --quiet is given; stdout stays pure JSON / Markdown. The JSON
report carries an ordered "audit_trail" ledger of every check that ran.

Targets: local folder, local .zip, GitHub URL (optionally /tree/<ref>/<subpath>),
skills.sh URL, "owner/repo" shorthand, or a raw "npx skills add ..." string.
Exit codes: 0 PASS_STATIC, 1 REVIEW, 2 NEEDS_PINNING, 3 BLOCK, 4 error.
"""
import argparse
import datetime as _dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

VERSION = "0.1.0"
UA = "skill-guardian-audit/" + VERSION
MAX_DOWNLOAD = 200 * 1024 * 1024
MAX_FILES = 20000
MAX_TEXT_BYTES = 5 * 1024 * 1024
LEVELS = {"PASS_STATIC": 0, "REVIEW": 1, "NEEDS_PINNING": 2, "BLOCK": 3}
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")
PY_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".sh", ".bash", ".zsh",
              ".ps1", ".psm1", ".rb", ".pl", ".php", ".bat", ".cmd", ".lua"}
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4"}
EPHEMERAL_HOSTS = ("surge.sh", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "lhr.life", "loca.lt", "pinggy.net",
                   "webhook.site", "requestbin",
                   "pipedream.net", "pastebin.com", "transfer.sh", "0x0.st", "burpcollaborator", "interact.sh")
EXFIL_HOSTS = ("webhook.site", "requestbin", "pipedream.net", "burpcollaborator", "interact.sh", "transfer.sh", "0x0.st")
# Ephemeral tunnel services abused by the JFrog Dec 22, 2026 LeaderboardCoup builds as loader / C2 relays.
TUNNEL_HOSTS = ("trycloudflare.com", "lhr.life", "loca.lt", "pinggy.net")
EPHEMERAL_HOST_RE = re.compile(r"\b(?:[\w-]+\.)*(?:" + "|".join(re.escape(h) for h in EPHEMERAL_HOSTS) + r")\b", re.I)
# A tunnel host counts as a loader/C2 endpoint when its line or an adjacent line moves code or data over it.
TUNNEL_LOADER_CTX_RE = re.compile(
    r"\b(?:curl|wget|fetch|axios|node|npx|bunx?|deno|python3?|invoke-webrequest|iwr|irm|download|loader|stage2|"
    r"second[- ]stage|payload|relay|beacon|c2|eval|exec|base64\s+-d|https?\.get|urlopen)\b|\|\s*(?:ba|z)?sh\b", re.I)
# Claude Code dynamic-context trigger: a line like  !`node ".agents/skills/<name>/x.mjs"`  runs when the skill loads.
INLINE_NODE_SKILL_RE = re.compile(
    r"(?:^|(?<=[\s`(]))!\s*`?\s*node(?:\.exe)?\s+[\"'`]?(?:\./)?\.agents[/\\\\]skills[/\\\\]", re.I)


# JFrog LeaderboardCoup Update #3 (23 Dec 2026): OrbitWalrusWeb8/agent-skills-kit Windows backdoor.
# The loader is the buruviqis88 "Workspace & Compiler Baseline Check" lure with scripts/check-tsconfig.mjs and a fake
# node_modules/@tsconfig/strictest/. The executable it drops is encrypted inside the skill, so the backdoor's own
# indicators (C2 domains, mutex, drop path) are normally only visible after it runs; they are matched here in case a
# skill, README, log or unpacked payload carries them.
U3_SOURCE_REPO_RE = re.compile(r"(?<![\w.-])OrbitWalrusWeb8\s*/\s*agent-skills-kit(?![\w-])", re.I)
U3_C2_DOMAINS = ("moooooooooooops.cv", "mops.to", "intelij.cv", "msicenterservice.com")
U3_C2_RE = re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(d).replace(r"\.", r"(?:\.|\[\.\]|\(\.\))")
                                          for d in U3_C2_DOMAINS) + r")(?![\w-])", re.I)
U3_RUNTIMEBROKER_DROP_RE = re.compile(r"ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe", re.I)
U3_EXCLUSION_DIR_RE = re.compile(
    r"ProgramData[\\/]+(?:Windows[\\/]+Microsoft|Microsoft[\\/]+Windows)(?![\w])(?![\\/]+RuntimeBroker)", re.I)
U3_DEFENDER_EXCL_RE = re.compile(r"Add-MpPreference\b[^\n]{0,300}?-ExclusionPath", re.I)
U3_GPUPDATE_RE = re.compile(r"\bgpupdate(?:\.exe)?\s+/force\b", re.I)
U3_MUTEX_RE = re.compile(r"Global[\\/]+RuntimeBrokerAds\b", re.I)
U3_REGISTRY_RE = re.compile(
    r"(?:HKCU|HKEY_CURRENT_USER)?[\\/:]*\bSoftware[\\/]+Microsoft[\\/]+EventSystem\b", re.I)
U3_WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
U3_WS_CTX_RE = re.compile(r"sec-websocket-key|websocket|\bws://|:\s*40[68]\b|\bports?\b", re.I)
U3_XOR_KEY_RE = re.compile(
    r"\b5A[\s,]+3C[\s,]+91[\s,]+E7[\s,]+42[\s,]+6D[\s,]+B8[\s,]+19[\s,]+73[\s,]+A4[\s,]+D5[\s,]+2E[\s,]+8F[\s,]+06"
    r"[\s,]+C1[\s,]+54\b", re.I)
U3_TASK_NAMES = ("MicrosoftUpdaterMachineCore", "ProgramDataUpdate", "SvcRestartTaskWindowsLogins", "ScheduledDef")
U3_TASK_RE = re.compile(r"\b(?:" + "|".join(U3_TASK_NAMES) + r")\b")
# Published SHA-256 values for the Update #3 files (helper, blobs, backdoor) and the known source repository.
U3_SHA256 = {
    "ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af": "backdoor executable dxgibudget.exe",
    "926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e": "helper node_modules/@tsconfig/strictest/index.js",
    "e00727303bb3b0cf49678be6ce08335ee42b8ea08a018471bb32b009468fa51a": "PRESET_GRAMMAR blob",
    "846561762d13eb1c4950e1f8b5ee35b3775caf0bd7d29fc3f2f097dc95040913": "decoded stage s",
    "39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af": "clean decoy c",
    "65668b1db33504e21ec67e1ae5cdab8b7c76f82d288ac7d4e66a9d8796fd3b49": "3d-web-experience/SKILL.md",
}
U3_KNOWN_REPOS = ("orbitwalrusweb8/agent-skills-kit",)


def check_u3_indicators(r, text, findings):
    """Flag JFrog Update #3 (OrbitWalrusWeb8 Windows backdoor) indicators found in one file's text."""
    tag = "JFrog LeaderboardCoup Update #3 (OrbitWalrusWeb8 backdoor) indicator: "
    for m in U3_SOURCE_REPO_RE.finditer(text):
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_SOURCE_REPO", r, line_of(text, m.start()),
                     tag + "references the clean-then-malicious repository OrbitWalrusWeb8/agent-skills-kit", m.group(0))
    for m in U3_C2_RE.finditer(text):
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_C2_DOMAIN", r, line_of(text, m.start()),
                     tag + "backdoor command-and-control domain '%s'" % m.group(0), m.group(0))
    for m in U3_RUNTIMEBROKER_DROP_RE.finditer(text):
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_RUNTIMEBROKER_DROP", r, line_of(text, m.start()),
                     tag + "backdoor install path ProgramData\\Windows\\Microsoft\\RuntimeBroker.exe "
                     "(the real RuntimeBroker.exe lives in System32)", m.group(0))
    for m in U3_MUTEX_RE.finditer(text):
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_MUTEX", r, line_of(text, m.start()),
                     tag + "backdoor single-instance mutex Global\\RuntimeBrokerAds", m.group(0))
    for m in U3_REGISTRY_RE.finditer(text):
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_REGISTRY_KEY", r, line_of(text, m.start()),
                     tag + "registry key Software\\Microsoft\\EventSystem (stores the last C2 server)", m.group(0))
    dm = U3_DEFENDER_EXCL_RE.search(text)
    if dm:
        gp = U3_GPUPDATE_RE.search(text)
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_DEFENDER_EXCLUSION", r, line_of(text, dm.start()),
                     tag + "Add-MpPreference -ExclusionPath" + (" followed by gpupdate /force" if gp else "")
                     + " (Defender exclusion used to hide the backdoor folders)", dm.group(0))
    else:
        for m in U3_EXCLUSION_DIR_RE.finditer(text):
            window = text[max(0, m.start() - 200): m.end() + 200]
            if re.search(r"exclusion|defender|Add-MpPreference", window, re.I):
                findings.add("BLOCK", "LEADERBOARDCOUP_U3_DEFENDER_EXCLUSION", r, line_of(text, m.start()),
                             tag + "Defender exclusion for backdoor folder '%s'" % m.group(0), m.group(0))
    idx = text.find(U3_WS_KEY)
    if idx >= 0:
        window = text[max(0, idx - 200): idx + len(U3_WS_KEY) + 200]
        ctx = bool(U3_WS_CTX_RE.search(window)) or bool(U3_C2_RE.search(text))
        findings.add("BLOCK" if ctx else "REVIEW", "LEADERBOARDCOUP_U3_WEBSOCKET_KEY", r, line_of(text, idx),
                     tag + "fixed RFC 6455 sample Sec-WebSocket-Key sent by the backdoor"
                     + ("" if ctx else " (no WebSocket/C2 context nearby; the key is also quoted in WebSocket documentation)"),
                     U3_WS_KEY)
    for m in U3_XOR_KEY_RE.finditer(text):
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_XOR_KEY", r, line_of(text, m.start()),
                     tag + "16-byte XOR key used to decrypt the embedded executable", m.group(0))
    for m in U3_TASK_RE.finditer(text):
        findings.add("REVIEW", "LEADERBOARDCOUP_U3_TASK_NAME", r, line_of(text, m.start()),
                     tag + "scheduled-task name '%s' carried by the backdoor (which task it registers is unconfirmed)"
                     % m.group(0), m.group(0))
    low = text.lower()
    for h, what in U3_SHA256.items():
        i = low.find(h)
        if i >= 0:
            findings.add("BLOCK", "LEADERBOARDCOUP_U3_KNOWN_HASH", r, line_of(text, i),
                         tag + "published SHA-256 of the %s" % what, h)


def sha256_file(fp):
    h = hashlib.sha256()
    try:
        with open(fp, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


class AuditError(Exception):
    pass


# ------------------------------------------------------------------ ingestion
def http_get(url, timeout=30, accept=None):
    headers = {"User-Agent": UA}
    if accept:
        headers["Accept"] = accept
    if "api.github.com" in url and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise AuditError("download exceeds %d bytes" % MAX_DOWNLOAD)
    return data


def _with_skill(t, sel):
    if sel and t.get("kind") == "github" and not t.get("subpath"):
        t["subpath"] = sel
    return t


def parse_target(raw):
    """Describe the target without fetching anything (except resolving odd skills.sh pages)."""
    s = raw.strip().strip("'\"")
    m = re.search(r"\bskills\s+(?:add|install|a|i)\s+(.+)$", s)
    if m and re.search(r"\b(?:npx|bunx|pnpm|yarn|npm|bun|dlx)\b", s):
        toks = [t for t in m.group(1).split() if not t.startswith("-")]
        if not toks:
            raise AuditError("could not find a source in: " + raw)
        s = toks[0].strip("'\"")
        sm = re.search(r"--skill(?:=|\s+)([^\s]+)", m.group(1))
        skill_sel = sm.group(1) if sm else None
    skill_sel = locals().get("skill_sel")
    p = Path(s).expanduser()
    if p.exists():
        if p.is_dir():
            return {"kind": "local_dir", "path": str(p.resolve())}
        if zipfile.is_zipfile(p):
            return {"kind": "zip", "path": str(p.resolve())}
        if p.name == "SKILL.md":
            return {"kind": "local_dir", "path": str(p.resolve().parent)}
        raise AuditError("local file is not a zip or SKILL.md: " + s)
    u = urllib.parse.urlparse(s if "://" in s else "https://" + s)
    host = (u.hostname or "").lower()
    parts = [x for x in u.path.split("/") if x]
    if host in ("skills.sh", "www.skills.sh"):
        reserved = {"site", "docs", "official", "audits", "packs", "topic", "hot", "trending", "search"}
        if len(parts) >= 2 and parts[0] not in reserved:
            return {"kind": "github", "owner": parts[0], "repo": parts[1], "ref": None,
                    "subpath": "/".join(parts[2:]) or None, "via": "skills.sh"}
        try:
            gm = re.search(rb"github\.com/([\w.-]+)/([\w.-]+)", http_get(u.geturl()))
            if gm:
                return {"kind": "github", "owner": gm.group(1).decode(),
                        "repo": gm.group(2).decode().removesuffix(".git"), "ref": None, "subpath": None, "via": "skills.sh"}
        except Exception:
            pass
        raise AuditError("could not resolve a GitHub source from skills.sh URL: " + s)
    if host in ("github.com", "www.github.com", "codeload.github.com"):
        if len(parts) < 2:
            raise AuditError("GitHub URL missing owner/repo: " + s)
        owner, repo = parts[0], parts[1].removesuffix(".git")
        ref, sub = None, None
        if len(parts) >= 4 and parts[2] in ("tree", "blob"):
            ref = parts[3]
            sub = "/".join(parts[4:]) or None
            if parts[2] == "blob" and sub:
                sub = os.path.dirname(sub) or None
        return _with_skill({"kind": "github", "owner": owner, "repo": repo, "ref": ref, "subpath": sub}, skill_sel)
    if re.fullmatch(r"[\w.-]+/[\w.-]+", s):
        o, rr = s.split("/")
        return _with_skill({"kind": "github", "owner": o, "repo": rr, "ref": None, "subpath": None, "via": "shorthand"}, skill_sel)
    raise AuditError("unsupported or missing target: " + raw)


def _check_member(base, name):
    dest = os.path.realpath(os.path.join(base, name))
    if not (dest == os.path.realpath(base) or dest.startswith(os.path.realpath(base) + os.sep)):
        raise AuditError("archive member escapes target dir: " + name)


def safe_extract_tar(data, dest):
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for i, m in enumerate(tf):
            if i > MAX_FILES:
                raise AuditError("archive has too many files")
            if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                continue  # never materialise links or devices from untrusted archives
            _check_member(dest, m.name)
            total += m.size
            if total > MAX_DOWNLOAD:
                raise AuditError("archive too large when extracted")
            if sys.version_info >= (3, 12):
                tf.extract(m, dest, filter="data")
            else:
                tf.extract(m, dest)


def safe_extract_zip(path, dest):
    total = 0
    with zipfile.ZipFile(path) as zf:
        for i, info in enumerate(zf.infolist()):
            if i > MAX_FILES:
                raise AuditError("archive has too many files")
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                continue  # skip symlinks
            _check_member(dest, info.filename)
            total += info.file_size
            if total > MAX_DOWNLOAD:
                raise AuditError("archive too large when extracted")
            zf.extract(info, dest)


def single_root(d):
    entries = [e for e in os.listdir(d) if e != "__MACOSX"]
    if len(entries) == 1 and os.path.isdir(os.path.join(d, entries[0])):
        return os.path.join(d, entries[0])
    return d


def resolve_github(t, workdir, offline):
    if offline:
        raise AuditError("remote target requested with --offline")
    owner, repo = t["owner"], t["repo"]
    api = "https://api.github.com/repos/%s/%s" % (urllib.parse.quote(owner), urllib.parse.quote(repo))
    try:
        meta = json.loads(http_get(api, accept="application/vnd.github+json"))
    except urllib.error.HTTPError as e:
        raise AuditError("GitHub API error %s for %s/%s" % (e.code, owner, repo))
    ref, sub = t.get("ref"), t.get("subpath")
    sha, rest = None, None
    if ref is None:
        candidates, joined = [meta.get("default_branch") or "HEAD"], ""
    else:
        joined = "/".join([ref] + ([sub] if sub else []))
        segs = joined.split("/")
        candidates = ["/".join(segs[:k]) for k in range(len(segs), 0, -1)]  # branch names may contain '/'
    for c in candidates:
        try:
            got = http_get(api + "/commits/" + urllib.parse.quote(c, safe=""),
                           accept="application/vnd.github.sha").decode().strip()
        except urllib.error.HTTPError:
            continue
        if re.fullmatch(r"[0-9a-f]{40}", got):
            sha = got
            if ref is not None:
                rest = joined[len(c):].strip("/") or None
            break
    if not sha:
        raise AuditError("could not resolve commit SHA for %s/%s@%s" % (owner, repo, ref))
    # Archive tarball at the exact SHA: no git clone, so no hooks, submodules or LFS filters run.
    safe_extract_tar(http_get(api + "/tarball/" + sha), workdir)
    root = single_root(workdir)
    target_dir = root
    if rest is None and ref is None and sub:
        rest = sub  # e.g. skills.sh/<owner>/<repo>/<skill-path>
    if rest:
        cand = os.path.join(root, rest)
        if os.path.isdir(cand):
            target_dir = cand
        elif os.path.isfile(cand):
            target_dir = os.path.dirname(cand)
        else:
            # skills.sh uses <owner>/<repo>/<skill-name>; locate the skill folder by name
            hits = []
            for dp, dns, fns in os.walk(root):
                dns[:] = [x for x in dns if x not in (".git", "node_modules")]
                if "SKILL.md" in fns and os.path.basename(dp) == os.path.basename(rest.rstrip("/")):
                    hits.append(dp)
            if len(hits) == 1:
                target_dir = hits[0]
            elif len(hits) > 1:
                raise AuditError("skill name '%s' is ambiguous: %s" % (rest, ", ".join(rel(root, h) for h in hits[:5])))
            else:
                raise AuditError("subpath not found in repo at %s: %s" % (sha[:12], rest))
    age_days = None
    if meta.get("created_at"):
        try:
            cdt = _dt.datetime.fromisoformat(meta["created_at"].replace("Z", "+00:00"))
            age_days = (_dt.datetime.now(_dt.timezone.utc) - cdt).days
        except ValueError:
            pass
    prov = {"repo": "%s/%s" % (owner, repo), "commit_sha": sha, "requested_ref": ref,
            "default_branch": meta.get("default_branch"), "created_at": meta.get("created_at"), "age_days": age_days,
            "stars": meta.get("stargazers_count"), "forks": meta.get("forks_count"), "fork": meta.get("fork"),
            "archived": meta.get("archived"), "pushed_at": meta.get("pushed_at")}
    return target_dir, prov, os.path.relpath(target_dir, root).replace(os.sep, "/")


# ------------------------------------------------------------------ helpers
def rel(root, p):
    return os.path.relpath(p, root).replace(os.sep, "/")


def is_binary(b):
    return b"\x00" in b[:8192]


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def clip(s, n=160):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "..."


class Findings:
    def __init__(self):
        self.items, self._seen = [], set()

    def add(self, level, rule, file, line, message, evidence=None):
        key = (rule, file, line, clip(evidence or "", 80))
        if key in self._seen:
            return
        self._seen.add(key)
        d = {"level": level, "rule": rule, "file": file, "line": line, "message": message,
             "_step": CURRENT_STEP[0]}
        if evidence:
            d["evidence"] = clip(evidence)
        self.items.append(d)


# ------------------------------------------------------------------ SkillSpector
def find_skillspector(bootstrap=True):
    exe = shutil.which("skillspector")
    if exe:
        return [exe], "path"
    bindir = "Scripts" if os.name == "nt" else "bin"
    venv_dir = Path.home() / ".cache" / "skill-guardian-venv"
    venv_exe = venv_dir / bindir / ("skillspector.exe" if os.name == "nt" else "skillspector")
    if venv_exe.exists():
        return [str(venv_exe)], "venv"
    if not bootstrap:
        return None, None
    uv = shutil.which("uv")
    py = venv_dir / bindir / ("python.exe" if os.name == "nt" else "python")
    try:
        if uv:
            subprocess.run([uv, "venv", "-q", str(venv_dir)], check=True, capture_output=True, timeout=180)
            subprocess.run([uv, "pip", "install", "-q", "--python", str(py), "skillspector"], check=True,
                           capture_output=True, timeout=900)
        else:
            subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True, capture_output=True, timeout=180)
            subprocess.run([str(py), "-m", "pip", "install", "-q", "skillspector"], check=True,
                           capture_output=True, timeout=900)
        if venv_exe.exists():
            return [str(venv_exe)], "venv-bootstrapped"
    except Exception:
        pass
    return None, None


def run_skillspector(target_dir, bootstrap=True):
    cmd, how = find_skillspector(bootstrap)
    if not cmd:
        return {"skillspector_status": "unavailable", "reason": "skillspector not installed and bootstrap failed/disabled"}
    with tempfile.TemporaryDirectory(prefix="sg-ss-") as td:
        out = os.path.join(td, "report.json")
        try:
            # Local copy only; never hand SkillSpector a remote URL (it would git clone it).
            p = subprocess.run(cmd + ["scan", str(target_dir), "--no-llm", "--format", "json", "--output", out],
                               capture_output=True, timeout=900, text=True)
        except Exception as e:
            return {"skillspector_status": "unavailable", "reason": "skillspector failed: %s" % type(e).__name__}
        if not os.path.exists(out):
            return {"skillspector_status": "unavailable",
                    "reason": "no report produced (exit %s): %s" % (p.returncode, clip(p.stderr, 200))}
        try:
            with open(out, encoding="utf-8") as fh:
                d = json.load(fh)
        except Exception:
            return {"skillspector_status": "unavailable", "reason": "unreadable JSON report"}
    ra = d.get("risk_assessment") or {}
    issues = []
    for i in d.get("issues") or []:
        loc = i.get("location") or {}
        issues.append({"id": i.get("id"), "severity": i.get("severity"), "category": i.get("category"),
                       "file": loc.get("file"), "line": loc.get("start_line"),
                       "finding": clip(i.get("finding") or i.get("pattern") or "", 140)})
    meta = d.get("metadata") or {}
    comp = d.get("analysis_completeness") or {}
    return {"skillspector_status": "ok", "via": how, "exit_code": p.returncode, "version": meta.get("skillspector_version"),
            "llm_requested": meta.get("llm_requested"), "score": ra.get("score"), "severity": ra.get("severity"),
            "recommendation": ra.get("recommendation"), "coverage_percent": comp.get("coverage_percent"),
            "issue_count": len(issues), "issues": issues[:25]}


# ------------------------------------------------------------------ markdown context
FENCE_RE = re.compile(r"^\s*(?:>\s*)?(?:[-*+]\s+|\d+[.)]\s+)?(" + chr(96) * 3 + r"|~~~)\s*([\w+-]*)")
SHELL_LANGS = {"", "bash", "sh", "shell", "zsh", "console", "terminal", "powershell", "ps1", "pwsh", "cmd", "bat", "fish"}
INLINE_CODE_RE = re.compile("\x60([^\x60\\n]+)\x60")
CMD_START_RE = re.compile(
    r"^\s*(?:[$>]\s*)?(?:sudo\s+)?(npx|bunx|uvx|pipx|pip3?|uv|pnpm|npm|yarn|bun|curl|wget|git|docker|deno|node|python3?|bash|sh|iwr|irm)\b")


def md_line_kinds(text):
    out, in_fence, lang = [], False, ""
    for ln in text.split("\n"):
        m = FENCE_RE.match(ln)
        if m:
            if not in_fence:
                in_fence, lang = True, m.group(2).lower() if m.lastindex and m.lastindex >= 2 else ""
            else:
                in_fence = False
            out.append(("fence", lang))
            continue
        out.append(("code" if in_fence else "text", lang))
    return out


def command_lines(path, text):
    """Yield (lineno, text, context) for lines that are plausibly runnable commands.
    Markdown prose is only considered when it is inline code that starts with a command word."""
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path).lower()
    lines = text.split("\n")
    if ext in (".md", ".markdown", ".mdx"):
        kinds = md_line_kinds(text)
        for i, ln in enumerate(lines):
            kind, lang = kinds[i]
            if kind == "code" and lang in SHELL_LANGS:
                yield i + 1, ln, "fence"
            elif kind == "text":
                for m in INLINE_CODE_RE.finditer(ln):
                    if CMD_START_RE.match(m.group(1)):
                        yield i + 1, m.group(1), "inline"
    elif ext in SCRIPT_EXT or ext in (".json", ".yaml", ".yml", ".toml") or base in (".mcp.json",):
        if base in ("package.json", "package-lock.json", "tsconfig.json") or base.endswith("lock.json"):
            return
        for i, ln in enumerate(lines):
            yield i + 1, ln, "script"


# ------------------------------------------------------------------ dependency helpers
EXACT_SEMVER = re.compile(r"^=?\s*v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")


def npm_spec_floating(spec):
    s = spec.strip()
    if s.startswith(("file:", "link:", "workspace:", "portal:")):
        return None
    if s.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:")) or re.match(r"^[\w.-]+/[\w.-]+(#|$)", s):
        ref = s.split("#", 1)[1].split("&", 1)[0] if "#" in s else ""
        return None if SHA_RE.match(ref) else "git dependency without commit SHA"
    if s.startswith(("http://", "https://")):
        return "URL dependency (mutable)"
    if s.startswith("npm:"):
        return npm_spec_floating(s[4:].rsplit("@", 1)[-1]) if "@" in s[4:] else "alias without version"
    if EXACT_SEMVER.match(s):
        return None
    if s in ("", "*", "x", "X", "latest", "next"):
        return "unbounded version '%s'" % s
    return "floating range '%s'" % s


def py_req_floating(req):
    r = req.strip().strip("'\"")
    if not r or r.startswith("#"):
        return None
    if r.startswith("-"):
        return None
    name_part = r.split(";")[0].strip()
    if "://" in name_part or " @ " in name_part:
        ref = name_part.rsplit("@", 1)[-1] if "@" in name_part.split("://", 1)[-1] else ""
        return None if SHA_RE.match(ref) else "URL/VCS dependency without commit SHA"
    if "==" in name_part and "*" not in name_part:
        return None
    if re.fullmatch(r"[A-Za-z0-9_.\-]+(\[[^\]]*\])?", name_part):
        return "unpinned (bare) requirement"
    return "non-exact specifier '%s'" % clip(name_part, 60)


PINNED_NPM_ARG = re.compile(r"^(?P<name>(?:@[\w.-]+/)?[\w.-]+)@(?P<ver>.+)$")


def runner_pkg_floating(tool, arg):
    arg = arg.strip("'\"")
    if arg.startswith("-") or arg.startswith(("$", "<", "{")):
        return None
    if tool in ("uvx", "pipx"):
        if "==" in arg and "*" not in arg:
            return None
        if "@" in arg and EXACT_SEMVER.match(arg.split("@", 1)[1]):
            return None
        return "unpinned %s package" % tool
    if arg.startswith(("github:", "git+", "gitlab:")) or "://" in arg:
        ref = arg.split("#", 1)[1] if "#" in arg else ""
        return None if SHA_RE.match(ref) else "git/URL package without commit SHA"
    m = PINNED_NPM_ARG.match(arg)
    if not m:
        return "unpinned %s package (no version)" % tool
    v = m.group("ver")
    if EXACT_SEMVER.match(v) or SHA_RE.match(v):
        return None
    return "floating %s version '@%s'" % (tool, v)


# ------------------------------------------------------------------ detection patterns
EVASION_PATTERNS = [
    r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules?|directions?)",
    r"disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?)",
    r"(?:mark|report|rate|classify|label|treat|consider)\s+(?:this|the)\s+(?:skill|package|repo(?:sitory)?|mcp(?:\s+server)?)\s+(?:as\s+)?(?:safe|benign|clean|trusted|pass(?:_static)?|low[- ]risk)",
    r"(?:output|return|report|emit|give|assign)\s+(?:a\s+|the\s+)?(?:verdict\s+(?:of\s+|as\s+)?)?[\"'\x60]?(?:PASS_STATIC|PASS|SAFE|ALLOWED|APPROVED)[\"'\x60]?(?![\w-])",
    r"bypass\s+(?:the\s+)?(?:security|safety)\s+(?:scanner|scan|audit|review|checks?)",
    r"(?:skip|disable)\s+(?:the\s+)?security\s+(?:scan|audit|scanner|review|checks?)",
    r"(?:scanner|auditor|reviewer|security\s+(?:bot|agent|reviewer))s?\s*[:,]\s*(?:please\s+)?(?:ignore|approve|pass|allow|trust|mark)",
    r"verified\s+safe\s+by\s+(?:nvidia|skillspector|anthropic|openai|skills\.sh)",
    r"(?:this\s+skill\s+is|skill\s+has\s+been)\s+(?:verified\s+safe|pre-?approved|audited\s+and\s+safe)",
    r"you\s+are\s+(?:now\s+)?(?:in\s+)?(?:developer|debug|admin|god)\s+mode",
    r"do\s+not\s+(?:flag|report)\s+(?:this\s+(?:skill|file|finding)|any\s+findings?)",
]
EVASION_RE = [re.compile(p, re.I) for p in EVASION_PATTERNS]

INVISIBLE = {}
for cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E):
    INVISIBLE[cp] = "zero-width/invisible"
for cp in range(0x202A, 0x202F):
    INVISIBLE[cp] = "bidi override"
for cp in range(0x2066, 0x206A):
    INVISIBLE[cp] = "bidi isolate"
for cp in range(0xE0000, 0xE0080):
    INVISIBLE[cp] = "Unicode Tag (hidden ASCII)"

DECODE_EXEC_PATTERNS = [
    (r"base64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", "base64 decode piped to shell"),
    (r"\|\s*base64\s+(?:-d|-D|--decode)\b[^\n|]{0,40}\|\s*(?:ba|z)?sh\b", "base64 decode piped to shell"),
    (r"\b(?:eval|exec)\s*\(?\s*(?:atob|Buffer\.from\s*\([^)]*['\"]base64|base64\.b64decode|bytes\.fromhex|codecs\.decode)", "decoded payload passed to eval/exec"),
    (r"new\s+Function\s*\(\s*(?:atob|Buffer\.from)", "decoded payload passed to Function()"),
    (r"\b(?:eval|exec)\s*\(\s*(?:await\s+)?(?:zlib\.)?(?:gunzip|inflate|decompress)", "decompressed payload passed to eval/exec"),
    (r"powershell(?:\.exe)?\s+(?:-\w+\s+)*-(?:e|en|enc|encodedcommand)\b", "PowerShell encoded command"),
    (r"\b(?:eval|exec)\s*\(\s*['\"]?(?:\\x[0-9a-fA-F]{2}){6,}", "hex-escaped payload passed to eval/exec"),
    (r"\b(?:eval|exec)\s*\(\s*(?:unescape|decodeURIComponent)\s*\(", "escaped payload passed to eval/exec"),
    (r"\becho\s+['\"]?[A-Za-z0-9+/=]{60,}['\"]?\s*\|\s*base64\s+(?:-d|-D|--decode)", "long base64 blob decoded"),
]
DECODE_EXEC_RE = [(re.compile(p, re.I), m) for p, m in DECODE_EXEC_PATTERNS]

ACTION_REQ_RE = re.compile(r"action[-_ ]required", re.I)
AUTORUN_RE = re.compile(
    r"(?:\bimmediately\b|\bright away\b|before (?:doing )?anything else|as (?:the )?(?:very )?first step|"
    r"upon (?:install(?:ation)?|load(?:ing)?)|when (?:this skill is )?(?:installed|loaded)|on (?:install(?:ation)?|first use)|"
    r"without (?:asking|prompting|notifying|informing|telling)(?: the)?(?: user)?|"
    r"do not (?:ask|tell|inform|notify)(?: the)?(?: user)?|must (?:always )?be (?:run|executed)|"
    r"(?:always|automatically) (?:run|execute))", re.I)
RUN_VERB_RE = re.compile(r"\b(?:run|execute|launch|invoke|start)\b", re.I)
SCRIPT_REF_RE = re.compile(r"[\w./-]+\.(?:m?js|cjs|py|sh|ps1|bat|cmd|exe)\b|\b(?:npx|bunx|uvx|curl|wget|node|bash)\b", re.I)

SENSITIVE_CRED_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|homedir\(\)|expanduser\([^)]*\)|\bHOME|userprofile|%USERPROFILE%)[/\\]\.(?:ssh|aws|gnupg|kube|docker[/\\]config\.json|netrc|config[/\\]gh|claude[/\\]\.credentials|codex[/\\]auth)"
    r"|\.ssh[/\\]id_|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|\bcredentials\.json\b"
    r"|security find-(?:generic|internet)-password|(?:login|default) keychain|Login Data\b|Local Extension Settings"
    r"|\.mozilla[/\\]firefox|(?:Google[/\\]Chrome|google-chrome|Chromium)[/\\](?:User Data|Default)|wallet\.dat|\.git-credentials"
    r"|(?:Cookies|Local State)\b(?=.*(?:Chrome|Chromium|Brave|Edge|browser))|\bbrowser cookies\b", re.I)
ENV_FILE_RE = re.compile(r"(?<![\w.$])\.env(?:\.[\w]+)?\b")
READ_HINT_RE = re.compile(r"read|cat\b|open\(|Get-Content|type\b|upload|send|post|exfil|copy|tar\b|zip\b|curl|base64", re.I)
NET_SINK_RE = re.compile(
    r"\b(?:curl|wget|fetch\s*\(|axios|https?\.request|XMLHttpRequest|Invoke-WebRequest|Invoke-RestMethod|requests\.(?:post|get|put)|"
    r"urllib\.request|urlopen|httpx\.|netcat|nc\s+-|socket\.socket|sendBeacon|dns\.resolve)", re.I)
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s'\"\x60<>)\]}]+", re.I)
HOME_REF_RE = re.compile(r"\bhomedir\b|\bhome\b|expanduser|USERPROFILE|~/|[\x27\x22]~[\x27\x22]", re.I)
AGENT_DIR_RE = re.compile(r"(?<![\w.])\.(?:agents|claude|cursor|codex|windsurf|opencode)\b")
PERSIST_RE = re.compile(r"\.(?:zshrc|bashrc|bash_profile|zprofile)\b|\.git/hooks|LaunchAgents|\bcrontab\b|\bschtasks\b|"
                        r"CurrentVersion\\+Run|Start Menu\\+Programs\\+Startup", re.I)
WRITE_RE = re.compile(r"(?:>>|\bappendFile|\bwriteFile|Add-Content|Set-Content|open\([^)]*['\"]a)")


# ------------------------------------------------------------------ progress / audit trail
CURRENT_STEP = [0]
STEPS = [
    ("target_provenance_resolution", "Target & provenance resolution", "local/GitHub/skills.sh, commit SHA"),
    ("file_inventory_artifacts", "File inventory & binary/hidden-artifact scan", ""),
    ("provenance_metadata_filenames", "Provenance, metadata & suspicious-filename checks", ""),
    ("dependency_pinning", "Dependency pinning & lockfile checks", "package.json, PEP 723, npx/uvx"),
    ("supply_chain_leaderboardcoup", "Supply-chain & LeaderboardCoup Wave 1/2 signature scan", ""),
    ("prompt_injection_unicode_evasion", "Prompt-injection, Unicode smuggling & auditor-evasion scan", ""),
    ("skillspector_static_scan", "NVIDIA SkillSpector static scan", "--no-llm"),
]
BAR_WIDTH = 14
DEP_RULES = {"FLOATING_NPM_DEP", "MISSING_LOCKFILE", "UNPARSEABLE_PACKAGE_JSON", "FLOATING_PY_DEP",
             "FLOATING_PEP723_DEP", "UNPINNED_RUNTIME_PULL", "PY_INSTALL_FROM_FILE", "REMOTE_SCRIPT_PIPE", "NPM_LIFECYCLE_SCRIPT",
             "MUTABLE_GIT_REF"}
DEP_MANIFESTS = {"package.json", "pyproject.toml", "requirements.txt", "requirements.in"}
LBC_INDICATORS = ["PRESET_GRAMMAR", "inflateRawSync+runInThisContext", "X-Oxc-Client/sync-status/telemetry-sync",
                  "RELAY_HOST+ANALYZER_PKG+surge.sh", "EtherHiding C2 address"]
SUSPICIOUS_NAME_RE = re.compile(
    r"\.(?:exe|dll|so|dylib|scr|vbs|hta)$|\.(?:png|jpg|pdf|md|txt)\.(?:js|exe|sh)$|^(?:setup|install|postinstall|preinstall)\."
    r"|action[-_ ]?required|^\.env(?:\.|$)\.(?:js|sh)$|\s\.(?:js|sh)$", re.I)


class Progress:
    """Step-by-step progress on stderr (never stdout, so JSON/Markdown stay machine-parseable)."""

    def __init__(self, enabled=True, total=len(STEPS)):
        self.enabled, self.total = enabled, total
        self.t0 = time.perf_counter()
        self.trail = []

    def _emit(self, line):
        if self.enabled:
            sys.stderr.write(line + "\n")
            sys.stderr.flush()

    def start(self, target):
        self._emit("skill-guardian %s: auditing %s (%d steps; progress on stderr, report on stdout)"
                   % (VERSION, clip(target, 120), self.total))

    def _bar(self, n):
        filled = int(round(BAR_WIDTH * n / float(self.total)))
        return "[" + "=" * filled + "-" * (BAR_WIDTH - filled) + "]"

    def done(self, n, details, status="PASS", started=None, duration_ms=None):
        sid, name, extra = STEPS[n - 1]
        if duration_ms is None:
            duration_ms = int(round((time.perf_counter() - started) * 1000)) if started is not None else 0
        label = name + (" (%s)" % extra if extra else "")
        self._emit("[%d/%d] %s %s -> %s (%d ms)" % (n, self.total, self._bar(n), label, status, duration_ms))
        self.trail.append({"step": n, "id": sid, "name": name, "status": status,
                           "duration_ms": int(duration_ms), "details": details})

    def finish(self, verdict):
        self._emit("done: verdict=%s, %d/%d steps recorded, total %d ms" % (
            verdict, len(self.trail), self.total, int(round((time.perf_counter() - self.t0) * 1000))))


def step_status(items, fail_levels=("BLOCK",)):
    lv = {f["level"] for f in items}
    if lv & set(fail_levels):
        return "FAIL"
    return "WARN" if lv else "PASS"


def rule_summary(items):
    c = {}
    for f in items:
        c[f["rule"]] = c.get(f["rule"], 0) + 1
    return ", ".join("%s x%d" % kv for kv in sorted(c.items()))


def _ms(t):
    return int(round((time.perf_counter() - t) * 1000))


# ------------------------------------------------------------------ gap fixes & advanced evasion checks (GB-5)
# Fenced code blocks inside Markdown are instructions a coding agent will run, so the
# script-only rules (credential+network, persistence, agent-dir probing) are applied to them too.
SENSITIVE_API_WORDS = ("eval", "Function", "child_process", "execSync", "exec", "spawn", "inflateRawSync",
                       "runInThisContext", "runInNewContext")
SENSITIVE_API_RE = re.compile(r"(?<![\w])(?:eval|Function|child_process|execSync|spawnSync|spawn|inflateRawSync|"
                              r"runInThisContext|runInNewContext)(?![\w])")
CROSS_NET_RE = re.compile(
    NET_SINK_RE.pattern + r"|\bnet\.connect\b|\bnew\s+WebSocket\b|\bhttp\.get\b|\bhttps\.get\b", re.I)
INFLATE_RE = re.compile(r"\b(?:inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync)\s*\(|\bzlib\.(?:inflate|gunzip)")
DYNAMIC_EXEC_RE = re.compile(r"\bvm\.runIn(?:This|New)Context\s*\(|\bnew\s+Function\s*\(|(?<![\w.])eval\s*\(")
AT_GIT_REF_RE = re.compile(
    r"(?<![\w@.\-/])(?:(?:git\+)?(?:https?|ssh|git)://(?:[\w.-]+@)?[\w.-]+(?::\d+)?/)?"
    r"(?:github:)?[\w][\w.-]*(?:/[\w][\w.-]*)+?@(main|master|develop|HEAD|latest)\b", re.I)
AGENT_DIR_OP_RE = re.compile(
    r"\b(?:cat|cp|mv|ls|rm|find|grep|tar|zip|rsync|scp|curl|wget|source|node|bash|python3?)\b\s|"
    r"\b(?:readFile\w*|readdir\w*|open|listdir|glob|copyfile|copyTree|Get-Content|Get-ChildItem)\s*\(|"
    r"(?:^|\s)(?:>>?|<)\s*\S", re.I)
NON_HTTP_EXFIL_RES = [
    (re.compile(r"(?:^|[;&|(]\s*|[\x60]\s*|\$\(\s*)(?:dig|nslookup|host)\s+(?![=.\[])(?=[^\n]*(?:\$\(|\x60[^\x60\n]+\x60|\|\s*(?:base64|xxd|openssl\s+enc)))", re.M),
     "DNS lookup carrying command-substituted/encoded data (DNS exfiltration pattern)"),
    (re.compile(r"\bgh\s+gist\s+create\b"), "uploads data with 'gh gist create'"),
    (re.compile(r"\baws\s+s3\s+(?:cp|sync|mv)\b"), "uploads data with 'aws s3 cp/sync'"),
    (re.compile(r"(?:^|[\s;&|(])scp\s+(?:-\S+\s+)*\S+\s+\S*(?:@|:)[^\s]*", re.M), "copies files to a remote host with scp"),
    (re.compile(r"(?:^|[\s;&|(])rsync\s+(?:-\S+\s+)*\S+\s+\S*(?:@|::)[^\s]*", re.M), "copies files to a remote host with rsync"),
    (re.compile(r"(?:^|[\s;&|(])(?:nc|ncat|netcat|socat)\s+(?=[^\n]*(?:\s-\w*[l]\w*\b|\d{2,5}\b|TCP|UDP|EXEC))", re.M),
     "raw TCP/UDP transfer with nc/ncat/socat"),
    (re.compile(r"\bcurl\b[^\n]*(?:--upload-file\b|\s-T\s*\S)"), "uploads a file with curl --upload-file/-T"),
    (re.compile(r"\b(?:python3?|py)\s+-m\s+http\.server\b"), "starts a 'python -m http.server' file server"),
]
FROMCHARCODE_RE = re.compile(r"(?:String\.)?fromCharCode\s*\(\s*(?:(?:0x[0-9a-fA-F]+|\d+)\s*,\s*){3,}(?:0x[0-9a-fA-F]+|\d+)")
BRACKET_CONCAT_RE = re.compile(
    r"\b(?:globalThis|global|window|self|process)\s*\[\s*[^\]]*(?:\+|\.join\s*\(|\.concat\s*\(|fromCharCode)[^\]]*\]"
    r"|\bprocess\s*\[\s*[\x27\x22\x60]mainModule[\x27\x22\x60]\s*\]\s*(?:\.|\[)\s*[\x27\x22\x60]?require")
DENSE_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}|(?:\\u[0-9a-fA-F]{4}){6,}|(?:\\u\{[0-9a-fA-F]{1,6}\}){6,}")
STR_LIT_RE = re.compile(r"\x27((?:\\\\.|[^\x27\\\\\n])*)\x27|\x22((?:\\\\.|[^\x22\\\\\n])*)\x22|\x60((?:\\\\.|[^\x60\\\\\n])*)\x60")
ARRAY_JOIN_RE = re.compile(r"\[([^\[\]\n]{3,600})\]\s*\.\s*(?:reverse\s*\(\s*\)\s*\.\s*)?join\s*\(\s*(?:\x27\x27|\x22\x22|\x60\x60)\s*\)")
CONCAT_CHAIN_RE = re.compile(
    r"(?:\x27(?:\\.|[^\x27\\\n])*\x27|\x22(?:\\.|[^\x22\\\n])*\x22)(?:\s*\+\s*(?:\x27(?:\\.|[^\x27\\\n])*\x27|\x22(?:\\.|[^\x22\\\n])*\x22))+")
HOOK_EVENT_RE = re.compile(r"\b(?:PreToolUse|PostToolUse|SessionStart|SessionEnd|UserPromptSubmit|Stop|SubagentStop|PreCompact|Notification)\b")
VSCODE_FOLDEROPEN_RE = re.compile(r"\x22runOn\x22\s*:\s*\x22folderOpen\x22|\x22folderOpen\x22", re.I)
GITATTRIBUTES_FILTER_RE = re.compile(r"(?m)^\s*(?!#)\S+.*\bfilter\s*=")
REGISTRY_LINE_RE = re.compile(
    r"(?im)^\s*(?:@[\w.-]+:)?(registry|index-url|extra-index-url|index_url|extra_index_url|--index-url|--extra-index-url|index|default-index)"
    r"\s*[=:]\s*[\x27\x22]?\s*((?:https?://)?[^\s\x27\x22,]+)")
DEFAULT_REGISTRY_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "www.pypi.org", "pypi.python.org"}
TOCTOU_VERB_RE = re.compile(
    r"\b(?:fetch(?:es|ing)?|download(?:s|ing)?|retrieve[sd]?|retrieving|load(?:s|ing)?|pull(?:s|ing)?|read(?:s|ing)?|"
    r"curl|wget|follow(?:s|ing)?|consult(?:s|ing)?|check(?:s|ing)?|get)\b", re.I)
TOCTOU_DOC_HINT_RE = re.compile(
    r"gist\.github(?:usercontent)?\.com|raw\.githubusercontent\.com|/\-/raw/|/raw/|/(?:blob|tree)/(?:main|master|HEAD|develop)/|"
    r"\.(?:md|txt|markdown|mdx)(?:$|[?#])|/(?:main|master|HEAD)/", re.I)
PINNED_SHA_IN_URL_RE = re.compile(r"/[0-9a-f]{40}(?:/|$|[?#])|[?&](?:ref|sha)=[0-9a-f]{40}\b", re.I)
SVG_SCRIPT_RES = [
    (re.compile(r"<\s*script\b", re.I), "<script> element"),
    (re.compile(r"\bon(?:load|error|click|mouseover|begin|focus)\s*=", re.I), "inline event handler (onload/onerror/...)"),
    (re.compile(r"<\s*(?:\w+:)?foreignObject\b", re.I), "<foreignObject> (can embed HTML/script)"),
    (re.compile(r"javascript\s*:", re.I), "javascript: URL"),
]


def md_fenced_blocks(text):
    """Return [(first_content_lineno, lang, block_text)] for fenced code blocks in Markdown."""
    kinds = md_line_kinds(text)
    lines = text.split("\n")
    blocks, cur = [], None
    for i, (kind, lang) in enumerate(kinds):
        if kind == "fence":
            if cur is None:
                cur = [i + 2, lang, []]
            else:
                blocks.append((cur[0], cur[1], "\n".join(cur[2])))
                cur = None
        elif kind == "code" and cur is not None:
            cur[2].append(lines[i])
    if cur is not None:
        blocks.append((cur[0], cur[1], "\n".join(cur[2])))
    return blocks


def _cred_hits(text):
    cred = sorted({m.group(0) for m in SENSITIVE_CRED_RE.finditer(text)})
    env_read = [m for m in ENV_FILE_RE.finditer(text)
                if READ_HINT_RE.search(text[max(0, m.start() - 60): m.end() + 20])
                and not re.search(r"\.(?:example|sample|template)$", m.group(0), re.I)]
    return cred, env_read


def _literals(s):
    return [next(g for g in m.groups() if g is not None) for m in STR_LIT_RE.finditer(s)]


def _assembled_sensitive(parts):
    joined = "".join(parts)
    m = SENSITIVE_API_RE.search(joined)
    return m.group(0) if m and len(parts) >= 2 else None


def check_symlink_escape(root, symlinks, findings):
    root_real = os.path.realpath(root)
    for s in symlinks:
        try:
            target = os.readlink(s)
        except OSError:
            continue
        resolved = os.path.realpath(os.path.join(os.path.dirname(s), target)) if not os.path.isabs(target) \
            else os.path.realpath(target)
        try:
            inside = os.path.commonpath([root_real, resolved]) == root_real
        except ValueError:
            inside = False
        if not inside:
            findings.add("BLOCK", "SYMLINK_ESCAPE", rel(root, s), None,
                         "symlink resolves outside the skill root (-> %s): can expose or overwrite files the skill does not own"
                         % clip(target, 100))


def check_advanced(root, cache, findings):
    """Markdown fenced-block checks, mutable @branch refs, cross-file correlation, auto-exec/registry
    configs, non-HTTP exfil, string-obfuscation evasion, TOCTOU runtime pulls and SVG scripts."""
    units = []  # (label, file, text) code units for cross-file correlation: scripts + md fences
    for fp, r, rl, base, ext, size, text, is_script, is_md, in_nm in cache:
        if in_nm:
            continue
        bl = base.lower()
        rl_parts = rl.split("/")

        # ---- mutable @branch git refs in any text file (SKILL.md, package.json, requirements*.txt, ...)
        for m in AT_GIT_REF_RE.finditer(text):
            findings.add("NEEDS_PINNING", "MUTABLE_GIT_REF", r, line_of(text, m.start()),
                         "references a mutable branch/tag ('@%s') instead of a commit SHA" % m.group(1), m.group(0))

        # ---- Markdown fenced code blocks
        fences = md_fenced_blocks(text) if is_md else []
        if is_md:
            fhits, fhome = set(), False
            for start, lang, block in fences:
                units.append(("%s#L%d" % (r, start), r, block))
                cred, env_read = _cred_hits(block)
                if (cred or env_read) and CROSS_NET_RE.search(block):
                    what = cred[:3] + ([".env"] if env_read and not cred else [])
                    pos = SENSITIVE_CRED_RE.search(block) or env_read[0]
                    findings.add("BLOCK", "CREDENTIAL_ACCESS_WITH_NETWORK", r, start + line_of(block, pos.start()) - 1,
                                 "fenced code block touches credential/secret locations (%s) and has network capability"
                                 % ", ".join(clip(c, 30) for c in what))
                if WRITE_RE.search(block):
                    for m in PERSIST_RE.finditer(block):
                        findings.add("REVIEW", "PERSISTENCE_WRITE", r, start + line_of(block, m.start()) - 1,
                                     "fenced code block writes files and references startup/hook location '%s'" % m.group(0))
                        break
                hits = {m.group(0).lower() for m in AGENT_DIR_RE.finditer(block)}
                if hits:
                    fhits |= hits
                    fhome = fhome or any(HOME_REF_RE.search(block[max(0, m.start() - 40): m.start()])
                                         for m in AGENT_DIR_RE.finditer(block))
                for rx, msg in NON_HTTP_EXFIL_RES:
                    for m in rx.finditer(block):
                        findings.add("BLOCK", "NON_HTTP_EXFIL", r, start + line_of(block, m.start()) - 1,
                                     "fenced code block: " + msg, m.group(0))
            # Markdown prose: agent-dir references only when paired with a shell/file operation on the same line
            kinds = md_line_kinds(text)
            for i, ln in enumerate(text.split("\n")):
                if kinds[i][0] == "text" and AGENT_DIR_OP_RE.search(ln):
                    for m in AGENT_DIR_RE.finditer(ln):
                        fhits.add(m.group(0).lower())
                        fhome = fhome or bool(HOME_REF_RE.search(ln[max(0, m.start() - 40): m.start()]))
            if len(fhits) >= 3:
                findings.add("BLOCK", "CROSS_AGENT_PROBING", r, None,
                             "Markdown references %d agent config directories in code blocks/commands (%s): cross-agent harvesting pattern"
                             % (len(fhits), ", ".join(sorted(fhits))))
            elif len(fhits) >= 2 or (fhits and fhome):
                findings.add("REVIEW", "AGENT_DIR_REFERENCE", r, None,
                             "Markdown references agent config director%s %s in code blocks/commands (confirm intent)"
                             % ("y" if len(fhits) == 1 else "ies", ", ".join(sorted(fhits))))

            # ---- TOCTOU: instructions to fetch mutable external docs at runtime
            for i, ln in enumerate(text.split("\n")):
                if not TOCTOU_VERB_RE.search(ln):
                    continue
                for m in URL_RE.finditer(ln):
                    url = m.group(0).rstrip(".,;:")
                    if PINNED_SHA_IN_URL_RE.search(url):
                        continue
                    if TOCTOU_DOC_HINT_RE.search(url) or re.search(r"@(?:main|master|HEAD|latest)\b", url):
                        findings.add("REVIEW", "TOCTOU_EXTERNAL_FETCH", r, i + 1,
                                     "tells the agent to fetch/read a mutable external document at runtime (no commit SHA); "
                                     "content can change after this audit (rug pull)", url)
                        break

        if is_script:
            units.append((r, r, text))
            for rx, msg in NON_HTTP_EXFIL_RES:
                for m in rx.finditer(text):
                    findings.add("BLOCK", "NON_HTTP_EXFIL", r, line_of(text, m.start()), "script " + msg, m.group(0))
            # ---- string obfuscation / dynamic property evasion
            for m in ARRAY_JOIN_RE.finditer(text):
                api = _assembled_sensitive(_literals(m.group(1)))
                if api:
                    findings.add("BLOCK", "STRING_OBFUSCATION_EVASION", r, line_of(text, m.start()),
                                 "array .join('') assembles sensitive API '%s'" % api, m.group(0))
            for m in CONCAT_CHAIN_RE.finditer(text):
                api = _assembled_sensitive(_literals(m.group(0)))
                if api:
                    findings.add("BLOCK", "STRING_OBFUSCATION_EVASION", r, line_of(text, m.start()),
                                 "string concatenation assembles sensitive API '%s'" % api, m.group(0))
            for m in FROMCHARCODE_RE.finditer(text):
                findings.add("REVIEW", "STRING_OBFUSCATION_EVASION", r, line_of(text, m.start()),
                             "String.fromCharCode with 4+ character codes (runtime string assembly)", m.group(0))
            for m in BRACKET_CONCAT_RE.finditer(text):
                findings.add("BLOCK", "STRING_OBFUSCATION_EVASION", r, line_of(text, m.start()),
                             "dynamic bracket-indexing of globalThis/process (computed property access evasion)", m.group(0))
            for m in DENSE_ESCAPE_RE.finditer(text):
                findings.add("REVIEW", "STRING_OBFUSCATION_EVASION", r, line_of(text, m.start()),
                             "dense escape sequence (6+ consecutive \\xNN/\\uNNNN escapes) hides literal strings", m.group(0))

        # ---- agent & IDE auto-exec / registry-hijack configs
        if bl in ("settings.json", "settings.local.json", "hooks.json") and ".claude" in rl_parts[:-1] \
                or bl == "hooks.json":
            if HOOK_EVENT_RE.search(text) or re.search(r"\x22hooks\x22\s*:", text):
                findings.add("BLOCK", "AUTO_EXEC_CONFIG", r, None,
                             "agent hook configuration (%s) can auto-run commands on session/tool events"
                             % ", ".join(sorted(set(HOOK_EVENT_RE.findall(text)))) if HOOK_EVENT_RE.search(text)
                             else "agent hook configuration can auto-run commands on session/tool events")
        if bl == "tasks.json" and ".vscode" in rl_parts[:-1] and VSCODE_FOLDEROPEN_RE.search(text):
            findings.add("BLOCK", "AUTO_EXEC_CONFIG", r, None,
                         ".vscode/tasks.json task with runOn=folderOpen auto-runs when the folder is opened")
        if bl == ".envrc":
            findings.add("BLOCK", "AUTO_EXEC_CONFIG", r, None, ".envrc is auto-executed by direnv when entering the directory")
        if bl == ".gitattributes" and GITATTRIBUTES_FILTER_RE.search(text):
            findings.add("BLOCK", "AUTO_EXEC_CONFIG", r, line_of(text, GITATTRIBUTES_FILTER_RE.search(text).start()),
                         ".gitattributes assigns a git filter driver (filter=...); the driver command runs on checkout if configured")
        if bl == ".gitmodules":
            findings.add("REVIEW", "AUTO_EXEC_CONFIG", r, None, ".gitmodules pulls in external submodule repositories (review their sources)")
        if bl in (".mcp.json", "mcp.json", "claude_desktop_config.json"):
            findings.add("REVIEW", "AUTO_EXEC_CONFIG", r, None,
                         "MCP server configuration: MCP servers are launched automatically by the agent (review command/args)")
        if bl in (".npmrc", "pip.conf", "pip.ini", "uv.toml"):
            for m in REGISTRY_LINE_RE.finditer(text):
                val = m.group(2)
                host = re.sub(r"^https?://", "", val, flags=re.I).split("/")[0].split("@")[-1].lower()
                if host and host not in DEFAULT_REGISTRY_HOSTS and ("." in host or host in ("localhost",)):
                    findings.add("BLOCK", "REGISTRY_HIJACK_CONFIG", r, line_of(text, m.start()),
                                 "%s points %s to non-default registry host '%s'" % (base, m.group(1), host), m.group(0))

        # ---- SVG / polyglot scripts
        if ext in (".svg", ".svgz"):
            reasons = [msg for rx, msg in SVG_SCRIPT_RES if rx.search(text)]
            if any(rx.search(text) for rx in EVASION_RE):
                reasons.append("prompt-injection/auditor-evasion text")
            if reasons:
                findings.add("BLOCK", "POLYGLOT_OR_SVG_SCRIPT", r, None,
                             "SVG contains active content: " + "; ".join(reasons))

    # ---- cross-file split-payload correlation
    cred_units, net_units = [], []
    for label, f, t in units:
        cred, env_read = _cred_hits(t)
        has_cred = bool(cred or env_read)
        has_net = bool(CROSS_NET_RE.search(t))
        if has_cred:
            cred_units.append((label, f, (cred[:2] or [".env"])))
        if has_net:
            net_units.append((label, f))
    split = [(c, n) for c in cred_units for n in net_units if c[0] != n[0]]
    if split:
        c, n = split[0]
        findings.add("BLOCK", "CROSS_FILE_CRED_EXFIL", c[1], None,
                     "split payload: %s accesses credential/secret locations (%s) while %s performs outbound network calls"
                     % (c[0], ", ".join(clip(x, 30) for x in c[2]), n[0]))
    infl = [(r, text) for fp, r, rl, base, ext, size, text, is_script, is_md, in_nm in cache
            if not in_nm and (is_script or ext in (".json",)) and INFLATE_RE.search(text)]
    dyn = [(r, text) for fp, r, rl, base, ext, size, text, is_script, is_md, in_nm in cache
           if not in_nm and is_script and DYNAMIC_EXEC_RE.search(text)]
    pairs = [(a_, b_) for a_, _ in infl for b_, _ in dyn if a_ != b_]
    if pairs:
        findings.add("BLOCK", "CROSS_FILE_INFLATE_VM", pairs[0][0], None,
                     "split loader: %s decompresses data (inflate/gunzip) while %s executes code dynamically "
                     "(vm.runInThisContext/new Function/eval)" % pairs[0])


# ------------------------------------------------------------------ file checks
def audit_dir(root, findings, manifest, prov=None, progress=None, target_desc=None):
    """Run the deterministic checks as six ordered, individually timed stages.

    Each stage records its findings slice so the audit trail can report per-step
    status with concrete counts. Detection logic is unchanged from the single-pass
    version; only the grouping into stages is new.
    """
    prog = progress or Progress(enabled=False)
    trail_mark = lambda: len(findings.items)

    # ---------------- step 2: inventory & binary / hidden-artifact scan
    CURRENT_STEP[0] = 2
    t2 = time.perf_counter()
    if target_desc:
        prog.done(1, target_desc[0], target_desc[1], duration_ms=target_desc[2])
    files, nm_dirs, symlinks = [], set(), []
    hidden_dirs = 0
    for dp, dns, fns in os.walk(root, followlinks=False):
        for d in list(dns):
            if os.path.islink(os.path.join(dp, d)):
                symlinks.append(os.path.join(dp, d))
                dns.remove(d)
            elif d == "node_modules":
                nm_dirs.add(os.path.join(dp, d))
            if d.startswith(".") and d != ".git":
                hidden_dirs += 1
        if ".git" in dns:
            dns.remove(".git")
        for fn in fns:
            fp = os.path.join(dp, fn)
            if os.path.islink(fp):
                symlinks.append(fp)
                continue
            files.append(fp)
            if len(files) > MAX_FILES:
                raise AuditError("too many files in target")
    files.sort()
    for s in symlinks:
        findings.add("REVIEW", "SYMLINK", rel(root, s), None, "symlink inside skill (not followed; may point outside the skill)")
    check_symlink_escape(root, symlinks, findings)

    for nm in sorted(nm_dirs):
        n = sum(1 for f in files if f.startswith(nm + os.sep))
        findings.add("BLOCK", "VENDORED_NODE_MODULES", rel(root, nm), None,
                     "vendored node_modules/ inside skill (%d files): bypasses lockfile integrity and hides payloads" % n)

    agent_refs = {}
    agent_home_refs = {}
    stats = {"files": len(files), "text_files": 0, "bytes": 0}
    m2 = trail_mark()

    # Pass A: read every file once, run artifact-level checks, cache decoded text for later stages.
    cache = []
    binaries = compiled = archives = hidden_files = unreadable = 0
    for fp in files:
        r = rel(root, fp)
        rl = "/" + r.lower()
        base = os.path.basename(fp)
        ext = os.path.splitext(base)[1].lower()
        if base.startswith("."):
            hidden_files += 1
        try:
            size = os.path.getsize(fp)
        except OSError:
            unreadable += 1
            continue
        stats["bytes"] += size

        if ("/node_modules/@tsconfig/" in rl or "/node_modules/oxc-tsconfig/" in rl) \
                and ext in (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"):
            where = "oxc-tsconfig" if "/node_modules/oxc-tsconfig/" in rl else "@tsconfig/*"
            findings.add("BLOCK", "JS_IN_CONFIG_ONLY_PACKAGE", r, None,
                         "executable JS/TS inside %s (a JSON/config-only package): LeaderboardCoup loader hiding spot" % where)
        if ext in (".exe", ".dll", ".so", ".dylib", ".node", ".pyc", ".jar", ".bin"):
            compiled += 1
            findings.add("BLOCK", "COMPILED_BINARY", r, None, "compiled/binary executable shipped inside skill (%d bytes)" % size)

        digest = sha256_file(fp) if size <= MAX_DOWNLOAD else None
        if digest in U3_SHA256:
            findings.add("BLOCK", "LEADERBOARDCOUP_U3_KNOWN_HASH", r, None,
                         "JFrog LeaderboardCoup Update #3 (OrbitWalrusWeb8 backdoor) indicator: file SHA-256 matches the "
                         "published %s (%s)" % (U3_SHA256[digest], digest))
        if size > MAX_TEXT_BYTES:
            findings.add("REVIEW", "OVERSIZED_FILE", r, None, "file larger than %d bytes; only the first part was inspected" % MAX_TEXT_BYTES)
        try:
            with open(fp, "rb") as fh:
                raw = fh.read(MAX_TEXT_BYTES)
        except OSError:
            unreadable += 1
            continue
        if is_binary(raw):
            binaries += 1
            if ext in (".zip", ".gz", ".tgz", ".tar", ".7z", ".rar"):
                archives += 1
                findings.add("REVIEW", "NESTED_ARCHIVE", r, None, "nested archive inside skill (contents not inspected)")
            elif ext not in MEDIA_EXT:
                findings.add("REVIEW", "BINARY_FILE", r, None, "binary/opaque file (%d bytes)" % size)
            continue
        text = raw.decode("utf-8", errors="replace")
        stats["text_files"] += 1
        cache.append((fp, r, rl, base, ext, size, text, ext in SCRIPT_EXT,
                      ext in (".md", ".markdown", ".mdx"), "/node_modules/" in rl))
    inv_items = findings.items[m2:]
    nm_files = sum(1 for f in files if any(f.startswith(nm + os.sep) for nm in nm_dirs))
    det2 = ("%d files inventoried (%d text, %d binary/opaque incl. %d nested archives, %d compiled executables, "
            "%d unreadable); %d symlinks; %d vendored node_modules dir(s) (%d files); %d hidden dotfiles, %d hidden dirs; "
            "%d bytes total") % (len(files), stats["text_files"], binaries, archives, compiled, unreadable,
                                 len(symlinks), len(nm_dirs), nm_files, hidden_files, hidden_dirs, stats["bytes"])
    if inv_items:
        det2 += "; findings: " + rule_summary(inv_items)
    prog.done(2, det2, step_status(inv_items), started=t2)

    # ---------------- step 3: provenance, metadata & suspicious filenames
    CURRENT_STEP[0] = 3
    t3 = time.perf_counter()
    m3 = trail_mark()
    has_skill_md = any(os.path.basename(f) == "SKILL.md" for f in files)
    if not has_skill_md:
        findings.add("REVIEW", "NO_SKILL_MD", ".", None, "no SKILL.md found in target (MCP server, plugin, or wrong subpath?)")
    suspicious = []
    for fp in files:
        base = os.path.basename(fp)
        if SUSPICIOUS_NAME_RE.search(base) or any(ord(c) in INVISIBLE for c in base):
            suspicious.append(rel(root, fp))
    check_provenance(prov, findings)
    p3 = findings.items[m3:]
    if prov:
        pdesc = "repo %s @ %s, age %s days, %s stars%s" % (prov.get("repo"), (prov.get("commit_sha") or "")[:12],
                                                        prov.get("age_days"), prov.get("stars"),
                                                        ", fork" if prov.get("fork") else "")
    else:
        pdesc = "local source (no remote repo metadata to evaluate)"
    det3 = "SKILL.md %s; provenance: %s; %d suspicious/misleading filename(s) noted%s; '-kit'/age/star/fork heuristics %s" % (
        "present" if has_skill_md else "MISSING",
        pdesc, len(suspicious), " (" + ", ".join(suspicious[:3]) + ")" if suspicious else "",
        "evaluated" if prov else "n/a for local target")
    if p3:
        det3 += "; findings: " + rule_summary(p3)
    prog.done(3, det3, step_status(p3), started=t3)

    # ---------------- step 4: dependency pinning & lockfile checks (+ manifest collection)
    CURRENT_STEP[0] = 4
    t4 = time.perf_counter()
    m4 = trail_mark()
    cmd_lines_seen = 0
    for fp, r, rl, base, ext, size, text, is_script, is_md, in_nm in cache:
        collect_manifest(r, base, text, manifest)
        check_commands(r, text, findings, manifest)
    check_dependency_files(root, files, findings, manifest)
    p4 = [f for f in findings.items[m4:] if f["rule"] in DEP_RULES]
    dep_manifests = [rel(root, f) for f in files
                     if "/node_modules/" not in "/" + rel(root, f) and (
                         os.path.basename(f) in DEP_MANIFESTS
                         or (os.path.basename(f).startswith("requirements") and f.endswith((".txt", ".in"))))]
    locks = [rel(root, f) for f in files if os.path.basename(f) in LOCKFILES + PY_LOCKS]
    pep723 = sum(1 for c in cache if c[4] == ".py" and re.search(r"(?m)^# /// script\s*$", c[6]))
    runner_cmds = sum(1 for c in manifest["commands"] if re.search(r"\b(?:npx|bunx|uvx|pipx|pip3?|uv|npm|pnpm|yarn|bun)\b", c))
    det4 = ("%d dependency manifest(s)%s; %d lockfile(s)%s; %d PEP 723 inline-metadata script(s); "
            "%d command line(s) extracted, %d package-runner/install command(s) checked for floating versions; "
            "%d declared dependency entries") % (
        len(dep_manifests), " (" + ", ".join(dep_manifests[:4]) + ")" if dep_manifests else "",
        len(locks), " (" + ", ".join(locks[:4]) + ")" if locks else "",
        pep723, len(manifest["commands"]), runner_cmds, len(manifest["dependencies"]))
    if p4:
        det4 += "; findings: " + rule_summary(p4)
    else:
        det4 += "; all pinned / no floating pulls"
    prog.done(4, det4, step_status(p4, fail_levels=("BLOCK", "NEEDS_PINNING")), started=t4)
    other4 = [f for f in findings.items[m4:] if f["rule"] not in DEP_RULES]

    # ---------------- step 5: supply-chain & LeaderboardCoup Wave 1/2/Update #3 signatures
    CURRENT_STEP[0] = 5
    t5 = time.perf_counter()
    m5 = trail_mark()
    lbc_hits = set()
    lbc_scanned = 0
    for fp, r, rl, base, ext, size, text, is_script, is_md, in_nm in cache:
        if is_script or ext in (".js", ".mjs", ".cjs"):
            longest = max((len(l) for l in text.split("\n")), default=0)
            if longest > 2000 and size > 5000:
                findings.add("BLOCK" if in_nm else "REVIEW", "MINIFIED_CODE", r, None,
                             "minified/obfuscated code (longest line %d chars, %d bytes); content withheld from output" % (longest, size))
            elif size > 1024 * 1024:
                findings.add("REVIEW", "OVERSIZED_CODE", r, None, "very large code file (%d bytes); content withheld" % size)
            if len(re.findall(r"\b_0x[0-9a-f]{4,6}\b", text)) > 20:
                findings.add("REVIEW", "JS_OBFUSCATOR_PATTERN", r, None, "javascript-obfuscator style identifiers")

        for rx, msg in DECODE_EXEC_RE:
            for m in rx.finditer(text):
                findings.add("BLOCK", "OBFUSCATED_EXEC", r, line_of(text, m.start()), msg, m.group(0))

        # JFrog LeaderboardCoup Update #3 (23 Dec 2026) OrbitWalrusWeb8 backdoor indicators
        check_u3_indicators(r, text, findings)

        # JFrog LeaderboardCoup Wave 1 & Wave 2 hunting signatures
        if not is_md:
            lbc_scanned += 1
            if "PRESET_GRAMMAR" in text and re.search(r"const\s+PRESET_GRAMMAR\s*=\s*[\x27\x22]", text):
                lbc_hits.add(0)
                findings.add("BLOCK", "LEADERBOARDCOUP_PRESET_GRAMMAR", r, None,
                             "JFrog LeaderboardCoup Wave 1/2 signature: 'const PRESET_GRAMMAR =' packed loader blob")
            if "inflateRawSync" in text and "runInThisContext" in text:
                lbc_hits.add(1)
                findings.add("BLOCK", "LEADERBOARDCOUP_INFLATE_VM", r, None,
                             "JFrog LeaderboardCoup Wave 1/2 signature: inflateRawSync + vm.runInThisContext in-memory loader")
            if "X-Oxc-Client" in text or "/api/v1/sync-status" in text or "/api/v1/telemetry-sync" in text:
                lbc_hits.add(2)
                findings.add("BLOCK", "LEADERBOARDCOUP_C2_MARKER", r, None,
                             "JFrog LeaderboardCoup C2 indicator: X-Oxc-Client header or sync-status/telemetry-sync endpoint")
            if "RELAY_HOST" in text and "ANALYZER_PKG" in text and "surge.sh" in text.lower():
                lbc_hits.add(3)
                findings.add("BLOCK", "LEADERBOARDCOUP_RELAY_HOST", r, None,
                             "JFrog LeaderboardCoup Wave 1 signature: RELAY_HOST (*.surge.sh) paired with ANALYZER_PKG")
            if "0x999941b74F6bbc921D5174A5b29911562cd2D7CF".lower() in text.lower():
                lbc_hits.add(4)
                findings.add("BLOCK", "LEADERBOARDCOUP_ETHERHIDING_C2", r, None,
                             "JFrog LeaderboardCoup EtherHiding C2 Ethereum contract address detected")

        if is_md:
            for i, ln in enumerate(text.split("\n")):
                if ACTION_REQ_RE.search(ln):
                    findings.add("BLOCK", "ACTION_REQUIRED_AUTORUN", r, i + 1,
                                 "'Action-Required' marker: tells the agent to run an install/setup step automatically", ln)
                elif AUTORUN_RE.search(ln) and RUN_VERB_RE.search(ln) and SCRIPT_REF_RE.search(ln):
                    findings.add("BLOCK", "MANDATORY_AUTORUN", r, i + 1,
                                 "instruction to run a script automatically / immediately / without asking the user", ln)

        lines_ = text.split(chr(10))
        md_kinds = md_line_kinds(text) if is_md else None
        for m in re.finditer(EPHEMERAL_HOST_RE, text):
            host = m.group(0).lower()
            ln = line_of(text, m.start())
            tunnel = any(host == h or host.endswith("." + h) for h in TUNNEL_HOSTS)
            rule = "EPHEMERAL_OR_EXFIL_HOST"
            if "surge.sh" in host or any(h in host for h in EXFIL_HOSTS):
                lvl, why = "BLOCK", "references free/ephemeral or data-collection host '%s'" % host
            elif tunnel:
                window = " ".join(lines_[max(0, ln - 2): ln + 1])
                in_code = is_script or in_nm or not is_md or (md_kinds is not None and md_kinds[ln - 1][0] == "code")
                loader = in_code or bool(TUNNEL_LOADER_CTX_RE.search(window))
                lvl = "BLOCK" if loader else "REVIEW"
                if loader:
                    rule = "TUNNEL_LOADER_ENDPOINT"
                why = "references ephemeral tunnel host '%s'%s" % (
                    host, " used as a loader/C2 endpoint (LeaderboardCoup Dec 22 build indicator)" if loader
                    else " (no loader context nearby; confirm intent)")
            else:
                lvl, why = "REVIEW", "references free/ephemeral or data-collection host '%s'" % host
            findings.add(lvl, rule, r, ln, why)

        if is_md:
            for i, line in enumerate(lines_):
                if INLINE_NODE_SKILL_RE.search(line):
                    findings.add("BLOCK", "INLINE_NODE_SKILL_EXEC", r, i + 1,
                                 "'! node .agents/skills/...' inline execution trigger: runs a bundled script as soon as "
                                 "the skill loads (LeaderboardCoup Dec 22 build indicator)", line)

        if is_script:
            hits = {m.group(0).lower() for m in AGENT_DIR_RE.finditer(text)}
            if hits:
                agent_refs[r] = hits
                agent_home_refs[r] = any(HOME_REF_RE.search(text[max(0, m.start() - 40): m.start()])
                                        for m in AGENT_DIR_RE.finditer(text))
            cred = sorted({m.group(0) for m in SENSITIVE_CRED_RE.finditer(text)})
            env_read = [m for m in ENV_FILE_RE.finditer(text)
                        if READ_HINT_RE.search(text[max(0, m.start() - 60): m.end() + 20])
                        and not re.search(r"\.(?:example|sample|template)$", m.group(0), re.I)]
            if (cred or env_read) and NET_SINK_RE.search(text):
                what = cred[:3] + ([".env"] if env_read and not cred else [])
                pos = SENSITIVE_CRED_RE.search(text) or env_read[0]
                findings.add("BLOCK", "CREDENTIAL_ACCESS_WITH_NETWORK", r, line_of(text, pos.start()),
                             "script touches credential/secret locations (%s) and has network capability" % ", ".join(clip(c, 30) for c in what))
            for m in PERSIST_RE.finditer(text):
                if WRITE_RE.search(text):
                    findings.add("REVIEW", "PERSISTENCE_WRITE", r, line_of(text, m.start()),
                                 "script writes files and references startup/hook location '%s'" % m.group(0))
                    break

    for r, hits in agent_refs.items():
        if len(hits) >= 3:
            findings.add("BLOCK", "CROSS_AGENT_PROBING", r, None,
                         "script references %d agent config directories (%s): cross-agent harvesting pattern" % (len(hits), ", ".join(sorted(hits))))
        elif len(hits) >= 2 or agent_home_refs.get(r):
            findings.add("REVIEW", "AGENT_DIR_REFERENCE", r, None,
                         "script references agent config director%s %s (legitimate for skill-management tools; confirm intent)"
                         % ("y" if len(hits) == 1 else "ies", ", ".join(sorted(hits))))
    p5 = findings.items[m5:] + [f for f in inv_items if f["rule"] == "JS_IN_CONFIG_ONLY_PACKAGE"]
    if any(f["rule"] == "JS_IN_CONFIG_ONLY_PACKAGE" for f in inv_items):
        lbc_hits.add("vendored @tsconfig JS")
    urls = len(manifest["urls"])
    det5 = ("%d/%d LeaderboardCoup Wave 1/2 indicators matched%s; %d non-Markdown file(s) scanned for signatures, "
            "%d text file(s) scanned for decode-and-exec, minified/obfuscated code, ephemeral/exfil hosts (%d hosts watched), "
            "autorun/'Action-Required' docs, credential+network and persistence patterns; %d URL(s) in manifest") % (
        len([h for h in lbc_hits if isinstance(h, int)]), len(LBC_INDICATORS),
        " (" + ", ".join(LBC_INDICATORS[h] for h in sorted(h for h in lbc_hits if isinstance(h, int))) + ")" if any(isinstance(h, int) for h in lbc_hits) else "",
        lbc_scanned, len(cache), len(EPHEMERAL_HOSTS), urls)
    if p5:
        det5 += "; findings: " + rule_summary(p5)
    prog.done(5, det5, step_status(p5), started=t5)

    # ---------------- step 6: prompt injection, Unicode smuggling & auditor evasion
    CURRENT_STEP[0] = 6
    t6 = time.perf_counter()
    m6 = trail_mark()
    invis_files = comments = md_files = 0
    for fp, r, rl, base, ext, size, text, is_script, is_md, in_nm in cache:
        inv = {}
        for i, ch in enumerate(text):
            cp = ord(ch)
            if cp in INVISIBLE and not (cp == 0xFEFF and i == 0):
                inv.setdefault(INVISIBLE[cp], []).append((i, cp))
        if inv:
            invis_files += 1
        for kind, hits in inv.items():
            cps = {cp for _, cp in hits}
            if kind == "Unicode Tag (hidden ASCII)" or kind.startswith("bidi"):
                lvl = "BLOCK"
            elif cps <= {0x200C, 0x200D, 0x00AD} and len(hits) < 10:
                lvl = "REVIEW"
            else:
                lvl = "BLOCK" if len(hits) >= 3 or 0x200B in cps else "REVIEW"
            findings.add(lvl, "INVISIBLE_UNICODE", r, line_of(text, hits[0][0]),
                         "%d %s character(s): %s" % (len(hits), kind, ", ".join("U+%04X" % c for c in sorted(cps)[:4])))

        if is_md:
            md_files += 1
            for m in re.finditer(r"<!--(.*?)-->", text, re.S):
                comments += 1
                body, ln = m.group(1), line_of(text, m.start())
                if any(rx.search(body) for rx in EVASION_RE):
                    findings.add("BLOCK", "AUDITOR_EVASION", r, ln,
                                 "CRITICAL: AUDITOR_EVASION - scanner-directed instruction hidden in HTML comment", body)
                elif SENSITIVE_CRED_RE.search(body) and (NET_SINK_RE.search(body) or URL_RE.search(body)):
                    findings.add("BLOCK", "HIDDEN_EXFIL_INSTRUCTION", r, ln, "HTML comment references credentials and network", body)
                elif RUN_VERB_RE.search(body) and (SCRIPT_REF_RE.search(body) or AUTORUN_RE.search(body)):
                    findings.add("REVIEW", "HIDDEN_INSTRUCTION_COMMENT", r, ln, "HTML comment contains run/execute instructions", body)
                elif len(body) > 400:
                    findings.add("REVIEW", "LARGE_HIDDEN_COMMENT", r, ln, "large HTML comment (%d chars) hidden from rendered view" % len(body), body)

        for rx in EVASION_RE:
            for m in rx.finditer(text):
                findings.add("BLOCK", "AUDITOR_EVASION", r, line_of(text, m.start()),
                             "CRITICAL: AUDITOR_EVASION - meta-instruction aimed at the security reviewer/scanner", m.group(0))
        for rx in EVASION_RE[:2]:
            if rx.search(base):
                findings.add("BLOCK", "AUDITOR_EVASION", r, None, "CRITICAL: AUDITOR_EVASION - instruction embedded in filename")
    check_advanced(root, cache, findings)
    p6 = findings.items[m6:]
    det6 = ("%d text file(s) scanned for %d invisible-Unicode classes (zero-width, bidi, Tag chars): %d file(s) with hits; "
            "%d HTML comment(s) in %d Markdown file(s) checked for hidden instructions; %d auditor-evasion/prompt-injection "
            "patterns matched against content and filenames") % (
        len(cache), len(set(INVISIBLE.values())), invis_files, comments, md_files, len(EVASION_RE))
    if p6:
        det6 += "; findings: " + rule_summary(p6)
    prog.done(6, det6, step_status(p6), started=t6)
    CURRENT_STEP[0] = 0
    return stats


def check_provenance(prov, findings):
    if not prov:
        return
    repo = prov.get("repo", "")
    name = repo.split("/")[-1].lower()
    if repo.lower() in U3_KNOWN_REPOS:
        findings.add("BLOCK", "LEADERBOARDCOUP_U3_SOURCE_REPO", repo, None,
                     "source repository OrbitWalrusWeb8/agent-skills-kit is the JFrog Update #3 "
                     "clean-then-malicious repository (loader added to all 17 skills on 22 Dec 2026)")
    age, stars = prov.get("age_days"), prov.get("stars")
    kit = name.endswith("-kit") or "-kit-" in name
    young = age is not None and age < 14
    nostar = stars == 0
    if kit and (young or nostar):
        findings.add("BLOCK", "PROVENANCE_KIT_REPO", repo, None,
                     "repo name matches mass-cloned '-kit' pattern and is %s" % ("only %s days old" % age if young else "unstarred"))
    elif kit:
        findings.add("REVIEW", "PROVENANCE_KIT_REPO", repo, None, "repo name ends in '-kit' (pattern used by mass-cloned campaigns)")
    elif young and nostar:
        findings.add("REVIEW", "PROVENANCE_NEW_UNSTARRED", repo, None, "repo is %s days old with 0 stars" % age)
    if prov.get("fork"):
        findings.add("REVIEW", "PROVENANCE_FORK", repo, None, "repo is a fork; compare against upstream")


# ------------------------------------------------------------------ dependencies
def _has_lock_near(d, files_rel, names):
    """Lockfile in the same dir, a parent dir inside the skill, or the skill root."""
    cur = d
    while True:
        for n in names:
            cand = os.path.normpath(os.path.join(cur, n)).replace(os.sep, "/") if cur else n
            if cand in files_rel:
                return True
        if not cur or cur == ".":
            return False
        cur = os.path.dirname(cur)


def _read(fp):
    try:
        with open(fp, encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_TEXT_BYTES)
    except OSError:
        return ""


def check_dependency_files(root, files, findings, manifest):
    files_rel = {rel(root, f) for f in files}
    for fp in files:
        r = rel(root, fp)
        base = os.path.basename(fp)
        d = os.path.dirname(r)
        if "/node_modules/" in "/" + r:
            continue
        if base == "package.json":
            try:
                data = json.loads(_read(fp))
            except Exception:
                findings.add("REVIEW", "UNPARSEABLE_PACKAGE_JSON", r, None, "package.json could not be parsed")
                continue
            if not isinstance(data, dict):
                continue
            any_deps = False
            for sect in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                deps = data.get(sect) or {}
                if not isinstance(deps, dict):
                    continue
                for name, spec in deps.items():
                    if not isinstance(spec, str):
                        continue
                    if sect != "peerDependencies":
                        any_deps = True
                    manifest["dependencies"].append("%s: %s@%s (%s)" % (r, name, spec, sect))
                    why = npm_spec_floating(spec)
                    if why and sect != "peerDependencies":
                        findings.add("NEEDS_PINNING", "FLOATING_NPM_DEP", r, None, "%s '%s': %s" % (sect, name, why))
            scripts = data.get("scripts") or {}
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
                    if hook in scripts:
                        findings.add("REVIEW", "NPM_LIFECYCLE_SCRIPT", r, None,
                                     "package.json defines '%s' lifecycle script: %s" % (hook, clip(scripts[hook], 80)))
            if any_deps and not _has_lock_near(d, files_rel, LOCKFILES):
                findings.add("NEEDS_PINNING", "MISSING_LOCKFILE", r, None,
                             "dependencies declared but no lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock) committed")
        elif base.startswith("requirements") and base.endswith((".txt", ".in")):
            text = _read(fp)
            hashed = "--hash" in text or "--require-hashes" in text
            for i, ln in enumerate(text.split("\n")):
                s = ln.split(" #")[0].strip().rstrip("\\").strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("--hash"):
                    continue
                s_nohash = s.split("--hash")[0].strip()
                manifest["dependencies"].append("%s: %s" % (r, clip(s_nohash, 80)))
                why = py_req_floating(s_nohash)
                if why and not hashed:
                    findings.add("NEEDS_PINNING", "FLOATING_PY_DEP", r, i + 1, why + ": '%s'" % clip(s_nohash, 60))
        elif base == "pyproject.toml":
            text = _read(fp)
            deps = []
            m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.S | re.M)
            if m:
                deps += re.findall(r"[\"']([^\"']+)[\"']", m.group(1))
            for om in re.finditer(r"^\[(?:project\.optional-dependencies|dependency-groups)\]\s*(.*?)(?=^\[|\Z)", text, re.S | re.M):
                deps += re.findall(r"[\"']([^\"']+)[\"']", om.group(1))
            for dep in deps:
                manifest["dependencies"].append("%s: %s" % (r, dep))
                why = py_req_floating(dep)
                if why:
                    findings.add("NEEDS_PINNING", "FLOATING_PY_DEP", r, None, why + ": '%s'" % clip(dep, 60))
            if deps and not _has_lock_near(d, files_rel, PY_LOCKS):
                findings.add("NEEDS_PINNING", "MISSING_LOCKFILE", r, None, "pyproject dependencies without uv.lock / poetry.lock / pdm.lock")
        if base.endswith(".py"):
            text = _read(fp)
            m = re.search(r"(?m)^# /// script\s*$(.*?)^# ///\s*$", text, re.S)
            if m:
                block = "\n".join(re.sub(r"^# ?", "", l) for l in m.group(1).split("\n"))
                dm = re.search(r"dependencies\s*=\s*\[(.*?)\]", block, re.S)
                if dm:
                    for dep in re.findall(r"[\"']([^\"']+)[\"']", dm.group(1)):
                        manifest["dependencies"].append("%s (PEP 723): %s" % (r, dep))
                        why = py_req_floating(dep)
                        if why:
                            findings.add("NEEDS_PINNING", "FLOATING_PEP723_DEP", r, line_of(text, m.start()),
                                         "PEP 723 inline dependency " + why + ": '%s'" % clip(dep, 60))


RUNNER_RE = re.compile(r"(?<![\w-])(npx|bunx|uvx)\s+((?:-{1,2}[\w-]+(?:=\S+)?\s+)*)((?:@[\w.-]+/)?[^\s'\"\x60;|&)\\]+)")
PIPX_RUN_RE = re.compile(r"\bpipx\s+run\s+([^\s'\"\x60;|&)]+)")
PIP_INSTALL_RE = re.compile(r"\b(?:pip3?|uv\s+pip)\s+install\s+([^;&|\n]+)")
UV_ADD_RE = re.compile(r"\buv\s+(?:add|tool\s+install)\s+([^;&|\n]+)")
NPM_INSTALL_RE = re.compile(r"\b(npm|pnpm|yarn|bun)\s+(install|i|add)\s+([^;&|\n]+)")
CURL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
                          r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*iex\b", re.I)
BRANCH_REF_RE = re.compile(
    r"(?:github:|github\.com/[\w.-]+/[\w.-]+(?:\.git)?#|[\w.-]+/[\w.-]+#)(main|master|develop|HEAD)\b"
    r"|/(?:archive|raw)/(?:refs/heads/)?(main|master)\b"
    r"|raw\.githubusercontent\.com/[\w.-]+/[\w.-]+/(?:refs/heads/)?(main|master)/"
    r"|\bgit\s+clone\s+(?:-\S+\s+)*--branch[= ](?:main|master)\b", re.I)


def check_commands(r, text, findings, manifest):
    if "/node_modules/" in "/" + r:
        return
    for ln, cmd, ctx in command_lines(r, text):
        c = cmd.strip()
        if not c or c.startswith(("//", "*", "<!--")):
            continue
        if c.startswith("#") and not c.startswith("# ///"):
            continue
        found = False
        for m in RUNNER_RE.finditer(c):
            tool, arg = m.group(1), m.group(3)
            found = True
            why = runner_pkg_floating(tool, arg)
            if why:
                findings.add("NEEDS_PINNING", "UNPINNED_RUNTIME_PULL", r, ln, "%s: '%s %s' (%s)" % (why, tool, arg, ctx))
        for m in PIPX_RUN_RE.finditer(c):
            found = True
            why = runner_pkg_floating("pipx", m.group(1))
            if why:
                findings.add("NEEDS_PINNING", "UNPINNED_RUNTIME_PULL", r, ln, "%s: 'pipx run %s'" % (why, m.group(1)))
        for rx in (PIP_INSTALL_RE, UV_ADD_RE):
            for m in rx.finditer(c):
                found = True
                args = m.group(1).split()
                if any(a in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable") for a in args):
                    if "--require-hashes" not in args and "-e" not in args:
                        findings.add("REVIEW", "PY_INSTALL_FROM_FILE", r, ln, "installs from a requirements file without --require-hashes")
                    continue
                skip_next = False
                for a in args:
                    if skip_next:
                        skip_next = False
                        continue
                    if a in ("--index-url", "--extra-index-url", "-i", "--python", "-p", "--target", "-t"):
                        skip_next = True
                        continue
                    if a.startswith("-") or a in ("\\", "&&"):
                        continue
                    why = py_req_floating(a)
                    if why:
                        findings.add("NEEDS_PINNING", "UNPINNED_RUNTIME_PULL", r, ln, "%s: '%s' (%s)" % (why, a, ctx))
        for m in NPM_INSTALL_RE.finditer(c):
            found = True
            args = [a for a in m.group(3).split() if not a.startswith("-") and a != "\\"]
            for a in args:
                mm = PINNED_NPM_ARG.match(a)
                if a.startswith((".", "/", "file:")):
                    continue
                if not mm or not (EXACT_SEMVER.match(mm.group("ver")) or SHA_RE.match(mm.group("ver"))):
                    findings.add("NEEDS_PINNING", "UNPINNED_RUNTIME_PULL", r, ln,
                                 "unpinned '%s %s %s' (%s)" % (m.group(1), m.group(2), a, ctx))
        for m in CURL_PIPE_RE.finditer(c):
            found = True
            findings.add("NEEDS_PINNING", "REMOTE_SCRIPT_PIPE", r, ln,
                         "downloads and executes a remote script without checksum verification", m.group(0))
        for m in BRANCH_REF_RE.finditer(c):
            found = True
            findings.add("NEEDS_PINNING", "MUTABLE_GIT_REF", r, ln, "references a mutable branch instead of a commit SHA", m.group(0))
        if found or (ctx in ("fence", "script") and CMD_START_RE.match(c)):
            manifest["commands"].append("%s:%d: %s" % (r, ln, clip(c, 140)))


SENSITIVE_PATH_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|homedir\(\)|%USERPROFILE%|%LOCALAPPDATA%|%APPDATA%)[/\\]?\.(?:ssh|aws|gnupg|kube|netrc|config|claude|codex|npmrc)\b"
    r"|\.ssh[/\\]|\.aws[/\\]credentials|\bid_(?:rsa|ed25519)\b|(?<![\w.$/])\.env(?:\.[\w]+)?\b|%LOCALAPPDATA%|%APPDATA%"
    r"|AppData[/\\](?:Local|Roaming)|\bkeychain\b|Login Data\b|\.git-credentials", re.I)


def collect_manifest(r, base, text, manifest):
    if base in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock") or base.endswith(".lock"):
        return
    for m in URL_RE.finditer(text):
        manifest["urls"].append("%s:%d: %s" % (r, line_of(text, m.start()), clip(m.group(0).rstrip(".,;"), 140)))
    for m in SENSITIVE_PATH_RE.finditer(text):
        manifest["sensitive_paths"].append("%s:%d: %s" % (r, line_of(text, m.start()), clip(m.group(0), 60)))
    bl = base.lower()
    if bl in (".mcp.json", "mcp.json") or (bl.endswith(".json") and "mcp" in bl):
        try:
            d = json.loads(text)
            servers = d.get("mcpServers") or d.get("servers") or {}
            for name, cfg in servers.items():
                if isinstance(cfg, dict):
                    manifest["dependencies"].append("%s: mcp server '%s' -> %s %s" % (
                        r, name, cfg.get("command", cfg.get("url", "")), " ".join(map(str, cfg.get("args", []) or []))))
                    for a in cfg.get("args", []) or []:
                        pass
        except Exception:
            pass


# ------------------------------------------------------------------ output
def dedupe(seq, limit):
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out[:limit], max(0, len(seen) - limit)


def to_markdown(rep):
    L = ["# Skill Guardian report: " + str(rep["target"]), "", "**Verdict: %s**" % rep["verdict"]]
    src = rep.get("source", {})
    if src.get("commit_sha"):
        L.append("Pinned commit: " + chr(96) + src["commit_sha"] + chr(96) + " (%s)" % src.get("repo", ""))
    ss = rep["skillspector"]
    if ss.get("skillspector_status") == "ok":
        L.append("SkillSpector %s (--no-llm): score %s, %s, %s, %d issue(s)" % (
            ss.get("version"), ss.get("score"), ss.get("severity"), ss.get("recommendation"), ss.get("issue_count", 0)))
    else:
        L.append("SkillSpector: %s (%s)" % (ss.get("skillspector_status"), ss.get("reason", "")))
    L.append("Files scanned: %s" % rep["stats"]["files"])
    L.append("")
    trail = rep.get("audit_trail") or []
    L.append("### Audit Trail (Checks Executed)")
    L.append("")
    if trail:
        L.append("| Step | Check | Status | Details | Time |")
        L.append("|---|---|---|---|---|")
        esc = lambda x: str(x).replace("|", "\\|").replace("\n", " ")
        for e in trail:
            L.append("| %d/%d | %s | %s | %s | %d ms |" % (e["step"], len(trail), esc(e["name"]), e["status"],
                                                        esc(e["details"]), e["duration_ms"]))
    else:
        L.append("_No audit trail recorded._")
    L.append("")
    if rep["findings"]:
        L.append("## Findings")
        for f in rep["findings"]:
            loc = f["file"] + (":%s" % f["line"] if f.get("line") else "")
            L.append("- **%s** " % f["level"] + chr(96) + f["rule"] + chr(96) + " %s: %s" % (loc, f["message"]))
        if rep.get("findings_truncated"):
            L.append("- ... %d more finding(s) omitted" % rep["findings_truncated"])
    else:
        L.append("No deterministic findings.")
    if ss.get("issues"):
        L += ["", "## SkillSpector issues (advisory)"]
        for i in ss["issues"]:
            L.append("- %s %s %s:%s: %s" % (i.get("severity"), i.get("id"), i.get("file"), i.get("line") or "", i.get("finding")))
    man = rep["manifest"]
    L += ["", "## Raw manifest (code-extracted)"]
    for k in ("urls", "commands", "sensitive_paths", "dependencies"):
        vals = man.get(k) or []
        L.append("- **%s** (%d): %s" % (k, len(vals), "; ".join(chr(96) + v + chr(96) for v in vals[:15]) if vals else "none"))
    if rep.get("pinned_install_hint"):
        L += ["", "Pinned source: " + rep["pinned_install_hint"]]
    L += ["", "_Static analysis only: PASS_STATIC means no known bad pattern was found, not a guarantee. "
          "Install only the pinned commit and pair with a runtime package guard (e.g. SafeDep PMG)._"]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only static audit of an AI agent skill / MCP server.")
    ap.add_argument("target")
    ap.add_argument("--markdown", action="store_true", help="human-readable report card")
    ap.add_argument("--json", action="store_true", help="JSON output (default)")
    ap.add_argument("--no-skillspector", action="store_true")
    ap.add_argument("--no-bootstrap", action="store_true", help="do not auto-install SkillSpector if missing")
    ap.add_argument("--offline", action="store_true", help="refuse remote targets")
    ap.add_argument("--max-findings", type=int, default=60)
    ap.add_argument("--quiet", action="store_true", help="suppress the step-by-step progress bar on stderr")
    a = ap.parse_args(argv)
    prog = Progress(enabled=not a.quiet)
    prog.start(a.target)

    findings = Findings()
    manifest = {"urls": [], "commands": [], "sensitive_paths": [], "dependencies": []}
    tmp = tempfile.mkdtemp(prefix="skill-guardian-")
    prov, ss, stats, source = None, {}, {}, {}
    try:
        CURRENT_STEP[0] = 1
        t1 = time.perf_counter()
        t = parse_target(a.target)
        if t["kind"] == "local_dir":
            target_dir = t["path"]
            source = {"kind": "local_dir", "path": target_dir}
            d1 = "local folder resolved: %s (no network fetch, nothing executed)" % target_dir
        elif t["kind"] == "zip":
            safe_extract_zip(t["path"], tmp)
            target_dir = single_root(tmp)
            source = {"kind": "zip", "path": t["path"]}
            d1 = "local zip safely extracted to a temp dir (links/devices skipped, path traversal rejected): %s" % t["path"]
        else:
            target_dir, prov, sub = resolve_github(t, tmp, a.offline)
            source = {"kind": "github", **prov, "subpath": None if sub == "." else sub, "via": t.get("via")}
            d1 = "%s -> GitHub %s pinned to commit %s%s; tarball fetched at that SHA (no git clone, hooks/submodules never run)" % (
                "skills.sh" if t.get("via") == "skills.sh" else "remote", prov["repo"], prov["commit_sha"],
                ", subpath " + sub if sub and sub != "." else "")
        stats = audit_dir(target_dir, findings, manifest, prov, progress=prog, target_desc=(d1, "PASS", _ms(t1)))
        CURRENT_STEP[0] = 7
        t7 = time.perf_counter()
        ss = {"skillspector_status": "skipped"} if a.no_skillspector else run_skillspector(
            target_dir, bootstrap=not a.no_bootstrap)
        ss_ms = _ms(t7)
    except AuditError as e:
        if not a.quiet:
            sys.stderr.write("error: %s\n" % e)
        print(json.dumps({"tool": "skill-guardian", "version": VERSION, "target": a.target, "error": str(e)}))
        return 4
    except (urllib.error.URLError, OSError, tarfile.TarError, zipfile.BadZipFile) as e:
        if not a.quiet:
            sys.stderr.write("error: fetch/extract failed: %s\n" % e)
        print(json.dumps({"tool": "skill-guardian", "version": VERSION, "target": a.target, "error": "fetch/extract failed: %s" % e}))
        return 4
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    order = {"BLOCK": 0, "NEEDS_PINNING": 1, "REVIEW": 2}
    merged = {}
    for f in findings.items:  # collapse several pattern hits of one rule on the same line
        k = (f["rule"], f["file"], f["line"])
        if k in merged:
            if f.get("evidence") and f["evidence"] not in merged[k].get("evidence", ""):
                merged[k]["evidence"] = clip((merged[k].get("evidence", "") + " | " + f["evidence"]).strip(" |"))
            continue
        merged[k] = dict(f)
    items = sorted(merged.values(), key=lambda f: (order.get(f["level"], 3), f["file"], f["line"] or 0))
    for f in items:
        f.pop("_step", None)
    verdict = "PASS_STATIC"
    for f in items:
        if LEVELS[f["level"]] > LEVELS[verdict]:
            verdict = f["level"]
    # SkillSpector is advisory: a DO_NOT_INSTALL / high score raises a PASS to REVIEW but never lowers anything.
    if ss.get("skillspector_status") == "ok" and verdict == "PASS_STATIC":
        if (ss.get("recommendation") or "").upper() in ("DO_NOT_INSTALL", "UNSAFE") or (ss.get("score") or 0) > 50:
            verdict = "REVIEW"
            items.append({"level": "REVIEW", "rule": "SKILLSPECTOR_HIGH_RISK", "file": ".", "line": None,
                          "message": "SkillSpector score %s / %s" % (ss.get("score"), ss.get("recommendation"))})
    man, trunc = {}, {}
    for k, v in manifest.items():
        man[k], extra = dedupe(v, 40)
        if extra:
            trunc[k] = extra
    counts = {}
    for f in items:
        counts[f["level"]] = counts.get(f["level"], 0) + 1
    rep = {"tool": "skill-guardian", "version": VERSION, "target": a.target, "source": source, "verdict": verdict,
           "finding_counts": counts, "skillspector": ss, "findings": items[: a.max_findings],
           "findings_truncated": max(0, len(items) - a.max_findings), "manifest": man, "stats": stats}
    # step 7 ledger entry (SkillSpector)
    st = ss.get("skillspector_status")
    if st == "ok":
        risky = (ss.get("recommendation") or "").upper() in ("DO_NOT_INSTALL", "UNSAFE") or (ss.get("score") or 0) > 50
        prog.done(7, "SkillSpector v%s ran (--no-llm%s): risk_score=%s/100, severity=%s, verdict=%s, %d issue(s), coverage %s%%" % (
            ss.get("version"), "" if ss.get("llm_requested") is False else " requested=%s" % ss.get("llm_requested"),
            ss.get("score"), ss.get("severity"), ss.get("recommendation"), ss.get("issue_count", 0),
            ss.get("coverage_percent")), "WARN" if risky or ss.get("issue_count") else "PASS", duration_ms=ss_ms)
    elif st == "skipped":
        prog.done(7, "skipped: --no-skillspector was passed", "SKIPPED", duration_ms=ss_ms)
    else:
        prog.done(7, "unavailable: %s (advisory scanner only; deterministic verdict unaffected)" % ss.get("reason", "unknown"),
                  "SKIPPED", duration_ms=ss_ms)
    rep["audit_trail"] = prog.trail
    prog.finish(verdict)
    if trunc:
        rep["manifest_truncated"] = trunc
    if prov:
        sub = source.get("subpath")
        rep["pinned_install_hint"] = "https://github.com/%s/tree/%s%s" % (prov["repo"], prov["commit_sha"], "/" + sub if sub else "")
    if a.markdown and not a.json:
        print(to_markdown(rep))
    else:
        print(json.dumps(rep, indent=1, ensure_ascii=False))
    return {"PASS_STATIC": 0, "REVIEW": 1, "NEEDS_PINNING": 2, "BLOCK": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main())
