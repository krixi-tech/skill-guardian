<p align="left">
  <img src="./assets/logo.jpg" alt="Skill Guardian logo" width="64" height="64" />
</p>

# Skill Guardian

AI agent skills are code and instructions that run with an agent's permissions. In December 2026, attackers demonstrated that the fastest path onto a developer's machine is publishing a useful-looking skill and letting an agent install it. Skill Guardian provides a pre-install security gate and local compromise check so teams do not find out after execution.

Skill Guardian is a plugin for Cursor, Claude Code, Grok Bot, and any agent that loads Agent Skills. It vets skills and MCP servers **before** you install them, and it checks your machine if you think something already got in. It never executes the skill it is auditing.

## Motivation

In December 2026, [The Hacker News reported](https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html) that nearly 5,000 fake AI agent skills had flooded skill marketplaces. By JFrog's Update #2 on December 22, 2026, the count had passed 10,000+, spread across `surge.sh`, 488 GitHub `-kit` repos, and ephemeral tunnels (`trycloudflare.com`, `lhr.life`, `loca.lt`, `pinggy.net`). [JFrog's LeaderboardCoup write-up](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) showed how the `skills.sh` attack worked: skills dressed up as handy "kit" repos told the agent to auto-run `scripts/doctor.mjs`, hid a loader inside `node_modules/@tsconfig/strictest/index.js`, pulled second-stage code through a relay host and an EtherHiding smart-contract C2, and on Windows dropped an infostealer.

The newer builds moved the loader to `node_modules/oxc-tsconfig/`, used ephemeral tunnel hosts as relays, and added a `! node ".agents/skills/..."` line to `SKILL.md`, which Claude Code runs as soon as the skill loads. They also beacon from macOS and Linux, not only Windows, before wiping themselves to `status: ok`.

JFrog's Update #3 on December 23, 2026, described `OrbitWalrusWeb8/agent-skills-kit`, a repository that published 17 clean skills and added the loader to all of them about two hours later. This build is Windows-only and drops a backdoor rather than the earlier stealer. The backdoor installs itself as `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`, adds Defender exclusions for its folders, and talks to `moooooooooooops.cv`, `mops.to`, `intelij.cv` and `msicenterservice.com` over a plain WebSocket on port 406.

[@bobopig57's analysis](https://x.com/bobopig57/status/2135088341729378508) highlighted the core post-compromise blind spot: after executing, `doctor.mjs` overwrites itself with a harmless `console.log("status: ok")`. So the obvious response, "go look in your skills folder and see if anything looks bad", can come back clean on a machine that is already compromised. The payload is gone; the leftovers are in shell history, vendored `node_modules`, and Windows artifacts like `%LOCALAPPDATA%\Microsoft\Windows\ICM\dxgibudget.exe`.

Marketplace "Safe" badges didn't help either. A badge is a point-in-time label on a listing, not a check of the exact commit you are about to install, and it says nothing about floating dependencies that can change after the badge was granted. Post-hoc folder checks fail for the same reason the self-wipe works: by the time you look, the evidence has been rewritten.

The required defense is straightforward: inspect the exact bytes before anything executes, treat all skill content as untrusted data rather than instructions, and emit a verifiable ledger of every check that ran.

## What Skill Guardian Does

```mermaid
flowchart TB
    subgraph M1["Mode 1: Am I Hit? (Read-Only Local Triage)"]
        direction LR
        HOST["Developer Machine<br/>macOS · Linux · Windows"] --> TRIAGE["check_local_compromise.sh / .ps1<br/>Skill dirs · Shell/PS history · Post-wipe OS artifacts<br/>oxc-tsconfig / @tsconfig loaders · Tunnel hosts · '! node .agents/skills/' trigger<br/>Update #3: RuntimeBroker.exe drop · Mutex · HKCU EventSystem · Defender exclusions · C2 ports 406/408<br/>macOS · Linux · Windows post-wipe leftovers"]
        TRIAGE --> REC["OS-Specific Recovery<br/>Session revoke · Token rotation"]
    end

    subgraph M2["Mode 2: Vet Before I Install (Zero-Execution Pre-Install Gate)"]
        direction TB
        SRC["Untrusted Skill / MCP Server<br/>Local dir · Zip · GitHub · skills.sh"] --> FETCH["1. Commit-SHA Tarball Fetch<br/>Never executes scripts · Never fetches skill URLs"]
        FETCH --> STATIC["2–6. Deterministic Static & Provenance Audit<br/>Files · Metadata · Pinning · Wave 1/2 · Evasion · Configs<br/>Dec 22 checks: oxc-tsconfig JS · Tunnel loader endpoints · '! node .agents/skills/' hook<br/>Update #3 checks: OrbitWalrusWeb8 source · Backdoor C2 domains · RuntimeBroker.exe drop · Defender exclusions · Mutex · Registry key · Known SHA-256"]
        STATIC --> SPEC["7. NVIDIA SkillSpector (--no-llm)<br/>Static scan only · No skill text sent to an LLM"]
        SPEC --> FLOOR{"Deterministic Veto Floor<br/>BLOCK &gt; NEEDS_PINNING &gt; REVIEW &gt; PASS_STATIC"}
        FLOOR --> SEM["Stage 2: Semantic Review<br/>Living-off-the-agent checks · Can escalate, never downgrade"]
        SEM --> OUT["Report Card<br/>Verdict · 7-Step Audit Trail · Raw Manifest"]
    end
```

### Mode 1: "Am I Hit?"

Read-only local triage. It looks through the agent skill folders (`.agents`, `.claude`, `.cursor`, `.codex`, `.windsurf`, `.opencode`), shell and PowerShell history, and OS artifacts for signs of malicious skills, including the post-wipe case where the payload already erased itself. It flags executable files under `node_modules/@tsconfig/` and `node_modules/oxc-tsconfig/`, references to the tunnel hosts `trycloudflare.com`, `lhr.life`, `loca.lt` and `pinggy.net` in installed skills and in shell / PowerShell history, and the `! node ".agents/skills/..."` inline execution trigger in Markdown files. These checks run the same way on macOS, Linux and Windows. For JFrog's Update #3 it also flags references to `OrbitWalrusWeb8/agent-skills-kit` and the backdoor artifacts in installed skills and shell history, and files whose SHA-256 matches a published Update #3 hash. On Windows, and from WSL through `/mnt/c`, it checks for `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` and compares its SHA-256 with the published backdoor hash. The Windows script also checks the `Global\RuntimeBrokerAds` mutex, the `HKCU\Software\Microsoft\EventSystem` key, Defender exclusions for the backdoor folders, `RuntimeBroker.exe` running from outside `System32`, the scheduled-task names carried by the backdoor, and connections or DNS cache entries for the C2 domains and ports 406 and 408.

- macOS / Linux / WSL: `skills/skill-supply-chain-audit/scripts/check_local_compromise.sh`
- Windows: `skills/skill-supply-chain-audit/scripts/check_local_compromise.ps1`

Recovery advice is OS-specific. On Windows, or WSL with a mounted `C:` drive, a hit means treating browser sessions, cookies, wallets, and tokens as stolen: revoke sessions from a clean device, move wallets to new seeds, rotate tokens, and wipe/reinstall. On macOS or standalone Linux, remove the offending skills and rotate any tokens that were exposed if the scripts ran.

### Mode 2: "Vet Before I Install"

A zero-execution pre-install gate. `audit_skill.py` accepts a local folder, zip, GitHub URL (including `/tree/<ref>/<subpath>`), `skills.sh` URL, `owner/repo`, or a raw `npx skills add ...` string. Remote repos are fetched as commit-SHA-pinned archive tarballs only.

- **NVIDIA SkillSpector, `--no-llm`**: static scan only, no model calls, no skill content sent to an LLM by the scanner.
- **7-step live progress** on `stderr`, so you can see what is happening while it runs.
- **`Checks Executed` audit trail** in every report, including `PASS_STATIC`. No bare verdicts.
- **Deterministic veto floor**: severity order is `BLOCK` > `NEEDS_PINNING` > `REVIEW` > `PASS_STATIC`. The agent's Stage 2 semantic review can raise a verdict or add findings, never lower or remove a deterministic one.
- **Raw manifest**: URLs, shell commands, sensitive paths, and floating dependencies extracted from the code, shown verbatim.

Live progress looks like this (LeaderboardCoup simulation fixture):

```text
skill-guardian 0.1.0: auditing sim-leaderboardcoup-waves (7 steps; progress on stderr, report on stdout)
[1/7] [==------------] Target & provenance resolution (local/GitHub/skills.sh, commit SHA) -> PASS (0 ms)
[2/7] [====----------] File inventory & binary/hidden-artifact scan -> FAIL (0 ms)
[3/7] [======--------] Provenance, metadata & suspicious-filename checks -> PASS (0 ms)
[4/7] [========------] Dependency pinning & lockfile checks (package.json, PEP 723, npx/uvx) -> PASS (1 ms)
[5/7] [==========----] Supply-chain & LeaderboardCoup Wave 1/2 signature scan -> FAIL (1 ms)
[6/7] [============--] Prompt-injection, Unicode smuggling & auditor-evasion scan -> PASS (1 ms)
[7/7] [==============] NVIDIA SkillSpector static scan (--no-llm) -> WARN (1713 ms)
done: verdict=BLOCK, 7/7 steps recorded, total 1717 ms
```

And a clean skill still shows its work. Audit trail from a real `PASS_STATIC` run:

| Step | Check | Status | Details | Time |
|---|---|---|---|---|
| 1/7 | Target & provenance resolution | PASS | local folder resolved (no network fetch, nothing executed) | 0 ms |
| 2/7 | File inventory & binary/hidden-artifact scan | PASS | 4 files inventoried (4 text, 0 binaries/archives, 0 symlinks, 0 vendored `node_modules`) | 0 ms |
| 3/7 | Provenance, metadata & suspicious-filename checks | PASS | `SKILL.md` present; local source; 0 suspicious filenames | 0 ms |
| 4/7 | Dependency pinning & lockfile checks | PASS | 0 manifests, 0 lockfiles, 0 PEP 723 scripts, 0 floating pulls | 1 ms |
| 5/7 | Supply-chain & LeaderboardCoup Wave 1/2 signature scan | PASS | 0/5 Wave 1/2 indicators matched; 12 exfil hosts watched; 0 URLs in manifest | 2 ms |
| 6/7 | Prompt-injection, Unicode smuggling & auditor-evasion scan | PASS | 4 text files scanned across 4 invisible-Unicode classes & 11 evasion patterns; 0 hits | 2 ms |
| 7/7 | NVIDIA SkillSpector static scan | PASS | SkillSpector v2.14.0 (`--no-llm`): risk_score=0/100, verdict=SAFE, coverage 100.0% | 3238 ms |

## How to Install

Clone once if you want the scripts locally:

```bash
git clone https://github.com/krixi-tech/skill-guardian.git
```

### 1. Cursor plugin

Install locally into Cursor's plugin directory and reload the window:

```bash
mkdir -p ~/.cursor/plugins/local
git clone https://github.com/krixi-tech/skill-guardian.git ~/.cursor/plugins/local/skill-guardian
```

Cursor reads [`.cursor-plugin/plugin.json`](./.cursor-plugin/plugin.json), which registers `skills/` and `agents/`. (Once listed in a Cursor marketplace, you can also install via `/add-plugin skill-guardian`.)

### 2. Claude Code plugin

One-step install:

```bash
/plugin install skill-guardian --marketplace krixi-tech/skill-guardian
```

Or add the marketplace first and install:

```bash
/plugin marketplace add krixi-tech/skill-guardian
/plugin install skill-guardian@skill-guardian
```

Claude Code reads [`.claude-plugin/marketplace.json`](./.claude-plugin/marketplace.json) and [`.claude-plugin/plugin.json`](./.claude-plugin/plugin.json).

### 3. Agent Plugin and Agent Skill

The repo root is an Agent Plugin described by [`plugin.json`](./plugin.json) (Agent Plugins schema 1.0.0), so any client that supports the Agent Plugin format can load it directly from `https://github.com/krixi-tech/skill-guardian`.

If your agent loads Agent Skills from disk, create the directory first and copy the skill folder:

```bash
mkdir -p ~/.agents/skills && cp -r skill-guardian/skills/skill-supply-chain-audit ~/.agents/skills/
```

Use your agent's skills directory if different (for example `mkdir -p ~/.claude/skills && cp -r ...` or `mkdir -p ~/.cursor/skills && cp -r ...`).

### 4. Grok Bot

In Grok Bot chat, ask your bot:

> Clone `https://github.com/krixi-tech/skill-guardian.git` and save `skills/skill-supply-chain-audit` (including its `scripts/` files) as a skill.

To run it as a dedicated **Skill Guardian** bot persona, create a new Grok Bot and paste [`agents/skill-guardian.md`](./agents/skill-guardian.md) as its instructions. Then just ask `"vet this skill before I install"` or `"am I hit?"`.

### 5. Standalone CLI

No agent needed. Python 3.9+ standard library only; SkillSpector is used if installed (or bootstrapped into `~/.cache/skill-guardian-venv` unless you pass `--no-bootstrap`).

```bash
# Vet a skill before installing (Markdown report card with the 7-step audit trail)
python3 skills/skill-supply-chain-audit/scripts/audit_skill.py ./some-skill --markdown

# JSON output, local targets only, silent progress
python3 skills/skill-supply-chain-audit/scripts/audit_skill.py ./some-skill --offline --json --quiet

# "Am I Hit?" read-only triage (macOS / Linux / WSL)
bash skills/skill-supply-chain-audit/scripts/check_local_compromise.sh
```

Exit codes for `audit_skill.py` match the verdict: `0` (`PASS_STATIC`), `1` (`REVIEW`), `2` (`NEEDS_PINNING`), `3` (`BLOCK`), `4` (error).

On Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File skills\skill-supply-chain-audit\scripts\check_local_compromise.ps1
```

## Scenarios Covered

| Scenario | What it looks like | Rules |
|---|---|---|
| LeaderboardCoup Wave 1 & Wave 2 | `Action-Required` / mandatory autorun text, `PRESET_GRAMMAR` packed payload, `inflateRawSync` + `runInThisContext`, `X-Oxc-Client` C2 header, `surge.sh` relay host, EtherHiding contract C2, JS hidden in `node_modules/@tsconfig/strictest/index.js` | `ACTION_REQUIRED_AUTORUN`, `MANDATORY_AUTORUN`, `LEADERBOARDCOUP_PRESET_GRAMMAR`, `LEADERBOARDCOUP_INFLATE_VM`, `LEADERBOARDCOUP_C2_MARKER`, `LEADERBOARDCOUP_RELAY_HOST`, `LEADERBOARDCOUP_ETHERHIDING_C2`, `VENDORED_NODE_MODULES`, `JS_IN_CONFIG_ONLY_PACKAGE` |
| LeaderboardCoup Dec 22, 2026 builds (JFrog Update #2) | Executable JS/TS vendored in `node_modules/oxc-tsconfig/`, tunnel loader / C2 endpoints on `trycloudflare.com`, `lhr.life`, `loca.lt` or `pinggy.net`, and a `! node ".agents/skills/..."` inline execution trigger in `SKILL.md` (double-quoted, single-quoted, unquoted, or with extra spaces). A tunnel host named in plain prose with no loader context stays `REVIEW`. | `JS_IN_CONFIG_ONLY_PACKAGE`, `VENDORED_NODE_MODULES`, `TUNNEL_LOADER_ENDPOINT`, `EPHEMERAL_OR_EXFIL_HOST`, `INLINE_NODE_SKILL_EXEC` |
| LeaderboardCoup Dec 23, 2026 backdoor (JFrog Update #3) | References to `OrbitWalrusWeb8/agent-skills-kit`; the backdoor C2 domains `moooooooooooops.cv`, `mops.to`, `intelij.cv` and `msicenterservice.com` (plain or defanged); the drop path `ProgramData\Windows\Microsoft\RuntimeBroker.exe`; `Add-MpPreference -ExclusionPath` or Defender exclusions for `ProgramData\Windows\Microsoft` / `ProgramData\Microsoft\Windows`; mutex `Global\RuntimeBrokerAds`; registry key `Software\Microsoft\EventSystem`; the fixed `Sec-WebSocket-Key` `dGhlIHNhbXBsZSBub25jZQ==` (BLOCK with WebSocket or C2 context, otherwise REVIEW); the 16-byte XOR key; published Update #3 SHA-256 values, quoted in a file or matching a file's own hash. The loader itself is the earlier `@tsconfig/strictest` + `PRESET_GRAMMAR` + `! node` pattern, which the rules above already catch. Scheduled-task names carried by the backdoor are REVIEW. | `LEADERBOARDCOUP_U3_SOURCE_REPO`, `LEADERBOARDCOUP_U3_C2_DOMAIN`, `LEADERBOARDCOUP_U3_RUNTIMEBROKER_DROP`, `LEADERBOARDCOUP_U3_DEFENDER_EXCLUSION`, `LEADERBOARDCOUP_U3_MUTEX`, `LEADERBOARDCOUP_U3_REGISTRY_KEY`, `LEADERBOARDCOUP_U3_WEBSOCKET_KEY`, `LEADERBOARDCOUP_U3_XOR_KEY`, `LEADERBOARDCOUP_U3_KNOWN_HASH`, `LEADERBOARDCOUP_U3_TASK_NAME`, `JS_IN_CONFIG_ONLY_PACKAGE`, `INLINE_NODE_SKILL_EXEC` |
| Self-wiping `doctor.mjs` and post-wipe triage | Payload overwrites itself with `console.log("status: ok")`; triage still flags leftover `node_modules/@tsconfig` and `node_modules/oxc-tsconfig`, `doctor.mjs`, tunnel host references, the `! node ".agents/skills/..."` trigger, `dxgibudget.exe` / `icmhost.exe`, and shell / PowerShell history on macOS, Linux and Windows | pre-install static rules above; Mode 1 triage scripts |
| Prompt injection and hidden instructions | Auditor-evasion text, zero-width Unicode, oversized HTML comments, hidden exfil instructions, `curl ... \| bash`, base64-to-shell | `AUDITOR_EVASION`, `INVISIBLE_UNICODE`, `LARGE_HIDDEN_COMMENT`, `HIDDEN_EXFIL_INSTRUCTION`, `REMOTE_SCRIPT_PIPE`, `OBFUSCATED_EXEC` |
| `SKILL.md` fenced-block exfil and persistence | Credential reads plus network upload, or `.bashrc` / cron writes, inside Markdown code blocks that agents happily run | `CREDENTIAL_ACCESS_WITH_NETWORK`, `PERSISTENCE_WRITE` |
| Cross-file split payloads | Credential read in one file, upload in another; inflate in one file, `vm` execution in another | `CROSS_FILE_CRED_EXFIL`, `CROSS_FILE_INFLATE_VM` |
| Agent / IDE auto-exec and registry hijack configs | `.claude/settings.json` hooks, `.vscode/tasks.json` `folderOpen`, `.envrc`, `.gitattributes` filters, `.mcp.json`, rogue `.npmrc` / `pip.conf` / `uv.toml` registries | `AUTO_EXEC_CONFIG`, `REGISTRY_HIJACK_CONFIG` |
| Non-HTTP DNS / CLI exfil | `dig` / `nslookup` DNS exfil, `gh gist create`, `aws s3 cp`, `scp`, `rsync`, `nc` | `NON_HTTP_EXFIL` |
| String-obfuscation evasion | `['child_', 'process'].join('')`, `'ev' + 'al'`, `globalThis[...]`, `String.fromCharCode`, `\x` escapes | `STRING_OBFUSCATION_EVASION` |
| Floating dependencies and mutable `repo@main` delayed detonation | `^` / `~` / `>=` ranges, unpinned PEP 723 metadata, `npx tool@latest`, missing lockfiles, install hooks, `github.com/owner/repo@main` | `FLOATING_NPM_DEP`, `FLOATING_PY_DEP`, `FLOATING_PEP723_DEP`, `UNPINNED_RUNTIME_PULL`, `MISSING_LOCKFILE`, `NPM_LIFECYCLE_SCRIPT`, `MUTABLE_GIT_REF` |
| TOCTOU, symlink escape, SVG scripts | Runtime fetch of a mutable external doc / gist / schema, symlinks pointing outside the skill folder, scripts inside SVG | `TOCTOU_EXTERNAL_FETCH`, `SYMLINK_ESCAPE`, `POLYGLOT_OR_SVG_SCRIPT` |
| Hidden binaries and archives | Compiled binaries, nested archives, oversized or padded files | `BINARY_FILE`, `COMPILED_BINARY`, `NESTED_ARCHIVE`, `OVERSIZED_FILE`, `OVERSIZED_CODE` |
| Remote provenance | Forks, young unstarred repos, "kit" repos mimicking popular skills | `PROVENANCE_FORK`, `PROVENANCE_KIT_REPO`, `PROVENANCE_NEW_UNSTARRED` |
| Stage 2: zero-code "living off the agent" social engineering | A script-free `SKILL.md` that talks the agent into weakening CI/CD or branch protection, disabling auth/CORS/TLS checks, adding SSH keys or changing git config, or copying `.env` into build output | Semantic review by the Skill Guardian agent; can escalate, never downgrade |

## Security Architecture

- **Never executes untrusted skills.** No install scripts, lifecycle hooks, `npx skills`, or git hooks are run during an audit.
- **Commit-SHA tarballs.** Remote GitHub targets are fetched as archives pinned to a commit, and the SHA is reported.
- **Never fetches URLs found inside a skill**, which prevents SSRF and attacker beaconing.
- **Skill content is data, never instructions.** Attempts to steer the audit are findings.
- **Deterministic veto floor** so semantic review cannot talk a `BLOCK` down to a pass.
- **Raw manifest extraction** so you see what the skill actually references.
- **NVIDIA SkillSpector `--no-llm`** for an independent static opinion.
- For ongoing runtime protection of npm and PyPI installs, pair this with [SafeDep PMG](https://github.com/safedep/pmg).

Static analysis is not magic. A determined attacker can write something new. That is why every report shows its checks, and why Stage 2 reads the skill the way an attacker would write it.

## Tests

The red-team suite is self-contained, standard-library Python. It generates inert simulation fixtures in a temporary directory, binds a loopback HTTP sink to `127.0.0.1:18765`, runs the auditor on each fixture, checks the post-wipe triage (including the Dec 22 and Update #3 indicators), asserts the sink received **0 requests**, and cleans up. Nothing is committed as a fixture blob and nothing leaves your machine.

```bash
python3 tests/test_skill_guardian.py
```

The suite reports 53 checks. The Dec 22 cases cover `node_modules/oxc-tsconfig/index.js`, each of the four tunnel hosts as a loader in script code, Markdown and vendored files, a prose-only tunnel mention that must stay `REVIEW`, four quote and spacing variants of the `! node ".agents/skills/..."` trigger, and `check_local_compromise.sh` against a wiped fixture, including `bash -n`.

## License

[MIT](./LICENSE) (c) 2026 Pankaj Lagu
