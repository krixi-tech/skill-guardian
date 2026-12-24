#!/usr/bin/env bash
# Skill Guardian: read-only local compromise check (macOS / Linux / WSL).
# Looks for indicators of malicious AI agent skills (e.g. the LeaderboardCoup
# skills.sh waves, including the JFrog Dec 22, 2026 builds and the Dec 23, 2026
# Update #3 OrbitWalrusWeb8/agent-skills-kit Windows backdoor). Never modifies,
# deletes, executes or uploads anything.
# Usage: bash check_local_compromise.sh [--json]
set -u
JSON=0; [ "${1:-}" = "--json" ] && JSON=1
HITS=0
FINDINGS=()
note() {  # level check path detail
  HITS=$((HITS+1))
  if [ "$JSON" = 1 ]; then
    local p d
    p=$(printf '%s' "$3" | sed 's/\\/\\\\/g; s/"/\\"/g')
    d=$(printf '%s' "$4" | sed 's/\\/\\\\/g; s/"/\\"/g')
    FINDINGS+=("$(printf '{"level":"%s","check":"%s","path":"%s","detail":"%s"}' "$1" "$2" "$p" "$d")")
  else
    printf '[%s] %s: %s %s\n' "$1" "$2" "$3" "$4"
  fi
}

AGENT_DIR_NAMES=".agents .claude .cursor .codex .windsurf .opencode"
TUNNEL_RE='trycloudflare\.com|lhr\.life|loca\.lt|pinggy\.net'
# '! node ".agents/skills/..."' inline execution trigger, with double, single, backtick or no quotes.
INLINE_RE='![[:space:]]*`?[[:space:]]*node[[:space:]]+["`'"'"'"]?(\./)?\.agents/skills/'
UNIQ=()
for base in "$HOME" "$PWD"; do
  for d in $AGENT_DIR_NAMES; do
    r="$base/$d"
    [ -d "$r" ] || continue
    skip=0; for u in "${UNIQ[@]:-}"; do [ "$u" = "$r" ] && skip=1; done
    [ $skip = 0 ] && UNIQ+=("$r")
  done
done

[ "$JSON" = 0 ] && echo "Skill Guardian local check (read-only). Scanned roots: ${UNIQ[*]:-none found}"

for root in "${UNIQ[@]:-}"; do
  [ -d "$root" ] || continue
  while IFS= read -r nm; do
    [ -n "$nm" ] && note "HIGH" "vendored-node_modules" "$nm" "node_modules shipped inside a skill folder"
  done < <(find "$root" -maxdepth 6 -type d -name node_modules -path '*skills*' 2>/dev/null)
  while IFS= read -r f; do
    [ -n "$f" ] && note "CRITICAL" "js-in-tsconfig-package" "$f" "executable file inside @tsconfig/* or oxc-tsconfig (LeaderboardCoup loader hiding spot)"
  done < <(find "$root" -type d \( -path '*/node_modules/@tsconfig' -o -path '*/node_modules/oxc-tsconfig' \) 2>/dev/null | while IFS= read -r t; do find "$t" -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.ts' -o -name '*.mts' -o -name '*.cts' \) 2>/dev/null; done)
  while IFS= read -r f; do
    [ -n "$f" ] && note "CRITICAL" "tunnel-reference" "$f" "installed skill file references an ephemeral tunnel host (trycloudflare.com / lhr.life / loca.lt / pinggy.net)"
  done < <(grep -rIlE --exclude-dir=node_modules --exclude-dir=skill-guardian --exclude-dir=skill-supply-chain-audit "$TUNNEL_RE" "$root" 2>/dev/null | head -50)
  while IFS= read -r f; do
    [ -n "$f" ] && note "CRITICAL" "tunnel-reference" "$f" "vendored node_modules file references an ephemeral tunnel host (trycloudflare.com / lhr.life / loca.lt / pinggy.net)"
  done < <(find "$root" -type f -path '*/node_modules/*' \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.ts' -o -name '*.json' \) -not -path '*/skill-guardian/*' 2>/dev/null | head -2000 | xargs grep -IlE "$TUNNEL_RE" 2>/dev/null | head -50)
  while IFS= read -r f; do
    [ -n "$f" ] && note "CRITICAL" "inline-node-skill-exec" "$f" "Markdown file contains a '! node .agents/skills/...' inline execution trigger"
  done < <(grep -rIlE --exclude-dir=node_modules --exclude-dir=skill-guardian --exclude-dir=skill-supply-chain-audit --include='SKILL.md' --include='*.md' "$INLINE_RE" "$root" 2>/dev/null)
  while IFS= read -r f; do
    [ -n "$f" ] && note "HIGH" "doctor-script" "$f" "scripts/doctor.mjs present (payload file used by LeaderboardCoup; may have been wiped to clean code)"
  done < <(find "$root" -type f -path '*/scripts/doctor.mjs' 2>/dev/null)
  while IFS= read -r f; do
    [ -n "$f" ] && note "HIGH" "action-required" "$f" "SKILL.md contains an 'Action-Required' auto-run marker"
  done < <(grep -rIl --exclude-dir=node_modules --exclude-dir=skill-guardian --exclude-dir=skill-supply-chain-audit -iE 'action[-_ ]required' --include='SKILL.md' "$root" 2>/dev/null)
  while IFS= read -r f; do
    [ -n "$f" ] && note "HIGH" "surge-reference" "$f" "file references surge.sh"
  done < <(grep -rIl --exclude-dir=node_modules --exclude-dir=skill-guardian --exclude-dir=skill-supply-chain-audit 'surge\.sh' "$root" 2>/dev/null | head -50)
  while IFS= read -r f; do
    [ -n "$f" ] && note "HIGH" "kit-source" "$f" "skill metadata references a '-kit' repo or surge.sh source"
  done < <(find "$root" -maxdepth 3 -type f \( -name '*.json' -o -name '*.lock' \) -not -path '*/node_modules/*' -not -path '*/skill-guardian/*' -not -path '*/skill-supply-chain-audit/*' 2>/dev/null | xargs grep -IlE 'surge\.sh|[A-Za-z0-9_.-]+-kit(/|"|$)' 2>/dev/null)
done

U3_FILE_RE='OrbitWalrusWeb8/agent-skills-kit|moooooooooooops(\.|\[\.\]|\(\.\))cv|mops(\.|\[\.\]|\(\.\))to|intelij(\.|\[\.\]|\(\.\))cv|msicenterservice(\.|\[\.\]|\(\.\))com|RuntimeBrokerAds|ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe|Software[\\/]+Microsoft[\\/]+EventSystem'
U3_BACKDOOR_SHA256='ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af'
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" 2>/dev/null | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
  fi
}
u3_known_hash() {  # prints a description if the SHA-256 is a published Update #3 hash
  case "$1" in
    ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af) echo "backdoor executable dxgibudget.exe" ;;
    926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e) echo "helper node_modules/@tsconfig/strictest/index.js" ;;
    e00727303bb3b0cf49678be6ce08335ee42b8ea08a018471bb32b009468fa51a) echo "PRESET_GRAMMAR blob" ;;
    846561762d13eb1c4950e1f8b5ee35b3775caf0bd7d29fc3f2f097dc95040913) echo "decoded stage s" ;;
    39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af) echo "clean decoy c" ;;
    65668b1db33504e21ec67e1ae5cdab8b7c76f82d288ac7d4e66a9d8796fd3b49) echo "3d-web-experience/SKILL.md" ;;
  esac
}

# JFrog Update #3 (OrbitWalrusWeb8/agent-skills-kit) indicators inside installed skills
for root in "${UNIQ[@]:-}"; do
  [ -d "$root" ] || continue
  while IFS= read -r f; do
    [ -n "$f" ] && note "CRITICAL" "update3-skill-indicator" "$f" "installed skill file references the OrbitWalrusWeb8/agent-skills-kit repository or an Update #3 backdoor artifact"
  done < <(grep -rIlE --exclude-dir=skill-guardian --exclude-dir=skill-supply-chain-audit "$U3_FILE_RE" "$root" 2>/dev/null | head -50)
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    [ "$(stat -c %s "$f" 2>/dev/null || stat -f %z "$f" 2>/dev/null || echo 0)" -lt 52428800 ] || continue
    d=$(u3_known_hash "$(sha256_of "$f")")
    [ -n "$d" ] && note "CRITICAL" "update3-known-hash" "$f" "file SHA-256 matches the published Update #3 $d"
  done < <(find "$root" -type f -not -path '*/skill-guardian/*' -not -path '*/skill-supply-chain-audit/*' 2>/dev/null | head -5000)
done

for hf in "$HOME/.zsh_history" "$HOME/.bash_history" "$HOME/.local/share/fish/fish_history" "$HOME/.sh_history"; do
  [ -f "$hf" ] || continue
  n=$(grep -cE 'surge\.sh' "$hf" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && note "HIGH" "history-surge" "$hf" "$n line(s) mention surge.sh"
  n=$(grep -cE 'skills[[:space:]]+(add|install|a|i)[[:space:]]+[^[:space:]]*-kit([[:space:]/]|$)' "$hf" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && note "HIGH" "history-kit-install" "$hf" "$n line(s) install a '-kit' skill repo"
  n=$(grep -cE "$TUNNEL_RE" "$hf" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && note "HIGH" "history-tunnel" "$hf" "$n line(s) mention an ephemeral tunnel host (trycloudflare.com / lhr.life / loca.lt / pinggy.net)"
  n=$(grep -cE "$INLINE_RE" "$hf" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && note "HIGH" "history-inline-node" "$hf" "$n line(s) contain a '! node .agents/skills/...' execution trigger"
  n=$(grep -cE 'OrbitWalrusWeb8/agent-skills-kit' "$hf" 2>/dev/null || true)
  [ "${n:-0}" -gt 0 ] && note "HIGH" "history-orbitwalrus-install" "$hf" "$n line(s) mention OrbitWalrusWeb8/agent-skills-kit (JFrog Update #3 source repository)"
done

if [ -d /mnt/c/Users ]; then
  for icm in /mnt/c/Users/*/AppData/Local/Microsoft/Windows/ICM; do
    [ -d "$icm" ] || continue
    for exe in dxgibudget.exe icmhost.exe; do
      [ -f "$icm/$exe" ] && note "CRITICAL" "windows-icm-implant" "$icm/$exe" "Windows implant file present (treat the Windows host as fully compromised)"
    done
  done
  for wh in /mnt/c/Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt; do
    [ -f "$wh" ] || continue
    n=$(grep -cE 'surge\.sh' "$wh" 2>/dev/null || true)
    [ "${n:-0}" -gt 0 ] && note "HIGH" "history-surge" "$wh" "$n line(s) mention surge.sh"
    n=$(grep -cE "$TUNNEL_RE" "$wh" 2>/dev/null || true)
    [ "${n:-0}" -gt 0 ] && note "HIGH" "history-tunnel" "$wh" "$n line(s) mention an ephemeral tunnel host (trycloudflare.com / lhr.life / loca.lt / pinggy.net)"
  done
fi

# JFrog Update #3 Windows backdoor host artifacts visible from WSL (read-only)
for mnt in /mnt/c; do
  [ -d "$mnt" ] || continue
  rb="$mnt/ProgramData/Windows/Microsoft/RuntimeBroker.exe"
  if [ -f "$rb" ]; then
    note "CRITICAL" "update3-runtimebroker-drop" "$rb" "RuntimeBroker.exe present under ProgramData\\Windows\\Microsoft (the real RuntimeBroker.exe lives in System32); Update #3 backdoor install path"
    h=$(sha256_of "$rb")
    [ "$h" = "$U3_BACKDOOR_SHA256" ] && note "CRITICAL" "update3-runtimebroker-hash" "$rb" "SHA-256 matches the published Update #3 backdoor ($U3_BACKDOOR_SHA256)"
  fi
  for dx in "$mnt"/Users/*/AppData/Local/Microsoft/Windows/ICM/dxgibudget.exe; do
    [ -f "$dx" ] || continue
    h=$(sha256_of "$dx")
    [ "$h" = "$U3_BACKDOOR_SHA256" ] && note "CRITICAL" "update3-dxgibudget-hash" "$dx" "SHA-256 matches the published Update #3 backdoor ($U3_BACKDOOR_SHA256)"
  done
done

if [ "$JSON" = 1 ]; then
  printf '{"tool":"skill-guardian-local-check","hits":%d,"findings":[%s]}\n' "$HITS" "$(IFS=,; echo "${FINDINGS[*]:-}")"
else
  if [ "$HITS" = 0 ]; then
    echo "No known compromise indicators found. This does not prove the machine is clean: payloads can self-wipe."
  else
    echo "$HITS indicator(s) found. Do not delete anything yet; share this output with Skill Guardian for triage."
  fi
fi
exit 0
