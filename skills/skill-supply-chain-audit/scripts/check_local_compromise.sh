#!/usr/bin/env bash
# Skill Guardian: read-only local compromise check (macOS / Linux / WSL).
# Looks for indicators of malicious AI agent skills (e.g. the LeaderboardCoup
# skills.sh waves, including the JFrog Dec 22, 2026 builds). Never modifies,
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
