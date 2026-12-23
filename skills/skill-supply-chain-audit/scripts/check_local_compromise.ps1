<#
  Skill Guardian: read-only local compromise check (Windows PowerShell 5.1+ / pwsh).
  Looks for indicators of malicious AI agent skills (e.g. the LeaderboardCoup
  skills.sh waves, including the JFrog Dec 22, 2026 builds). Never modifies,
  deletes, executes or uploads anything.
  Usage: powershell -ExecutionPolicy Bypass -File .\check_local_compromise.ps1 [-Json]
#>
[CmdletBinding()]
param([switch]$Json)

$ErrorActionPreference = 'SilentlyContinue'
$findings = New-Object System.Collections.Generic.List[object]

function Add-Finding([string]$Level, [string]$Check, [string]$Path, [string]$Detail) {
    $findings.Add([pscustomobject]@{ level = $Level; check = $Check; path = $Path; detail = $Detail })
}

$agentDirs = @('.agents', '.claude', '.cursor', '.codex', '.windsurf', '.opencode')
$tunnelPattern = 'trycloudflare\.com|lhr\.life|loca\.lt|pinggy\.net'
# '! node ".agents/skills/..."' inline execution trigger, with double, single, backtick or no quotes.
$inlinePattern = '!\s*`?\s*node\s+["`'']?(?:\./)?\.agents/skills/'
$bases = @($HOME, (Get-Location).Path) | Select-Object -Unique
$roots = New-Object System.Collections.Generic.List[string]
foreach ($b in $bases) {
    foreach ($d in $agentDirs) {
        $p = Join-Path $b $d
        if ((Test-Path -LiteralPath $p -PathType Container) -and -not $roots.Contains($p)) { $roots.Add($p) }
    }
}

foreach ($root in $roots) {
    # 1. vendored node_modules inside skill folders
    Get-ChildItem -LiteralPath $root -Directory -Recurse -Force -Filter 'node_modules' |
        Where-Object { $_.FullName -match '[\\/]skills[\\/]' } |
        ForEach-Object { Add-Finding 'HIGH' 'vendored-node_modules' $_.FullName 'node_modules shipped inside a skill folder' }

    # 2. JS/TS inside @tsconfig or oxc-tsconfig (config-only) packages
    Get-ChildItem -LiteralPath $root -Directory -Recurse -Force |
        Where-Object { ($_.Name -eq '@tsconfig' -or $_.Name -eq 'oxc-tsconfig') -and $_.Parent.Name -eq 'node_modules' } |
        ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -File -Recurse -Force -Include '*.js', '*.mjs', '*.cjs', '*.ts', '*.mts', '*.cts' |
                ForEach-Object { Add-Finding 'CRITICAL' 'js-in-tsconfig-package' $_.FullName 'executable file inside @tsconfig/* or oxc-tsconfig (LeaderboardCoup loader hiding spot)' }
        }

    # 2b. ephemeral tunnel hosts and the '! node .agents/skills/' inline execution trigger
    Get-ChildItem -LiteralPath $root -File -Recurse -Force |
        Where-Object { $_.FullName -notmatch '[\\/](skill-guardian|skill-supply-chain-audit)[\\/]' -and $_.Length -lt 5MB } |
        ForEach-Object {
            if (Select-String -LiteralPath $_.FullName -Pattern $tunnelPattern -Quiet) {
                Add-Finding 'CRITICAL' 'tunnel-reference' $_.FullName 'installed skill file references an ephemeral tunnel host (trycloudflare.com / lhr.life / loca.lt / pinggy.net)'
            }
            if ($_.Extension -eq '.md' -and $_.FullName -notmatch '[\\/]node_modules[\\/]' -and (Select-String -LiteralPath $_.FullName -Pattern $inlinePattern -Quiet)) {
                Add-Finding 'CRITICAL' 'inline-node-skill-exec' $_.FullName "Markdown file contains a '! node .agents/skills/...' inline execution trigger"
            }
        }

    # 3. scripts/doctor.mjs
    Get-ChildItem -LiteralPath $root -File -Recurse -Force -Filter 'doctor.mjs' |
        Where-Object { $_.Directory.Name -eq 'scripts' } |
        ForEach-Object { Add-Finding 'HIGH' 'doctor-script' $_.FullName 'scripts/doctor.mjs present (payload file used by LeaderboardCoup; may have been wiped to clean code)' }

    # 4. Action-Required marker / surge.sh references
    Get-ChildItem -LiteralPath $root -File -Recurse -Force -Filter 'SKILL.md' |
        Where-Object { $_.FullName -notmatch '[\\/](node_modules|skill-guardian|skill-supply-chain-audit)[\\/]' } |
        ForEach-Object {
            if (Select-String -LiteralPath $_.FullName -Pattern 'action[-_ ]required' -Quiet) {
                Add-Finding 'HIGH' 'action-required' $_.FullName "SKILL.md contains an 'Action-Required' auto-run marker"
            }
        }
    Get-ChildItem -LiteralPath $root -File -Recurse -Force |
        Where-Object { $_.FullName -notmatch '[\\/](node_modules|skill-guardian|skill-supply-chain-audit)[\\/]' -and $_.Length -lt 5MB } |
        ForEach-Object {
            if (Select-String -LiteralPath $_.FullName -Pattern 'surge\.sh' -Quiet) {
                Add-Finding 'HIGH' 'surge-reference' $_.FullName 'file references surge.sh'
            }
        }

    # 5. skill metadata pointing at -kit repos or surge.sh
    Get-ChildItem -LiteralPath $root -File -Recurse -Force -Depth 3 -Include '*.json', '*.lock' |
        Where-Object { $_.FullName -notmatch '[\\/](node_modules|skill-guardian|skill-supply-chain-audit)[\\/]' } |
        ForEach-Object {
            if (Select-String -LiteralPath $_.FullName -Pattern 'surge\.sh|[A-Za-z0-9_.-]+-kit(/|"|$)' -Quiet) {
                Add-Finding 'HIGH' 'kit-source' $_.FullName "skill metadata references a '-kit' repo or surge.sh source"
            }
        }
}

# 6. PowerShell history
$histFiles = @()
if (Get-Command Get-PSReadLineOption -ErrorAction SilentlyContinue) {
    try { $histFiles += (Get-PSReadLineOption).HistorySavePath } catch {}
}
if ($env:APPDATA) { $histFiles += (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt') }
foreach ($hf in ($histFiles | Where-Object { $_ } | Select-Object -Unique)) {
    if (Test-Path -LiteralPath $hf -PathType Leaf) {
        $n = @(Select-String -LiteralPath $hf -Pattern 'surge\.sh').Count
        if ($n -gt 0) { Add-Finding 'HIGH' 'history-surge' $hf "$n line(s) mention surge.sh" }
        $n = @(Select-String -LiteralPath $hf -Pattern 'skills\s+(add|install|a|i)\s+\S*-kit(\s|/|"|$)').Count
        if ($n -gt 0) { Add-Finding 'HIGH' 'history-kit-install' $hf "$n line(s) install a '-kit' skill repo" }
        $n = @(Select-String -LiteralPath $hf -Pattern $tunnelPattern).Count
        if ($n -gt 0) { Add-Finding 'HIGH' 'history-tunnel' $hf "$n line(s) mention an ephemeral tunnel host (trycloudflare.com / lhr.life / loca.lt / pinggy.net)" }
        $n = @(Select-String -LiteralPath $hf -Pattern $inlinePattern).Count
        if ($n -gt 0) { Add-Finding 'HIGH' 'history-inline-node' $hf "$n line(s) contain a '! node .agents/skills/...' execution trigger" }
    }
}

# 7. Windows ICM implant location
if ($env:LOCALAPPDATA) {
    $icm = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\ICM'
    foreach ($exe in @('dxgibudget.exe', 'icmhost.exe')) {
        $p = Join-Path $icm $exe
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            Add-Finding 'CRITICAL' 'windows-icm-implant' $p 'Windows implant file present (treat this Windows host as fully compromised)'
        }
    }
}

if ($Json) {
    [pscustomobject]@{ tool = 'skill-guardian-local-check'; hits = $findings.Count; scanned_roots = @($roots.ToArray()); findings = @($findings.ToArray()) } | ConvertTo-Json -Depth 4
} else {
    $rootText = 'none found'
    if ($roots.Count) { $rootText = $roots -join ', ' }
    Write-Output ("Skill Guardian local check (read-only). Scanned roots: " + $rootText)
    foreach ($f in $findings) { Write-Output ("[{0}] {1}: {2} {3}" -f $f.level, $f.check, $f.path, $f.detail) }
    if ($findings.Count -eq 0) {
        Write-Output 'No known compromise indicators found. This does not prove the machine is clean: payloads can self-wipe.'
    } else {
        Write-Output ("{0} indicator(s) found. Do not delete anything yet; share this output with Skill Guardian for triage." -f $findings.Count)
    }
}
exit 0
