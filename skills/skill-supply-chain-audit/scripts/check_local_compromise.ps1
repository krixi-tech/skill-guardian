<#
  Skill Guardian: read-only local compromise check (Windows PowerShell 5.1+ / pwsh).
  Looks for indicators of malicious AI agent skills (e.g. the LeaderboardCoup
  skills.sh waves, including the JFrog Dec 22, 2026 builds and the Dec 23, 2026
  Update #3 OrbitWalrusWeb8/agent-skills-kit Windows backdoor). Never modifies,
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

# 5b. Update #3 (OrbitWalrusWeb8/agent-skills-kit) indicators inside installed skills.
# The backdoor executable is encrypted inside the skill, so its strings are normally not readable there;
# these checks catch skills, READMEs, lock files or logs that name the source repo or the backdoor artifacts.
$u3FilePattern = 'OrbitWalrusWeb8/agent-skills-kit|moooooooooooops(\.|\[\.\]|\(\.\))cv|mops(\.|\[\.\]|\(\.\))to|intelij(\.|\[\.\]|\(\.\))cv|msicenterservice(\.|\[\.\]|\(\.\))com|RuntimeBrokerAds|ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe|Software[\\/]+Microsoft[\\/]+EventSystem'
$u3KnownHashes = @{
    'ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af' = 'backdoor executable dxgibudget.exe'
    '926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e' = 'helper node_modules/@tsconfig/strictest/index.js'
    'e00727303bb3b0cf49678be6ce08335ee42b8ea08a018471bb32b009468fa51a' = 'PRESET_GRAMMAR blob'
    '846561762d13eb1c4950e1f8b5ee35b3775caf0bd7d29fc3f2f097dc95040913' = 'decoded stage s'
    '39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af' = 'clean decoy c'
    '65668b1db33504e21ec67e1ae5cdab8b7c76f82d288ac7d4e66a9d8796fd3b49' = '3d-web-experience/SKILL.md'
}
foreach ($root in $roots) {
    Get-ChildItem -LiteralPath $root -File -Recurse -Force |
        Where-Object { $_.FullName -notmatch '[\\/](skill-guardian|skill-supply-chain-audit)[\\/]' -and $_.Length -lt 5MB } |
        ForEach-Object {
            if (Select-String -LiteralPath $_.FullName -Pattern $u3FilePattern -Quiet) {
                Add-Finding 'CRITICAL' 'update3-skill-indicator' $_.FullName 'installed skill file references the OrbitWalrusWeb8/agent-skills-kit repository or an Update #3 backdoor artifact'
            }
        }
    if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
        Get-ChildItem -LiteralPath $root -File -Recurse -Force |
            Where-Object { $_.FullName -notmatch '[\\/](skill-guardian|skill-supply-chain-audit)[\\/]' -and $_.Length -lt 50MB } |
            ForEach-Object {
                $fh = Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256
                if ($fh -and $u3KnownHashes.ContainsKey($fh.Hash.ToLower())) {
                    Add-Finding 'CRITICAL' 'update3-known-hash' $_.FullName ("file SHA-256 matches the published Update #3 " + $u3KnownHashes[$fh.Hash.ToLower()])
                }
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
        $n = @(Select-String -LiteralPath $hf -Pattern 'OrbitWalrusWeb8/agent-skills-kit').Count
        if ($n -gt 0) { Add-Finding 'HIGH' 'history-orbitwalrus-install' $hf "$n line(s) mention OrbitWalrusWeb8/agent-skills-kit (JFrog Update #3 source repository)" }
        $n = @(Select-String -LiteralPath $hf -Pattern 'moooooooooooops(\.|\[\.\])cv|mops(\.|\[\.\])to|intelij(\.|\[\.\])cv|msicenterservice(\.|\[\.\])com|RuntimeBrokerAds|Add-MpPreference\s+-ExclusionPath').Count
        if ($n -gt 0) { Add-Finding 'HIGH' 'history-update3-backdoor' $hf "$n line(s) mention an Update #3 backdoor domain, mutex or Defender exclusion command" }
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

# 8. JFrog Update #3 (23 Dec 2026) Windows backdoor host artifacts. All checks only read.
$u3Hash = 'ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af'
$programData = $env:ProgramData
if (-not $programData -and (Test-Path -LiteralPath 'C:\ProgramData')) { $programData = 'C:\ProgramData' }

# 8a. C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe (hidden, system) and its SHA-256
if ($programData) {
    $rb = Join-Path $programData 'Windows\Microsoft\RuntimeBroker.exe'
    if (Test-Path -LiteralPath $rb -PathType Leaf) {
        Add-Finding 'CRITICAL' 'update3-runtimebroker-drop' $rb 'RuntimeBroker.exe present under ProgramData\Windows\Microsoft (the real RuntimeBroker.exe lives in System32); Update #3 backdoor install path'
        if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
            $fh = Get-FileHash -LiteralPath $rb -Algorithm SHA256
            if ($fh -and $fh.Hash.ToLower() -eq $u3Hash) {
                Add-Finding 'CRITICAL' 'update3-runtimebroker-hash' $rb "SHA-256 matches the published Update #3 backdoor ($u3Hash)"
            } elseif ($fh) {
                Add-Finding 'HIGH' 'update3-runtimebroker-hash' $rb ("SHA-256 " + $fh.Hash.ToLower() + " differs from the published backdoor hash; still unexpected at this path")
            }
        }
    }
}

# 8b. dxgibudget.exe in %LOCALAPPDATA%\Microsoft\Windows\ICM (the Update #3 stage writes the backdoor there first)
if ($env:LOCALAPPDATA -and (Get-Command Get-FileHash -ErrorAction SilentlyContinue)) {
    $dx = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\ICM\dxgibudget.exe'
    if (Test-Path -LiteralPath $dx -PathType Leaf) {
        $fh = Get-FileHash -LiteralPath $dx -Algorithm SHA256
        if ($fh -and $fh.Hash.ToLower() -eq $u3Hash) {
            Add-Finding 'CRITICAL' 'update3-dxgibudget-hash' $dx "SHA-256 matches the published Update #3 backdoor ($u3Hash)"
        }
    }
}

# 8c. mutex Global\RuntimeBrokerAds. OpenExisting only opens a mutex that already exists; it never creates one.
try {
    $mx = [System.Threading.Mutex]::OpenExisting('Global\RuntimeBrokerAds')
    if ($mx) {
        Add-Finding 'CRITICAL' 'update3-mutex' 'Global\RuntimeBrokerAds' 'backdoor single-instance mutex exists (a copy of the Update #3 backdoor is running)'
        $mx.Dispose()
    }
} catch {}

# 8d. registry key HKCU\Software\Microsoft\EventSystem (value System holds the last C2 server)
$evKey = 'HKCU:\Software\Microsoft\EventSystem'
if (Test-Path -LiteralPath $evKey) {
    $sysVal = $null
    try { $sysVal = (Get-ItemProperty -LiteralPath $evKey -Name 'System').System } catch {}
    $detail = 'registry key present (used by the Update #3 backdoor to store the last C2 server)'
    if ($sysVal) { $detail += "; value System = '$sysVal'" }
    Add-Finding 'CRITICAL' 'update3-eventsystem-key' $evKey $detail
}

# 8e. Defender exclusions for the backdoor folders (Get-MpPreference, falling back to the exclusion registry key)
$exclPaths = @()
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    try { $exclPaths += @((Get-MpPreference).ExclusionPath) } catch {}
}
$exclReg = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'
if (Test-Path -LiteralPath $exclReg) {
    try { $exclPaths += @((Get-Item -LiteralPath $exclReg).GetValueNames()) } catch {}
}
foreach ($e in ($exclPaths | Where-Object { $_ } | Select-Object -Unique)) {
    if ($e -match 'ProgramData[\\/]+(Windows[\\/]+Microsoft|Microsoft[\\/]+Windows)[\\/]*$') {
        Add-Finding 'CRITICAL' 'update3-defender-exclusion' $e 'Windows Defender exclusion for a folder used by the Update #3 backdoor'
    }
}

# 8f. RuntimeBroker.exe running from outside the Windows system folders
if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
    Get-CimInstance -ClassName Win32_Process -Filter "Name = 'RuntimeBroker.exe'" | ForEach-Object {
        $exePath = $_.ExecutablePath
        if ($exePath -and $exePath -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\RuntimeBroker\.exe$') {
            Add-Finding 'CRITICAL' 'update3-runtimebroker-process' $exePath ("RuntimeBroker.exe (PID " + $_.ProcessId + ") running from outside System32")
        }
    }
}

# 8g. scheduled tasks with the names carried by the backdoor (which one it registers is not confirmed by JFrog)
$u3Tasks = @('MicrosoftUpdaterMachineCore', 'ProgramDataUpdate', 'SvcRestartTaskWindowsLogins', 'ScheduledDef')
if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
    Get-ScheduledTask | Where-Object { $u3Tasks -contains $_.TaskName } | ForEach-Object {
        Add-Finding 'HIGH' 'update3-scheduled-task' ($_.TaskPath + $_.TaskName) 'scheduled task name matches one carried by the Update #3 backdoor'
    }
}

# 8h. active TCP connections to ports 406 / 408 or to the resolved C2 addresses, and DNS cache entries for the C2 domains
$u3DomainPattern = '(^|\.)(moooooooooooops\.cv|mops\.to|intelij\.cv|msicenterservice\.com)$'
$u3Ips = @('192.162.199.167')
if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
    Get-DnsClientCache | Where-Object { $_.Entry -match $u3DomainPattern -or $_.Name -match $u3DomainPattern } | ForEach-Object {
        Add-Finding 'CRITICAL' 'update3-dns-cache' $_.Entry 'DNS cache entry for an Update #3 backdoor C2 domain'
        if ($_.Data) { $u3Ips += $_.Data }
    }
}
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    Get-NetTCPConnection | Where-Object { $_.State -ne 'Listen' } | ForEach-Object {
        if ($_.RemotePort -eq 406 -or $_.RemotePort -eq 408) {
            Add-Finding 'HIGH' 'update3-c2-port' ("{0}:{1}" -f $_.RemoteAddress, $_.RemotePort) ("outbound connection to TCP port " + $_.RemotePort + " (Update #3 backdoor WebSocket ports; confirm the owning process PID " + $_.OwningProcess + ")")
        } elseif ($u3Ips -contains $_.RemoteAddress) {
            Add-Finding 'CRITICAL' 'update3-c2-connection' ("{0}:{1}" -f $_.RemoteAddress, $_.RemotePort) 'connection to an Update #3 backdoor C2 address'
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
