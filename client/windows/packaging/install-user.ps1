[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "aiagent"),
    [switch]$EnableStartup,
    [switch]$SkipChecksumVerify,
    [switch]$LaunchAfterInstall,
    [switch]$OpenExtensionFolder,
    [string[]]$ChromeExtensionIds = @()
)

$ErrorActionPreference = "Stop"
$DefaultChromeExtensionId = "inippngcnpjkcoceneolaammajgjidkb"

# Enforce per-user non-admin installation posture:
# NEVER elevate to Administrator, NEVER write to HKLM, and NEVER install a Session 0 SYSTEM service.
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw "InstallDir cannot be empty. Ensure LOCALAPPDATA is set or pass -InstallDir."
}

$SourceDir = $PSScriptRoot
$ManifestPath = Join-Path $SourceDir "manifest.json"
$GuiSrc = Join-Path $SourceDir "aiagent.exe"
$AgentSrc = Join-Path $SourceDir "aiagent-device.exe"
$ChromeHostSrc = Join-Path $SourceDir "aiagent-chrome-host.exe"
$ChromeExtSrc = Join-Path $SourceDir "chrome-extension"
$ShaPath = Join-Path $SourceDir "SHA256SUMS.txt"

foreach ($required in @($ManifestPath, $GuiSrc, $AgentSrc)) {
    if (-not (Test-Path $required)) {
        throw "Required package file missing: $required"
    }
}

# 1. Validate version-compatibility manifest
$Manifest = Get-Content -Path $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ([int]$Manifest.ipc_protocol_version -ne 1) {
    throw "Unsupported IPC_PROTOCOL_VERSION=$($Manifest.ipc_protocol_version); expected 1."
}
if ($Manifest.session_0_service -eq $true -or $Manifest.requires_elevation -eq $true) {
    throw "Invalid manifest posture: per-user installer refuses elevated or Session 0 service packages."
}

Write-Host "[install-user] Installing aiagent unified Windows client (per-user, non-admin)..."
Write-Host "[install-user]   Target dir           : $InstallDir"
Write-Host "[install-user]   GUI version          : $($Manifest.components.gui.version)"
Write-Host "[install-user]   Device Agent version : $($Manifest.components.device_agent.version)"
Write-Host "[install-user]   IPC protocol version : $($Manifest.ipc_protocol_version)"
Write-Host "[install-user]   SIGNING_STATUS       : $($Manifest.signing_status)"

# 2. Verify SHA-256 checksums before touching target installation
if (-not $SkipChecksumVerify) {
    if (-not (Test-Path $ShaPath)) {
        throw "Missing SHA256SUMS.txt at $ShaPath (pass -SkipChecksumVerify only for explicit local bypass)"
    }
    Write-Host "[install-user] Verifying SHA256SUMS.txt..."
    foreach ($line in (Get-Content -Path $ShaPath -Encoding UTF8)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith("#")) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+(.+)$') {
            $expectedHash = $Matches[1].ToLowerInvariant()
            $relName = $Matches[2].Trim()
            $candidate = Join-Path $SourceDir $relName
            if (-not (Test-Path $candidate)) {
                throw "Checksum verification failed: missing file $relName"
            }
            $actualHash = (Get-FileHash -Path $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne $expectedHash) {
                throw "Checksum mismatch for $relName (expected=$expectedHash, actual=$actualHash)"
            }
        }
    }
    Write-Host "[install-user] Checksum verification PASSED."
}

# 3. Clean upgrade: gracefully stop running aiagent.exe, aiagent-device.exe, and aiagent-chrome-host.exe for current user
function Stop-UserProcessGracefully {
    param(
        [string]$ProcessName,
        [int]$TimeoutSeconds = 10
    )
    $procs = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue
    if (-not $procs) { return }

    Write-Host "[install-user] Stopping running $ProcessName.exe gracefully..."
    $hasHeadless = $false
    foreach ($p in $procs) {
        try {
            if ($p.MainWindowHandle -ne 0) {
                $null = $p.CloseMainWindow()
            } else {
                $hasHeadless = $true
                # Headless/console daemons (e.g. aiagent-device.exe) have no main window;
                # send a soft termination request via taskkill (without /F) before escalating.
                Write-Host "[install-user]   PID $($p.Id) ($ProcessName.exe) has no main window (headless/console); requesting graceful exit..."
                $taskkill = Get-Command "taskkill.exe" -ErrorAction SilentlyContinue
                if ($taskkill) {
                    & $taskkill.Source /PID $p.Id 2>$null | Out-Null
                }
            }
        } catch {
            # Ignore if process already exited
        }
    }

    $waitSeconds = if ($hasHeadless) { [Math]::Min($TimeoutSeconds, 5) } else { $TimeoutSeconds }
    $deadline = (Get-Date).AddSeconds($waitSeconds)
    while ((Get-Date) -lt $deadline) {
        $remaining = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue
        if (-not $remaining) {
            Write-Host "[install-user] $ProcessName.exe exited cleanly."
            return
        }
        Start-Sleep -Milliseconds 250
    }

    $stillRunning = Get-Process -Name $ProcessName -ErrorAction SilentlyContinue
    if ($stillRunning) {
        Write-Host "[install-user] $ProcessName.exe did not exit within ${waitSeconds}s; terminating with Stop-Process -Force..."
        foreach ($p in $stillRunning) {
            try {
                Stop-Process -Id $p.Id -Force -ErrorAction Stop
            } catch {
                # Process may have already exited
            }
        }
        Start-Sleep -Milliseconds 300
    }
}

Stop-UserProcessGracefully -ProcessName "aiagent" -TimeoutSeconds 10
Stop-UserProcessGracefully -ProcessName "aiagent-device" -TimeoutSeconds 10
Stop-UserProcessGracefully -ProcessName "aiagent-chrome-host" -TimeoutSeconds 5

# 4. Prepare install layout while preserving %LOCALAPPDATA%\aiagent\data (journal/enrollment/policy)
$BinDir = Join-Path $InstallDir "bin"
$DataDir = Join-Path $InstallDir "data"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Stage binaries atomically inside bin/ (existing data/, journal/, enrollment/, policy/ are untouched)
Copy-Item -Path $GuiSrc -Destination (Join-Path $BinDir "aiagent.exe") -Force
Copy-Item -Path $AgentSrc -Destination (Join-Path $BinDir "aiagent-device.exe") -Force
if (Test-Path $ChromeHostSrc) {
    Copy-Item -Path $ChromeHostSrc -Destination (Join-Path $BinDir "aiagent-chrome-host.exe") -Force
}
$ChromeExtDst = Join-Path $InstallDir "chrome-extension"
if (Test-Path $ChromeExtSrc) {
    if (Test-Path $ChromeExtDst) { Remove-Item -Path $ChromeExtDst -Recurse -Force }
    Copy-Item -Path $ChromeExtSrc -Destination $ChromeExtDst -Recurse -Force
}

$MetaFiles = @(
    "manifest.json",
    "sbom.cdx.json",
    "SHA256SUMS.txt",
    "THIRD_PARTY_LICENSES.txt",
    "BUILD-METADATA.txt",
    "README-WINDOWS.txt",
    "uninstall-user.ps1"
)
foreach ($mf in $MetaFiles) {
    $src = Join-Path $SourceDir $mf
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $InstallDir $mf) -Force
    }
}

# 5. Optional HKCU Run startup entry (per-user interactive session only, never HKLM / Session 0)
$RunKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
if ($EnableStartup) {
    if (-not (Test-Path $RunKeyPath)) {
        New-Item -Path $RunKeyPath -Force | Out-Null
    }
    $AgentInstalledExe = Join-Path $BinDir "aiagent-device.exe"
    $StartupCommand = "`"$AgentInstalledExe`" --mode headless"
    Set-ItemProperty -Path $RunKeyPath -Name "AiAgentDeviceService" -Value $StartupCommand
    Write-Host "[install-user] Registered per-user interactive startup entry: HKCU\...\Run\AiAgentDeviceService = $StartupCommand"
}

# 5b. Automatic per-user Native Messaging Host registration (Chrome / Edge / Brave — strictly HKCU)
# Always includes the pre-pinned Extension ID from chrome-extension/manifest.json so users never
# have to copy-paste 32-char IDs or re-run install-user.ps1 manually.
$NormalizedExtIds = @($DefaultChromeExtensionId)
foreach ($rawEntry in $ChromeExtensionIds) {
    if ([string]::IsNullOrWhiteSpace($rawEntry)) { continue }
    foreach ($part in ($rawEntry -split ",")) {
        $id = $part.Trim().ToLowerInvariant()
        if ($id -match '^[a-p]{32}$') {
            $NormalizedExtIds += $id
        } elseif (-not [string]::IsNullOrWhiteSpace($id)) {
            throw "Invalid Chrome/Edge extension ID '$id' (expected 32 lowercase letters a-p)."
        }
    }
}
$NormalizedExtIds = @($NormalizedExtIds | Select-Object -Unique)
$ChromeHostInstalledExe = Join-Path $BinDir "aiagent-chrome-host.exe"
if ($NormalizedExtIds.Count -gt 0 -and (Test-Path $ChromeHostInstalledExe)) {
    $NmDir = Join-Path $InstallDir "native-messaging"
    New-Item -ItemType Directory -Force -Path $NmDir | Out-Null
    $NmHostAbs = [System.IO.Path]::GetFullPath($ChromeHostInstalledExe)
    $NmManifestPath = [System.IO.Path]::GetFullPath((Join-Path $NmDir "dev.choko510.aiagent.chrome_bridge.json"))
    $NmArgs = @("--write-manifest", "--host-path", $NmHostAbs, "--output", $NmManifestPath)
    foreach ($id in $NormalizedExtIds) {
        $NmArgs += @("--extension-id", $id)
    }
    & $ChromeHostInstalledExe @NmArgs
    if ($LASTEXITCODE -ne 0) {
        throw "aiagent-chrome-host.exe --write-manifest failed with exit code $LASTEXITCODE"
    }
    $BrowserNmKeys = @(
        "HKCU:\Software\Google\Chrome\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge",
        "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge",
        "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\dev.choko510.aiagent.chrome_bridge"
    )
    foreach ($regKey in $BrowserNmKeys) {
        New-Item -Path $regKey -Force | Out-Null
        Set-ItemProperty -Path $regKey -Name "(Default)" -Value $NmManifestPath
    }
    Write-Host "[install-user] Registered per-user Native Messaging Host (Chrome / Edge / Brave): $NmManifestPath"
    Write-Host "[install-user] Browser extension folder (drag & drop onto chrome://extensions or edge://extensions): $ChromeExtDst"
}

# 6. Create per-user Start Menu shortcut if APPDATA is available
if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
    try {
        $ProgramsDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
        if (Test-Path $ProgramsDir) {
            $ShortcutPath = Join-Path $ProgramsDir "AI Agent.lnk"
            $WshShell = New-Object -ComObject WScript.Shell
            $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
            $Shortcut.TargetPath = Join-Path $BinDir "aiagent.exe"
            $Shortcut.WorkingDirectory = $BinDir
            $Shortcut.Description = "aiagent-md Unified Windows Client"
            $Shortcut.Save()
            Write-Host "[install-user] Created per-user Start Menu shortcut: $ShortcutPath"
        }
    } catch {
        Write-Warning "[install-user] Skipped Start Menu shortcut creation: $_"
    }
}

Write-Host "[install-user] Installation/upgrade complete. Existing user data in $DataDir preserved."
Write-Host "[install-user] GUI binary   : $(Join-Path $BinDir 'aiagent.exe')"
Write-Host "[install-user] Agent binary : $(Join-Path $BinDir 'aiagent-device.exe')"

if ($OpenExtensionFolder -and (Test-Path $ChromeExtDst)) {
    Write-Host "[install-user] Opening browser extension folder in Explorer..."
    Start-Process -FilePath "explorer.exe" -ArgumentList @($ChromeExtDst)
}

if ($LaunchAfterInstall) {
    Write-Host "[install-user] Launching aiagent.exe..."
    Start-Process -FilePath (Join-Path $BinDir "aiagent.exe") -WorkingDirectory $BinDir
}
