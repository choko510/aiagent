[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$TargetDir = $env:CARGO_TARGET_DIR,
    [string]$OutDir = "",
    [string]$SigningCertPath = $env:WINDOWS_SIGNING_CERT_PATH,
    [string]$SigningCertThumbprint = $env:WINDOWS_SIGNING_CERT_THUMBPRINT
)

$ErrorActionPreference = "Stop"

# Resolve paths relative to client/windows/packaging/
$PackagingDir = $PSScriptRoot
$WorkspaceRoot = (Resolve-Path (Join-Path $PackagingDir "..\..")).Path
$RepoRoot = (Resolve-Path (Join-Path $WorkspaceRoot "..")).Path
$ManifestPath = Join-Path $WorkspaceRoot "Cargo.toml"
$CargoLockPath = Join-Path $WorkspaceRoot "Cargo.lock"
$TauriManifestPath = Join-Path $WorkspaceRoot "tauri\Cargo.toml"
$TauriLockPath = Join-Path $WorkspaceRoot "tauri\Cargo.lock"
$TauriDistIndex = Join-Path $WorkspaceRoot "tauri\dist\index.html"

if ([string]::IsNullOrWhiteSpace($Target)) {
    $Target = "x86_64-pc-windows-msvc"
}
if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $TargetDir = Join-Path $WorkspaceRoot "target"
}

$Arch = switch -Regex ($Target) {
    "^aarch64-" { "arm64" }
    "^x86_64-"  { "x86_64" }
    "^i686-"    { "x86" }
    default     { "x86_64" }
}

$IpcProtocolVersion = 1

# Resolve release executables for GUI (aiagent-tauri), Device Agent (aiagent-device-service), and Chrome Native Host
$GuiExeCandidates = @(
    (Join-Path $WorkspaceRoot "tauri\target\$Target\release\aiagent-tauri.exe"),
    (Join-Path $TargetDir "$Target\release\aiagent-tauri.exe")
)
$AgentExeCandidates = @(
    (Join-Path $TargetDir "$Target\release\aiagent-device.exe")
)
$ChromeHostExeCandidates = @(
    (Join-Path $TargetDir "$Target\release\aiagent-chrome-host.exe")
)

if (-not $SkipBuild) {
    if (-not (Test-Path $TauriDistIndex)) {
        throw "Missing Web/WASM bundle at $TauriDistIndex. Build it first via: bash client/scripts/build-web-wasm.sh --out-dir client/tauri/dist"
    }
    Write-Host "[package-unified-windows] Building unified Windows release binaries (target=$Target)..."
    Write-Host "[package-unified-windows]   1/2 aiagent-tauri -> aiagent.exe (Tauri v2 unified WebView2 shell)"
    & cargo build --release --locked --target $Target --bin aiagent-tauri --manifest-path $TauriManifestPath
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --target $Target --bin aiagent-tauri --manifest-path $TauriManifestPath failed with exit code $LASTEXITCODE"
    }

    Write-Host "[package-unified-windows]   2/2 aiagent-device-service -> aiagent-device.exe + aiagent-chrome-host.exe"
    & cargo build --release --locked --target $Target -p aiagent-device-service --bin aiagent-device --bin aiagent-chrome-host --manifest-path $ManifestPath
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --target $Target -p aiagent-device-service --bin aiagent-device --bin aiagent-chrome-host failed with exit code $LASTEXITCODE"
    }
}

$GuiSourceExe = $GuiExeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $GuiSourceExe) {
    throw "GUI release binary not found. Checked: $($GuiExeCandidates -join ', ')"
}

$AgentSourceExe = $AgentExeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $AgentSourceExe) {
    throw "Device Agent release binary not found. Checked: $($AgentExeCandidates -join ', ')"
}

$ChromeHostSourceExe = $ChromeHostExeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $ChromeHostSourceExe) {
    throw "Chrome Native Messaging Host release binary not found. Checked: $($ChromeHostExeCandidates -join ', ')"
}

$ChromeExtSourceDir = Join-Path $WorkspaceRoot "windows\chrome-extension"
if (-not (Test-Path $ChromeExtSourceDir)) {
    throw "Chrome extension directory not found at $ChromeExtSourceDir"
}

if (-not (Test-Path $CargoLockPath)) {
    throw "Cargo.lock not found at $CargoLockPath"
}
if (-not (Test-Path $TauriLockPath)) {
    throw "Tauri Cargo.lock not found at $TauriLockPath"
}

# Resolve workspace crate versions and Git SHA (merge client/ and client/tauri/ workspaces)
Write-Host "[package-unified-windows] Resolving versions, Git SHA, and cargo metadata..."
$MetaJson = & cargo metadata --format-version 1 --locked --manifest-path $ManifestPath
if ($LASTEXITCODE -ne 0) {
    throw "cargo metadata (client) failed with exit code $LASTEXITCODE"
}
$Meta = $MetaJson | ConvertFrom-Json

$TauriMetaJson = & cargo metadata --format-version 1 --locked --manifest-path $TauriManifestPath
if ($LASTEXITCODE -ne 0) {
    throw "cargo metadata (client/tauri) failed with exit code $LASTEXITCODE"
}
$TauriMeta = $TauriMetaJson | ConvertFrom-Json

$AllMetaPackages = @()
$SeenMetaKeys = @{}
foreach ($pkg in @($Meta.packages) + @($TauriMeta.packages)) {
    $k = "$($pkg.name)@$($pkg.version)"
    if (-not $SeenMetaKeys.ContainsKey($k)) {
        $SeenMetaKeys[$k] = $true
        $AllMetaPackages += $pkg
    }
}

$GuiPkg = $TauriMeta.packages | Where-Object { $_.name -eq "aiagent-tauri" } | Select-Object -First 1
$AgentPkg = $Meta.packages | Where-Object { $_.name -eq "aiagent-device-service" } | Select-Object -First 1
$IpcPkg = $Meta.packages | Where-Object { $_.name -eq "aiagent-device-ipc" } | Select-Object -First 1
$BridgePkg = $Meta.packages | Where-Object { $_.name -eq "client-device-bridge" } | Select-Object -First 1

$GuiVersion = if ($GuiPkg -and $GuiPkg.version) { $GuiPkg.version } else { "0.1.0" }
$AgentVersion = if ($AgentPkg -and $AgentPkg.version) { $AgentPkg.version } else { "0.1.0" }
$IpcCrateVersion = if ($IpcPkg -and $IpcPkg.version) { $IpcPkg.version } else { "0.1.0" }
$BridgeCrateVersion = if ($BridgePkg -and $BridgePkg.version) { $BridgePkg.version } else { "0.1.0" }

$GitShaShort = "unknown"
$GitShaFull = "unknown"
try {
    $shaShort = (& git -C $RepoRoot rev-parse --short=12 HEAD 2>$null)
    $shaFull = (& git -C $RepoRoot rev-parse HEAD 2>$null)
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($shaShort)) {
        $GitShaShort = $shaShort.Trim()
        $GitShaFull = $shaFull.Trim()
    }
} catch {
    $GitShaShort = "unknown"
    $GitShaFull = "unknown"
}

$BuildTimestampUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$DistRoot = if ([string]::IsNullOrWhiteSpace($OutDir)) { Join-Path $WorkspaceRoot "dist" } else { $OutDir }
$PackageBaseName = "aiagent-windows-$Arch"
$StageDir = Join-Path $DistRoot $PackageBaseName
$PortableZip = Join-Path $DistRoot "$PackageBaseName.zip"

if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

# 1. Stage unified executables, Chrome extension & per-user install/uninstall scripts
$StagedGuiExe = Join-Path $StageDir "aiagent.exe"
$StagedAgentExe = Join-Path $StageDir "aiagent-device.exe"
$StagedChromeHostExe = Join-Path $StageDir "aiagent-chrome-host.exe"
Copy-Item -Path $GuiSourceExe -Destination $StagedGuiExe -Force
Copy-Item -Path $AgentSourceExe -Destination $StagedAgentExe -Force
Copy-Item -Path $ChromeHostSourceExe -Destination $StagedChromeHostExe -Force
Copy-Item -Path $ChromeExtSourceDir -Destination (Join-Path $StageDir "chrome-extension") -Recurse -Force

$InstallScriptSrc = Join-Path $PackagingDir "install-user.ps1"
$UninstallScriptSrc = Join-Path $PackagingDir "uninstall-user.ps1"
if (-not (Test-Path $InstallScriptSrc)) {
    throw "Missing required per-user installer script: $InstallScriptSrc"
}
if (-not (Test-Path $UninstallScriptSrc)) {
    throw "Missing required per-user uninstaller script: $UninstallScriptSrc"
}
Copy-Item -Path $InstallScriptSrc -Destination (Join-Path $StageDir "install-user.ps1") -Force
Copy-Item -Path $UninstallScriptSrc -Destination (Join-Path $StageDir "uninstall-user.ps1") -Force

# 2. Code signing check (never spoof unsigned as signed)
$SigningStatus = "UNSIGNED_LOCAL_TEST_ONLY"
$SigningDetail = "No code-signing certificate configured; binaries are unsigned and restricted to local test/evaluation."
$SignTool = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
if ($SignTool -and (-not [string]::IsNullOrWhiteSpace($SigningCertPath) -or -not [string]::IsNullOrWhiteSpace($SigningCertThumbprint))) {
    Write-Host "[package-unified-windows] Signing unified executables with signtool.exe..."
    foreach ($exe in @($StagedGuiExe, $StagedAgentExe, $StagedChromeHostExe)) {
        if (-not [string]::IsNullOrWhiteSpace($SigningCertThumbprint)) {
            & $SignTool.Source sign /fd SHA256 /sha1 $SigningCertThumbprint /tr http://timestamp.digicert.com /td SHA256 $exe
        } else {
            & $SignTool.Source sign /fd SHA256 /f $SigningCertPath /tr http://timestamp.digicert.com /td SHA256 $exe
        }
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed on $exe with exit code $LASTEXITCODE"
        }
    }
    $SigningStatus = "SIGNED"
    $SigningDetail = "Authenticode SHA256 signature applied to aiagent.exe, aiagent-device.exe, and aiagent-chrome-host.exe."
} else {
    Write-Host "[package-unified-windows] SIGNING_STATUS=UNSIGNED_LOCAL_TEST_ONLY (no signing key configured; leaving binaries unsigned)"
}

# Compute binary hashes for manifest.json
$GuiSha256 = (Get-FileHash -Path $StagedGuiExe -Algorithm SHA256).Hash.ToLowerInvariant()
$AgentSha256 = (Get-FileHash -Path $StagedAgentExe -Algorithm SHA256).Hash.ToLowerInvariant()
$ChromeHostSha256 = (Get-FileHash -Path $StagedChromeHostExe -Algorithm SHA256).Hash.ToLowerInvariant()

# 3. Generate version-compatibility manifest.json
Write-Host "[package-unified-windows] Generating manifest.json (IPC_PROTOCOL_VERSION=$IpcProtocolVersion)..."
$ManifestObj = [ordered]@{
    schema_version       = "1.0"
    package_name         = $PackageBaseName
    architecture         = $Arch
    target_triple        = $Target
    build_timestamp_utc  = $BuildTimestampUtc
    git_sha              = $GitShaFull
    git_sha_short        = $GitShaShort
    signing_status       = $SigningStatus
    signing_detail       = $SigningDetail
    install_scope        = "per_user_non_admin"
    default_install_dir  = "%LOCALAPPDATA%\aiagent"
    requires_elevation   = $false
    session_0_service    = $false
    ipc_protocol_version = $IpcProtocolVersion
    components           = [ordered]@{
        gui = [ordered]@{
            binary   = "aiagent.exe"
            crate    = "aiagent-tauri"
            version  = $GuiVersion
            renderer = "webview2"
            sha256   = $GuiSha256
        }
        device_agent = [ordered]@{
            binary  = "aiagent-device.exe"
            crate   = "aiagent-device-service"
            version = $AgentVersion
            sha256  = $AgentSha256
        }
        chrome_host = [ordered]@{
            binary  = "aiagent-chrome-host.exe"
            crate   = "aiagent-device-service"
            version = $AgentVersion
            sha256  = $ChromeHostSha256
        }
        ipc_protocol = [ordered]@{
            crate            = "aiagent-device-ipc"
            version          = $IpcCrateVersion
            protocol_version = $IpcProtocolVersion
            transport        = "windows_named_pipe_owner_sid_dacl"
        }
    }
    compatibility        = [ordered]@{
        gui_version_pin      = $GuiVersion
        agent_version_pin    = $AgentVersion
        ipc_protocol_version = $IpcProtocolVersion
        fail_closed_mismatch = $true
    }
}
$PackageManifestPath = Join-Path $StageDir "manifest.json"
$ManifestObj | ConvertTo-Json -Depth 8 | Set-Content -Path $PackageManifestPath -Encoding UTF8

# 4. Parse Cargo.lock (client + client/tauri) + cargo metadata -> CycloneDX 1.5 JSON SBOM (sbom.cdx.json)
Write-Host "[package-unified-windows] Generating CycloneDX 1.5 JSON SBOM from client/Cargo.lock & client/tauri/Cargo.lock..."
$MetaByKey = @{}
foreach ($pkg in $AllMetaPackages) {
    $key = "$($pkg.name)@$($pkg.version)"
    $MetaByKey[$key] = $pkg
}

$LockPackages = @()
$SeenLockKeys = @{}
foreach ($lockFile in @($CargoLockPath, $TauriLockPath)) {
    $LockLines = Get-Content -Path $lockFile -Encoding UTF8
    $CurrentPkg = $null
    foreach ($line in $LockLines) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "[[package]]") {
            if ($null -ne $CurrentPkg -and -not [string]::IsNullOrWhiteSpace($CurrentPkg.name)) {
                $lk = "$($CurrentPkg.name)@$($CurrentPkg.version)"
                if (-not $SeenLockKeys.ContainsKey($lk)) {
                    $SeenLockKeys[$lk] = $true
                    $LockPackages += $CurrentPkg
                }
            }
            $CurrentPkg = @{
                name     = ""
                version  = ""
                source   = ""
                checksum = ""
            }
            continue
        }
        if ($null -eq $CurrentPkg) { continue }
        if ($trimmed -match '^name\s*=\s*"([^"]+)"') {
            $CurrentPkg.name = $Matches[1]
        } elseif ($trimmed -match '^version\s*=\s*"([^"]+)"') {
            $CurrentPkg.version = $Matches[1]
        } elseif ($trimmed -match '^source\s*=\s*"([^"]+)"') {
            $CurrentPkg.source = $Matches[1]
        } elseif ($trimmed -match '^checksum\s*=\s*"([^"]+)"') {
            $CurrentPkg.checksum = $Matches[1]
        }
    }
    if ($null -ne $CurrentPkg -and -not [string]::IsNullOrWhiteSpace($CurrentPkg.name)) {
        $lk = "$($CurrentPkg.name)@$($CurrentPkg.version)"
        if (-not $SeenLockKeys.ContainsKey($lk)) {
            $SeenLockKeys[$lk] = $true
            $LockPackages += $CurrentPkg
        }
    }
}

$CdxComponents = @()
foreach ($lp in $LockPackages) {
    if ([string]::IsNullOrWhiteSpace($lp.name)) { continue }
    $key = "$($lp.name)@$($lp.version)"
    $metaPkg = $MetaByKey[$key]

    $comp = [ordered]@{
        type      = "library"
        "bom-ref" = "pkg:cargo/$($lp.name)@$($lp.version)"
        name      = $lp.name
        version   = $lp.version
        purl      = "pkg:cargo/$($lp.name)@$($lp.version)"
    }

    if (-not [string]::IsNullOrWhiteSpace($lp.checksum)) {
        $comp["hashes"] = @(
            [ordered]@{
                alg     = "SHA-256"
                content = $lp.checksum
            }
        )
    }
    if ($metaPkg -and -not [string]::IsNullOrWhiteSpace($metaPkg.license)) {
        $comp["licenses"] = @(
            [ordered]@{
                expression = $metaPkg.license
            }
        )
    }
    if ($metaPkg -and -not [string]::IsNullOrWhiteSpace($metaPkg.repository)) {
        $comp["externalReferences"] = @(
            [ordered]@{
                type = "vcs"
                url  = $metaPkg.repository
            }
        )
    }
    $CdxComponents += $comp
}

$SbomCdx = [ordered]@{
    bomFormat    = "CycloneDX"
    specVersion  = "1.5"
    serialNumber = "urn:uuid:$([guid]::NewGuid().ToString())"
    version      = 1
    metadata     = [ordered]@{
        timestamp = $BuildTimestampUtc
        tools     = @(
            [ordered]@{
                vendor  = "aiagent-md"
                name    = "package-unified-windows.ps1"
                version = $GuiVersion
            }
        )
        component = [ordered]@{
            type        = "application"
            "bom-ref"   = "pkg:cargo/aiagent-windows-unified@$GuiVersion"
            name        = $PackageBaseName
            version     = $GuiVersion
            description = "aiagent-md Unified Windows Native Client (aiagent.exe + aiagent-device.exe + aiagent-chrome-host.exe)"
            properties  = @(
                [ordered]@{ name = "git_sha"; value = $GitShaFull },
                [ordered]@{ name = "target"; value = $Target },
                [ordered]@{ name = "arch"; value = $Arch },
                [ordered]@{ name = "renderer"; value = "webview2" },
                [ordered]@{ name = "gui_version"; value = $GuiVersion },
                [ordered]@{ name = "agent_version"; value = $AgentVersion },
                [ordered]@{ name = "ipc_protocol_version"; value = "$IpcProtocolVersion" },
                [ordered]@{ name = "SIGNING_STATUS"; value = $SigningStatus }
            )
        }
    }
    components   = $CdxComponents
}

$SbomPath = Join-Path $StageDir "sbom.cdx.json"
$SbomCdx | ConvertTo-Json -Depth 8 | Set-Content -Path $SbomPath -Encoding UTF8

# 5. Generate THIRD_PARTY_LICENSES.txt
Write-Host "[package-unified-windows] Generating THIRD_PARTY_LICENSES.txt..."
$LicenseLines = @(
    "aiagent-md Unified Windows Client - Third-Party Licenses",
    "========================================================",
    "GUI Version: $GuiVersion (aiagent-tauri -> aiagent.exe)",
    "Agent Version: $AgentVersion (aiagent-device-service -> aiagent-device.exe, aiagent-chrome-host.exe)",
    "IPC Protocol Version: $IpcProtocolVersion",
    "Git SHA: $GitShaFull",
    "Generated (UTC): $BuildTimestampUtc",
    "Total Resolved Packages: $($AllMetaPackages.Count)",
    ""
)
$SortedPkgs = $AllMetaPackages | Sort-Object -Property name, version
foreach ($pkg in $SortedPkgs) {
    $lic = if ([string]::IsNullOrWhiteSpace($pkg.license)) { "UNKNOWN" } else { $pkg.license }
    $repo = if ([string]::IsNullOrWhiteSpace($pkg.repository)) { "-" } else { $pkg.repository }
    $LicenseLines += "$($pkg.name) $($pkg.version) | License: $lic | Repo: $repo"
}
$LicensesPath = Join-Path $StageDir "THIRD_PARTY_LICENSES.txt"
Set-Content -Path $LicensesPath -Value ($LicenseLines -join "`r`n") -Encoding UTF8

# 6. Generate BUILD-METADATA.txt & README-WINDOWS.txt
$BuildMetaPath = Join-Path $StageDir "BUILD-METADATA.txt"
$BuildMetaContent = @"
PACKAGE_NAME=$PackageBaseName
GUI_CRATE=aiagent-tauri
GUI_BINARY=aiagent.exe
GUI_VERSION=$GuiVersion
AGENT_CRATE=aiagent-device-service
AGENT_BINARY=aiagent-device.exe
CHROME_HOST_BINARY=aiagent-chrome-host.exe
AGENT_VERSION=$AgentVersion
IPC_PROTOCOL_VERSION=$IpcProtocolVersion
GIT_SHA=$GitShaFull
GIT_SHA_SHORT=$GitShaShort
TARGET=$Target
ARCH=$Arch
RENDERER=webview2
BUILD_TIMESTAMP_UTC=$BuildTimestampUtc
SIGNING_STATUS=$SigningStatus
SIGNING_DETAIL=$SigningDetail
INSTALL_SCOPE=per_user_non_admin
DEFAULT_INSTALL_DIR=%LOCALAPPDATA%\aiagent
SBOM_FORMAT=CycloneDX-1.5-JSON
SBOM_FILE=sbom.cdx.json
MANIFEST_FILE=manifest.json
LICENSES_FILE=THIRD_PARTY_LICENSES.txt
"@
Set-Content -Path $BuildMetaPath -Value $BuildMetaContent -Encoding UTF8

$ReadmePath = Join-Path $StageDir "README-WINDOWS.txt"
$ReadmeContent = @"
aiagent-md — Unified Windows Native Client (Portable & Per-User Installer)
==========================================================================

GUI Binary    : aiagent.exe (aiagent-tauri v$GuiVersion, Tauri v2 WebView2 unified shell)
Device Agent  : aiagent-device.exe (aiagent-device-service v$AgentVersion, per-user Local Device Agent)
Chrome Host   : aiagent-chrome-host.exe (per-user Native Messaging Host for Chrome / Edge / Brave)
IPC Protocol  : IPC_PROTOCOL_VERSION=$IpcProtocolVersion (Windows Named Pipe with owner-SID DACL)
Target / Arch : $Target ($Arch)
Git SHA       : $GitShaShort ($GitShaFull)
SIGNING_STATUS=$SigningStatus
Detail        : $SigningDetail

Security & Architecture:
- Unified UI: aiagent.exe embeds the Rust/WASM Web UI inside a Tauri v2 WebView2 shell and
  proxies API/SSE/WebSocket traffic through an ephemeral, Host/Origin/token-authenticated
  loopback proxy to the configured backend server (requires Microsoft Edge WebView2 Runtime,
  preinstalled on Windows 11 and modern Windows 10).
- Local Device Agent: aiagent-device.exe (execution engine, DPAPI secrets, SQLite journal)
  binds a per-user owner-SID-restricted Windows Named Pipe.
- Per-user installation under %LOCALAPPDATA%\aiagent. Never requires Administrator elevation
  and NEVER installs a Session 0 SYSTEM Windows Service.
- Real driver I/O is OFF by default until explicit local consent, Cloud Grant, and StartPermit.
- If SIGNING_STATUS=UNSIGNED_LOCAL_TEST_ONLY, this package is for local testing/evaluation only.

Per-User Install / Upgrade:
  powershell -ExecutionPolicy Bypass -File .\install-user.ps1
  powershell -ExecutionPolicy Bypass -File .\install-user.ps1 -EnableStartup
  powershell -ExecutionPolicy Bypass -File .\install-user.ps1 -ChromeExtensionIds "<32-char-id>"

Per-User Uninstall (preserves %LOCALAPPDATA%\aiagent user data by default):
  powershell -ExecutionPolicy Bypass -File .\uninstall-user.ps1
  powershell -ExecutionPolicy Bypass -File .\uninstall-user.ps1 -PurgeData

Direct Portable Usage:
  .\aiagent.exe                                # Launch Spaces V8 UI and silently auto-start sibling aiagent-device.exe (--mode unified)
  .\aiagent-device.exe --mode unified          # Start Local Device Agent for unified GUI session (no console window in release builds)
  .\aiagent-device.exe --mode headless         # Start Local Device Agent in background headless mode

Notes:
- Set AIAGENT_NO_DEVICE_AGENT=1 before launching aiagent.exe to disable automatic startup of aiagent-device.exe.
- If lifecycle mode is explicitly persisted as ui_only, auto-launched aiagent-device.exe exits immediately.
- Closing the primary aiagent.exe window gracefully stops auto-launched aiagent-device.exe unless background persistence is enabled (running multiple aiagent.exe windows simultaneously is not supported for shared daemon lifetime).
- Release aiagent-device.exe uses the Windows GUI subsystem so no console window flashes; redirect stderr (2>&1) when troubleshooting CLI flags.
"@
Set-Content -Path $ReadmePath -Value $ReadmeContent -Encoding UTF8

# 7. Generate SHA256SUMS.txt (files inside stage dir first, then archive)
$ShaPath = Join-Path $StageDir "SHA256SUMS.txt"
$FilesToHash = @(
    "aiagent.exe",
    "aiagent-device.exe",
    "aiagent-chrome-host.exe",
    "manifest.json",
    "install-user.ps1",
    "uninstall-user.ps1",
    "sbom.cdx.json",
    "THIRD_PARTY_LICENSES.txt",
    "BUILD-METADATA.txt",
    "README-WINDOWS.txt"
)
$HashLines = @("# SIGNING_STATUS=$SigningStatus | GUI=$GuiVersion | AGENT=$AgentVersion | IPC_PROTOCOL_VERSION=$IpcProtocolVersion | GIT_SHA=$GitShaFull")
foreach ($fname in $FilesToHash) {
    $fpath = Join-Path $StageDir $fname
    $h = Get-FileHash -Path $fpath -Algorithm SHA256
    $HashLines += "$($h.Hash.ToLowerInvariant())  $fname"
}
Set-Content -Path $ShaPath -Value ($HashLines -join "`r`n") -Encoding UTF8

# 8. Create unified portable ZIP (aiagent-windows-<arch>.zip)
if (Test-Path $PortableZip) {
    Remove-Item -Force $PortableZip
}
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $PortableZip -Force

$ZipHash = (Get-FileHash -Path $PortableZip -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipShaPath = "$PortableZip.sha256"
Set-Content -Path $ZipShaPath -Value "$ZipHash  $(Split-Path -Leaf $PortableZip)" -Encoding UTF8

$GuiSizeBytes = (Get-Item $StagedGuiExe).Length
$AgentSizeBytes = (Get-Item $StagedAgentExe).Length
$ChromeHostSizeBytes = (Get-Item $StagedChromeHostExe).Length
$ZipSizeBytes = (Get-Item $PortableZip).Length

Write-Host "[package-unified-windows] Staged bundle       : $StageDir"
Write-Host "[package-unified-windows] Portable zip        : $PortableZip ($([math]::Round($ZipSizeBytes / 1MB, 3)) MiB)"
Write-Host "[package-unified-windows] aiagent.exe         : $GuiSizeBytes bytes ($([math]::Round($GuiSizeBytes / 1MB, 3)) MiB)"
Write-Host "[package-unified-windows] aiagent-device      : $AgentSizeBytes bytes ($([math]::Round($AgentSizeBytes / 1MB, 3)) MiB)"
Write-Host "[package-unified-windows] aiagent-chrome-host : $ChromeHostSizeBytes bytes ($([math]::Round($ChromeHostSizeBytes / 1MB, 3)) MiB)"
Write-Host "[package-unified-windows] SIGNING_STATUS=$SigningStatus"
Write-Host "[package-unified-windows] ZIP SHA-256         : $ZipHash"
Get-Content $ShaPath | ForEach-Object { Write-Host "  $_" }
