<#
.SYNOPSIS
  Docker-first Cold Bootstrap & Lifecycle Helper for Windows 11 + WSL2 / Docker Desktop (D4-C, D5-A, R1-03, R1-08, R2-05, R2-07).
.DESCRIPTION
  Verifies WSL2, detects Docker Desktop vs WSL2 Docker Engine, displays and enforces the active
  Docker Context (rejecting DOCKER_HOST vs DOCKER_CONTEXT conflicts), verifies Linux Container Mode,
  safely quotes paths with spaces or non-ASCII/Japanese characters, locks down secret file ACLs so
  secrets are never world-readable, persists deployment configuration in
  `deploy/compose/.aiagent-deploy.json`, and runs the non-circular Cold Bootstrap & operator
  lifecycle (`doctor`, `bootstrap`, `install`, `start`, `stop`, `restart`, `status`, `logs`,
  `update`, `backup`, `restore`, `attest-renew`, `renew-schedule`) with strict non-zero exit codes.
.EXAMPLE
  .\deploy\scripts\install.ps1 -Action doctor
  .\deploy\scripts\install.ps1 -Action install -Profile standard-4g -Port 8080
  .\deploy\scripts\install.ps1 -Action start
#>
[CmdletBinding()]
param(
    [ValidateSet("doctor", "bootstrap", "install", "start", "stop", "restart", "status", "logs", "update", "backup", "restore", "attest-renew", "attest-drift-check", "renew-schedule")]
    [string]$Action = "doctor",

    [ValidateSet("", "core-2g", "standard-4g", "expanded-8g")]
    [string]$Profile = "",

    [ValidateSet("", "docker")]
    [string]$Mode = "",

    [string]$Project = "",
    [string]$DockerContext = "",
    [string]$ImagePrefix = "",
    [string]$Tag = "",
    [int]$Port = 0,
    [switch]$BuildLocal,
    [switch]$DryRun,
    [switch]$NoStart,
    [switch]$NoAutoRenew,
    [ValidateSet("print", "install", "uninstall", "status")]
    [string]$ScheduleAction = "print",
    [int]$IntervalHours = 6,
    [int]$DriftIntervalMinutes = 1,
    [int]$MinRemainingSeconds = 7200,
    [string]$BackupFile = "",

    [ValidateSet("", "local_only", "cloudflare_tunnel", "tailscale", "reverse_proxy", "custom")]
    [string]$Ingress = "",
    [string]$PublicOrigin = "",
    [switch]$Interactive,
    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure UTF-8 I/O so paths containing Japanese or other non-ASCII characters are handled safely
try {
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
} catch {
    # Non-interactive hosts without console handles may not allow setting Console.OutputEncoding
}

function Invoke-ExternalChecked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$FailureMessage = "Command failed"
    )
    & $FilePath @Arguments
    $rc = $LASTEXITCODE
    if ($rc -ne 0) {
        throw "$FailureMessage (exit code $rc)"
    }
}

function Assert-SafeIdentifier {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Pattern
    )
    if ($Value -match '\.\.' -or $Value -match '[/\\]' -or ($Value -notmatch $Pattern)) {
        throw "Invalid $Name '$Value': contains disallowed characters or path traversal."
    }
}

function Protect-SecretsDirectoryAcl {
    param([Parameter(Mandatory = $true)][string]$SecretsPath)
    if (-not (Test-Path -LiteralPath $SecretsPath -PathType Container)) {
        return
    }
    $icacls = Get-Command icacls.exe -ErrorAction SilentlyContinue
    if (-not $icacls) {
        Write-Warning "[aiagent-win] icacls.exe not found; verify NTFS permissions on '$SecretsPath' manually so secrets are not world-readable."
        return
    }
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (-not $currentUser) {
        $currentUser = "$($env:USERDOMAIN)\$($env:USERNAME)"
    }
    # Remove inherited Users/Everyone ACLs and grant full control exclusively to current user + SYSTEM
    & $icacls.Source "$SecretsPath" /inheritance:r /grant:r "${currentUser}:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" /T /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restrict NTFS ACLs on secrets directory '$SecretsPath' (icacls exit code $LASTEXITCODE)."
    }
}

function Resolve-WslPath {
    param([Parameter(Mandatory = $true)][string]$WindowsPath)
    $wslPath = (& wsl wslpath -a -- "$WindowsPath" 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $wslPath) {
        throw "Failed to translate Windows path '$WindowsPath' for WSL."
    }
    return ($wslPath | Select-Object -First 1).Trim()
}

try {
    $RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
    $ComposeDir = Join-Path $RepoRoot "deploy\compose"
    $StateFile = Join-Path $ComposeDir ".aiagent-deploy.json"

    # Load persisted deployment state so lifecycle commands never drift from production/profile
    $SavedState = $null
    if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
        try {
            $SavedState = Get-Content -LiteralPath $StateFile -Raw -Encoding utf8 | ConvertFrom-Json
        } catch {
            throw "[aiagent-win] Corrupted deployment state file '$StateFile': $($_.Exception.Message)"
        }
    }

    # Precedence: explicit CLI args > saved .aiagent-deploy.json > environment variables > defaults
    $EffProfile = if ($Profile) { $Profile } elseif ($SavedState -and $SavedState.resourceProfile) { "$($SavedState.resourceProfile)" } elseif ($env:AIAGENT_RESOURCE_PROFILE) { $env:AIAGENT_RESOURCE_PROFILE } else { "standard-4g" }
    $EffMode = if ($Mode) { $Mode } elseif ($SavedState -and $SavedState.deploymentMode) { "$($SavedState.deploymentMode)" } elseif ($env:AIAGENT_DEPLOYMENT_MODE) { $env:AIAGENT_DEPLOYMENT_MODE } else { "docker" }
    $EffProject = if ($Project) { $Project } elseif ($SavedState -and $SavedState.composeProject) { "$($SavedState.composeProject)" } elseif ($env:AIAGENT_COMPOSE_PROJECT) { $env:AIAGENT_COMPOSE_PROJECT } else { "aiagent" }
    $EffContext = if ($DockerContext) { $DockerContext } elseif ($SavedState -and $SavedState.dockerContext) { "$($SavedState.dockerContext)" } elseif ($env:AIAGENT_DOCKER_CONTEXT) { $env:AIAGENT_DOCKER_CONTEXT } elseif ($env:DOCKER_CONTEXT) { $env:DOCKER_CONTEXT } else { "" }
    $EffImagePrefix = if ($ImagePrefix) { $ImagePrefix } elseif ($SavedState -and $SavedState.imagePrefix) { "$($SavedState.imagePrefix)" } elseif ($env:AIAGENT_IMAGE_PREFIX) { $env:AIAGENT_IMAGE_PREFIX } else { "aiagent" }
    $EffTag = if ($Tag) { $Tag } elseif ($SavedState -and $SavedState.imageTag) { "$($SavedState.imageTag)" } elseif ($env:TAG) { $env:TAG } else { "dev" }
    $EffPort = if ($Port -gt 0) { $Port } elseif ($SavedState -and $SavedState.port) { [int]$SavedState.port } elseif ($env:AIAGENT_PORT) { [int]$env:AIAGENT_PORT } else { 8080 }

    Assert-SafeIdentifier -Name "Project" -Value $EffProject -Pattern '^[a-z0-9][a-z0-9_-]{0,62}$'
    if ($EffContext) {
        Assert-SafeIdentifier -Name "DockerContext" -Value $EffContext -Pattern '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$'
    }
    if ($EffPort -lt 1 -or $EffPort -gt 65535) {
        throw "Invalid Port '$EffPort': must be between 1 and 65535."
    }

    # Refuse DOCKER_HOST vs DOCKER_CONTEXT conflict
    if ($env:DOCKER_HOST -and $EffContext -and $EffContext -ne "default") {
        throw "DOCKER_HOST ('$($env:DOCKER_HOST)') and DOCKER_CONTEXT ('$EffContext') are both set. Unset one to avoid targeting the wrong Docker Engine."
    }

    $ComposeBase = Join-Path $ComposeDir "compose.yaml"
    $OverlayName = "compose.$EffProfile.yaml"
    $ComposeOverlay = Join-Path $ComposeDir $OverlayName

    function Assert-DockerLinuxMode {
        $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
        if (-not $dockerCmd) {
            throw "docker CLI not found in PATH. Install Docker Desktop (Linux Containers) or Docker Engine inside WSL2."
        }

        $ctxArgs = @()
        if ($EffContext -and $EffContext -ne "default") {
            $ctxArgs = @("--context", $EffContext)
        }

        $activeCtxRaw = (& $dockerCmd.Source @ctxArgs context show 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to query active Docker context: $activeCtxRaw"
        }
        $activeCtx = ($activeCtxRaw | Select-Object -First 1).ToString().Trim()
        Write-Host "[aiagent-win] Active Docker Context: $activeCtx"

        $osTypeRaw = (& $dockerCmd.Source @ctxArgs info --format "{{.OSType}}" 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "Docker daemon is unreachable for context '$activeCtx': $osTypeRaw"
        }
        $osType = ($osTypeRaw | Select-Object -First 1).ToString().Trim().ToLower()
        if ($osType -ne "linux") {
            throw "Docker is running in '$osType' container mode. Switch Docker Desktop to Linux Containers mode."
        }

        $composeVerRaw = (& $dockerCmd.Source @ctxArgs compose version --short 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "Docker Compose v2 plugin is unavailable: $composeVerRaw"
        }
        $composeVer = ($composeVerRaw | Select-Object -First 1).ToString().Trim()
        Write-Host "[aiagent-win] Docker Compose: $composeVer (OSType=$osType)"

        $wslCmd = Get-Command wsl -ErrorAction SilentlyContinue
        if ($wslCmd) {
            & $wslCmd.Source --status *> $null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[aiagent-win] WSL2 runtime detected and healthy."
            } else {
                Write-Warning "[aiagent-win] WSL2 CLI found but 'wsl --status' returned exit code $LASTEXITCODE; verify Docker Desktop WSL2 backend."
            }
        } else {
            Write-Warning "[aiagent-win] WSL2 CLI not found; ensure Docker Desktop Linux VM is healthy."
        }
        return @{ DockerExe = $dockerCmd.Source; CtxArgs = $ctxArgs; ActiveContext = $activeCtx }
    }

    function Test-OpsPython {
        param([string]$Executable, [switch]$VersionOnly)
        try {
            & $Executable -c 'import sys; raise SystemExit(not ((3, 12) <= sys.version_info[:2] < (3, 14)))' *> $null
            if ($LASTEXITCODE -ne 0) { return $false }
            if ($VersionOnly) { return $true }
            & $Executable (Join-Path $PSScriptRoot "ops-host-probe.py") *> $null
            return ($LASTEXITCODE -eq 0)
        } catch {
            return $false
        }
    }

    function Resolve-PythonExe {
        param([switch]$VersionOnly)
        $versionCheck = $VersionOnly -or $DryRun
        $managedEnv = Join-Path $RepoRoot "backend\.ops-venv"
        $managedPy = Join-Path $managedEnv "Scripts\python.exe"
        $venvPy = Join-Path $RepoRoot "backend\.venv\Scripts\python.exe"
        $candidates = @($venvPy, $managedPy)
        foreach ($name in @("python3.12", "python3.13", "python", "python3")) {
            $cmd = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd -and $cmd.Source -notlike "*\Microsoft\WindowsApps\*") {
                $candidates += $cmd.Source
            }
        }
        $launcher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($launcher) {
            foreach ($version in @("-3.12", "-3.13")) {
                try {
                    $candidate = & $launcher.Source $version -c 'import sys; print(sys.executable)' 2>$null
                    if ($LASTEXITCODE -eq 0 -and $candidate) { $candidates += $candidate }
                } catch {
                    # Try the next installed version.
                }
            }
        }
        $basePy = $null
        foreach ($candidate in $candidates) {
            if ((Test-Path -LiteralPath $candidate -PathType Leaf) -and (Test-OpsPython $candidate -VersionOnly)) {
                if (-not $basePy) { $basePy = $candidate }
                if ($versionCheck -or (Test-OpsPython $candidate)) { return $candidate }
            }
        }
        if ($Action -in @("install", "bootstrap") -and -not $DryRun -and $env:AIAGENT_AUTO_PYTHON -ne "0") {
            $uvCmd = Get-Command uv -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($uvCmd) {
                $managedCompatible = (Test-Path -LiteralPath $managedPy) -and (Test-OpsPython $managedPy -VersionOnly)
                if (-not $managedCompatible) {
                    if (Test-Path -LiteralPath $managedEnv) {
                        throw "Existing '$managedEnv' has no supported Python. Inspect it before repairing it."
                    }
                    $targetPython = if ($basePy) { $basePy } else { "3.12" }
                    Write-Host "[aiagent-win] Provisioning Python at $managedEnv (system Python unchanged)."
                    & $uvCmd.Source venv --python $targetPython $managedEnv | Out-Host
                    if ($LASTEXITCODE -ne 0 -or -not (Test-OpsPython $managedPy -VersionOnly)) {
                        throw "uv failed to provision a supported Python interpreter."
                    }
                }
                $probe = Join-Path $PSScriptRoot "ops-host-probe.py"
                $requirement = & $managedPy $probe --requirement
                if ($LASTEXITCODE -ne 0 -or -not $requirement) {
                    throw "Unable to resolve the pinned host signing dependency."
                }
                & $uvCmd.Source pip install --python $managedPy $requirement | Out-Host
                if ($LASTEXITCODE -eq 0 -and (Test-OpsPython $managedPy)) { return $managedPy }
                throw "Failed Ed25519 signing dependency preflight; refusing to start Docker."
            }
        }
        throw "Python 3.12/3.13 and the pinned cryptography dependency are required. Install uv (https://docs.astral.sh/uv/) and retry -Action install."
    }

    function Invoke-AiagentOps {
        param([string[]]$OpsArgs)
        $opsScript = Join-Path $PSScriptRoot "aiagent-ops.py"
        if (-not (Test-Path -LiteralPath $opsScript -PathType Leaf)) {
            throw "Operator CLI script not found at '$opsScript'."
        }
        $versionOnly = $Action -in @("doctor", "stop", "logs") -or $OpsArgs -contains "--dry-run"
        $pyExe = Resolve-PythonExe -VersionOnly:$versionOnly
        & $pyExe "$opsScript" @OpsArgs
        $rc = $LASTEXITCODE
        if ($rc -ne 0) {
            throw "aiagent-ops failed with exit code $rc"
        }
    }

    function Get-RenewalTaskName {
        return "AIAgentAttestationRenew-$EffProject"
    }

    function Get-DriftTaskName {
        return "AIAgentAttestationDrift-$EffProject"
    }

    function Register-RenewalScheduledTask {
        param([string]$EffectiveContext = "default", [string]$DeploymentIdentity = "")
        if ($IntervalHours -lt 1 -or $IntervalHours -gt 24) {
            throw "Invalid IntervalHours '$IntervalHours': must be between 1 and 24."
        }
        if ($DriftIntervalMinutes -lt 1 -or $DriftIntervalMinutes -gt 60) {
            throw "Invalid DriftIntervalMinutes '$DriftIntervalMinutes': must be between 1 and 60."
        }
        $taskName = Get-RenewalTaskName
        $driftTaskName = Get-DriftTaskName
        $pyExe = Resolve-PythonExe
        $opsScript = Join-Path $PSScriptRoot "aiagent-ops.py"
        $argList = @(
            "`"$opsScript`"",
            "attest-renew",
            "--repo-root", "`"$RepoRoot`"",
            "--project", $EffProject,
            "--docker-context", $EffectiveContext
        )
        if ($DeploymentIdentity) {
            $argList += @("--expected-deployment-identity", $DeploymentIdentity)
        }
        $argList += @("--min-remaining-seconds", "$MinRemainingSeconds")
        $argString = ($argList -join " ")

        $driftArgList = @(
            "`"$opsScript`"",
            "attest-drift-check",
            "--repo-root", "`"$RepoRoot`"",
            "--project", $EffProject,
            "--docker-context", $EffectiveContext
        )
        if ($DeploymentIdentity) {
            $driftArgList += @("--expected-deployment-identity", $DeploymentIdentity)
        }
        $driftArgString = ($driftArgList -join " ")

        if ($DryRun) {
            Write-Host "[aiagent-win] [dry-run] Would register ScheduledTask '$taskName' every ${IntervalHours}h: $pyExe $argString"
            Write-Host "[aiagent-win] [dry-run] Would register ScheduledTask '$driftTaskName' every ${DriftIntervalMinutes}m: $pyExe $driftArgString"
            return
        }
        $actionObj = New-ScheduledTaskAction -Execute $pyExe -Argument $argString -WorkingDirectory $RepoRoot
        $triggerObj = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Hours $IntervalHours)
        Register-ScheduledTask -TaskName $taskName -Action $actionObj -Trigger $triggerObj -Description "Periodic aiagent-md Docker isolation attestation renewal ($EffProject)" -Force | Out-Null

        $driftActionObj = New-ScheduledTaskAction -Execute $pyExe -Argument $driftArgString -WorkingDirectory $RepoRoot
        $driftTriggerObj = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes $DriftIntervalMinutes)
        Register-ScheduledTask -TaskName $driftTaskName -Action $driftActionObj -Trigger $driftTriggerObj -Description "High-frequency aiagent-md Docker attestation drift check ($EffProject)" -Force | Out-Null
        Write-Host "[aiagent-win] Registered ScheduledTasks '$taskName' (${IntervalHours}h) and '$driftTaskName' (${DriftIntervalMinutes}m)."
    }

    function Unregister-RenewalScheduledTask {
        $taskName = Get-RenewalTaskName
        $driftTaskName = Get-DriftTaskName
        if ($DryRun) {
            Write-Host "[aiagent-win] [dry-run] Would unregister ScheduledTasks '$taskName' and '$driftTaskName'"
            return
        }
        foreach ($name in @($taskName, $driftTaskName)) {
            $existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            if ($existing) {
                Unregister-ScheduledTask -TaskName $name -Confirm:$false
                Write-Host "[aiagent-win] Unregistered ScheduledTask '$name'."
            } else {
                Write-Host "[aiagent-win] ScheduledTask '$name' is not installed."
            }
        }
    }

    function Get-RenewalScheduledTaskStatus {
        foreach ($name in @((Get-RenewalTaskName), (Get-DriftTaskName))) {
            $existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            if ($existing) {
                Write-Host "[aiagent-win] ScheduledTask '$name': installed (State=$($existing.State))."
            } else {
                Write-Host "[aiagent-win] ScheduledTask '$name': not installed."
            }
        }
    }

    if ($Action -eq "renew-schedule") {
        $schedCtx = if ($EffContext) { $EffContext } else { "default" }
        $depId = if ($SavedState -and $SavedState.deploymentIdentity) { "$($SavedState.deploymentIdentity)" } else { "" }
        switch ($ScheduleAction) {
            "print" {
                $printArgs = @("renew-schedule", "--format", "windows", "--project", $EffProject, "--interval-hours", "$IntervalHours", "--drift-interval-minutes", "$DriftIntervalMinutes", "--min-remaining-seconds", "$MinRemainingSeconds", "--print")
                if ($EffContext) { $printArgs += @("--docker-context", $EffContext) }
                Invoke-AiagentOps -OpsArgs $printArgs
            }
            "install" {
                Register-RenewalScheduledTask -EffectiveContext $schedCtx -DeploymentIdentity $depId
            }
            "uninstall" {
                Unregister-RenewalScheduledTask
            }
            "status" {
                Get-RenewalScheduledTaskStatus
            }
        }
        exit 0
    }

    $dockerInfo = Assert-DockerLinuxMode
    $dockerExe = $dockerInfo.DockerExe
    $ctxArgs = $dockerInfo.CtxArgs
    $activeCtx = $dockerInfo.ActiveContext

    if ($Action -eq "doctor") {
        $pythonExe = Resolve-PythonExe -VersionOnly
        Write-Host "[aiagent-win] Operator Python: $pythonExe"
        Write-Host "[aiagent-win] Checking localhost:$EffPort availability..."
        $conn = Test-NetConnection -ComputerName 127.0.0.1 -Port $EffPort -WarningAction SilentlyContinue
        if ($conn.TcpTestSucceeded) {
            Write-Warning "[aiagent-win] Port $EffPort is currently in use."
        } else {
            Write-Host "[aiagent-win] Port $EffPort is available."
        }
        Write-Host "[aiagent-win] Validating compose files ($OverlayName)..."
        Invoke-ExternalChecked -FilePath $dockerExe -Arguments (@($ctxArgs) + @("compose", "-p", $EffProject, "-f", "$ComposeBase", "-f", "$ComposeOverlay", "config", "--quiet")) -FailureMessage "docker compose config validation failed"
        Write-Host "[aiagent-win] Platform check passed (SUPPORTED_WITH_LIMITATIONS: WSL2/Docker Desktop lacks native Linux host nftables; relies on Docker internal networks + Sentinel)."
        exit 0
    }

    $env:AIAGENT_PORT = "$EffPort"
    $env:AIAGENT_IMAGE_PREFIX = "$EffImagePrefix"
    $env:TAG = "$EffTag"
    $env:AIAGENT_DEPLOYMENT_MODE = "$EffMode"
    $env:AIAGENT_RESOURCE_PROFILE = "$EffProfile"
    $composeArgs = @("compose", "-p", $EffProject, "-f", "$ComposeBase", "-f", "$ComposeOverlay")

    switch ($Action) {
        { $_ -in @("install", "bootstrap") } {
            # Resolve before modifying secrets or deployment configuration.
            $pythonExe = Resolve-PythonExe
            Write-Host "[aiagent-win] Operator Python: $pythonExe"
            $secretsDir = Join-Path $ComposeDir "secrets"
            $isoPath = Join-Path $ComposeDir "isolation.json"
            if (Test-Path -LiteralPath $isoPath -PathType Container) {
                throw "'$isoPath' is a directory. Remove it before running install."
            }

            if (-not $DryRun) {
                Write-Host "[aiagent-win] Ensuring secrets via upgrade-safe gen-secrets.sh (existing secrets preserved)..."
                $genScript = Join-Path $PSScriptRoot "gen-secrets.sh"
                $bashCmd = Get-Command bash -ErrorAction SilentlyContinue
                $wslCmd = Get-Command wsl -ErrorAction SilentlyContinue
                $env:AIAGENT_SECRETS_DIR = "$secretsDir"
                if ($bashCmd) {
                    Invoke-ExternalChecked -FilePath $bashCmd.Source -Arguments @("$genScript") -FailureMessage "gen-secrets.sh failed under bash"
                } elseif ($wslCmd) {
                    $wslScript = Resolve-WslPath -WindowsPath $genScript
                    $wslSecrets = Resolve-WslPath -WindowsPath $secretsDir
                    Invoke-ExternalChecked -FilePath $wslCmd.Source -Arguments @("env", "AIAGENT_SECRETS_DIR=$wslSecrets", "sh", "$wslScript") -FailureMessage "gen-secrets.sh failed under WSL"
                } else {
                    throw "Neither bash (Git Bash) nor wsl found to run gen-secrets.sh."
                }
                Protect-SecretsDirectoryAcl -SecretsPath $secretsDir
            } else {
                Write-Host "[aiagent-win] [dry-run] Would run upgrade-safe gen-secrets.sh for '$secretsDir' and restrict NTFS ACLs"
            }

            $egressPath = Join-Path $ComposeDir "egress.json"
            if (-not (Test-Path -LiteralPath $egressPath -PathType Leaf)) {
                if (-not $DryRun) {
                    Copy-Item -LiteralPath (Join-Path $ComposeDir "egress.json.example") -Destination $egressPath
                }
                Write-Host "[aiagent-win] Created $egressPath"
            }

            # Execute non-circular Cold Bootstrap state machine (cell probe -> signed isolation.json -> DB -> control services -> readiness)
            $bootArgs = @(
                "bootstrap",
                "--mode", $EffMode,
                "--resource-profile", $EffProfile,
                "--project", $EffProject,
                "--docker-context", $activeCtx,
                "--image-prefix", $EffImagePrefix,
                "--tag", $EffTag,
                "--port", "$EffPort",
                "--skip-secrets-if-present"
            )
            if ($BuildLocal) { $bootArgs += "--build-local" }
            if ($DryRun) { $bootArgs += "--dry-run" }
            if ($NoStart) { $bootArgs += "--no-start" }
            if ($NoAutoRenew) { $bootArgs += "--no-auto-renew" }
            if ($Ingress) { $bootArgs += @("--ingress", $Ingress) }
            if ($PublicOrigin) { $bootArgs += @("--public-origin", $PublicOrigin) }
            if ($Interactive) { $bootArgs += "--interactive" }
            if ($NonInteractive) { $bootArgs += "--non-interactive" }
            Invoke-AiagentOps -OpsArgs $bootArgs
            if ($EffMode -eq "docker" -and -not $NoStart) {
                if ($NoAutoRenew) {
                    Write-Warning "[aiagent-win] Automatic attestation renewal is disabled (-NoAutoRenew); isolation.json expires in 24h and runtime will fail closed unless renewed via 'install.ps1 -Action attest-renew' or '-Action renew-schedule -ScheduleAction install'."
                } else {
                    $latestState = $SavedState
                    if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
                        try { $latestState = Get-Content -LiteralPath $StateFile -Raw -Encoding utf8 | ConvertFrom-Json } catch {}
                    }
                    $depId = if ($latestState -and $latestState.deploymentIdentity) { "$($latestState.deploymentIdentity)" } else { "" }
                    Register-RenewalScheduledTask -EffectiveContext $activeCtx -DeploymentIdentity $depId
                }
            }
        }
        "start" {
            Invoke-AiagentOps -OpsArgs @("start", "--project", $EffProject)
        }
        "stop" {
            Invoke-AiagentOps -OpsArgs @("stop", "--project", $EffProject)
        }
        "restart" {
            $rstArgs = @("restart", "--project", $EffProject)
            if ($DryRun) { $rstArgs += "--dry-run" }
            Invoke-AiagentOps -OpsArgs $rstArgs
        }
        "status" {
            Invoke-ExternalChecked -FilePath $dockerExe -Arguments (@($ctxArgs) + $composeArgs + @("ps")) -FailureMessage "docker compose ps failed"
        }
        "logs" {
            Invoke-ExternalChecked -FilePath $dockerExe -Arguments (@($ctxArgs) + $composeArgs + @("logs", "--tail=100")) -FailureMessage "docker compose logs failed"
        }
        "attest-renew" {
            $attArgs = @("attest-renew", "--project", $EffProject)
            if ($DryRun) { $attArgs += "--dry-run" }
            Invoke-AiagentOps -OpsArgs $attArgs
        }
        "attest-drift-check" {
            $driftArgs = @("attest-drift-check", "--project", $EffProject)
            if ($DryRun) { $driftArgs += "--dry-run" }
            Invoke-AiagentOps -OpsArgs $driftArgs
        }
        "update" {
            Write-Host "[aiagent-win] Running operator-controlled update lifecycle via aiagent-ops (no unattended auto-updates)..."
            $updArgs = @("update")
            if ($DryRun) { $updArgs += "--dry-run" }
            Invoke-AiagentOps -OpsArgs $updArgs
        }
        "backup" {
            $ts = Get-Date -Format "yyyyMMdd-HHmmss"
            $out = if ($BackupFile) { $BackupFile } else { Join-Path $RepoRoot "aiagent-pg-$ts.sql" }
            Write-Host "[aiagent-win] Backing up PostgreSQL to '$out'..."
            if (-not $DryRun) {
                $dumpOutput = & $dockerExe @ctxArgs @composeArgs exec -T postgres pg_dump -U postgres aiagent
                if ($LASTEXITCODE -ne 0) {
                    throw "pg_dump failed with exit code $LASTEXITCODE"
                }
                $dumpOutput | Set-Content -LiteralPath $out -Encoding utf8
                Write-Host "[aiagent-win] Backup written: $out"
            }
        }
        "restore" {
            if (-not $BackupFile -or -not (Test-Path -LiteralPath $BackupFile)) {
                throw "Specify an existing -BackupFile for restore."
            }
            Write-Host "[aiagent-win] Use 'aiagent-ops restore' for manifest-verified quarantined restore with incarnation fencing."
        }
    }
    exit 0
} catch {
    Write-Error "[aiagent-win] ERROR: $($_.Exception.Message)"
    exit 1
}
