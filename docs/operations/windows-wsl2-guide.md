# Windows 11 + WSL2 / Docker Desktop Deployment Guide

- **Status**: Tooling & procedures complete; physical Windows 11 / WSL2 execution is tracked as an **External Gate** (`PLAT-02`).

## 1. Supported Windows Modes

1. **Windows 11 + WSL2 (Ubuntu) + Docker Engine inside WSL2** *(Docker Desktop not required)*
2. **Windows 11 + Docker Desktop (WSL2 backend, Linux Containers mode)**

Windows-native containers (without Linux kernel) are **UNSUPPORTED**.

## 2. Quickstart via PowerShell Helper (`deploy/scripts/install.ps1`)

The host Operator CLI requires Python 3.12 or 3.13 and the pinned cryptography dependency for Ed25519 attestation. For native PowerShell execution, install a supported Python or uv first; the real install action uses an available uv to provision `backend/.ops-venv` when necessary. Dry runs and lifecycle commands do not provision Python. For Ubuntu inside WSL2, `sh deploy/scripts/install.sh` automatically provisions the missing interpreter and signing dependency using uv (curl is required if uv is missing). Neither approach modifies the system Python or the developer venv. Set `AIAGENT_AUTO_PYTHON=0` to disable provisioning.

```powershell
# 1. Diagnose WSL2, active Docker Context, Linux Container Mode, and port 8080
.\deploy\scripts\install.ps1 -Action doctor

# 2. Dry-run installation (recommended 4GB profile; use -Profile core-2g for 2GB WSL2 limit)
.\deploy\scripts\install.ps1 -Action install -Profile standard-4g -DryRun

# 3. Install and start
.\deploy\scripts\install.ps1 -Action install -Profile standard-4g
```

### Preventing Multi-Daemon Accidents

If both Docker Desktop and a WSL2-internal Docker Engine exist on the same PC, pass `-DockerContext` explicitly:

```powershell
docker context ls
.\deploy\scripts\install.ps1 -Action status -DockerContext desktop-linux
```

## 3. Lifecycle Commands on Windows

```powershell
.\deploy\scripts\install.ps1 -Action start   -Profile standard-4g
.\deploy\scripts\install.ps1 -Action stop    -Profile standard-4g
.\deploy\scripts\install.ps1 -Action restart -Profile standard-4g
.\deploy\scripts\install.ps1 -Action status  -Profile standard-4g
.\deploy\scripts\install.ps1 -Action logs    -Profile standard-4g
.\deploy\scripts\install.ps1 -Action update  -Profile standard-4g
.\deploy\scripts\install.ps1 -Action backup  -Profile standard-4g
```

## 4. Security Limitations & Recovery After Windows Reboot

- **Limitation**: Native Linux host `nftables` (`deploy/nftables/docker-egress-host.nft`) does not apply to the Windows host OS. Isolation relies on Docker `internal: true` networks, Sentinel egress authority, per-execution `CLONE_NEWNET` + Landlock + seccomp inside the WSL2 Linux kernel. Security constraints are **never** relaxed automatically if WSL2 kernel features are missing.
- **After Windows Reboot**: Start Docker Desktop (or `wsl -d Ubuntu -u root service docker start`), then run `.\deploy\scripts\install.ps1 -Action start -Profile standard-4g` and verify `http://127.0.0.1:8080/readyz`.
