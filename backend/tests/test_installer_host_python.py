"""Host installer regression tests, with no Docker daemon or network required."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[2] / "deploy" / "scripts"


@unittest.skipUnless(os.name == "posix", "POSIX installer fixture")
class InstallerHostPythonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo"
        self.scripts = self.root / "deploy" / "scripts"
        self.scripts.mkdir(parents=True)
        self.bin = Path(self.temp.name) / "bin"
        self.bin.mkdir()
        self.home = Path(self.temp.name) / "home"
        self.home.mkdir()
        self.log = Path(self.temp.name) / "calls"
        self.managed = self.root / "backend" / ".ops-venv" / "bin" / "python"
        for filename in ("install.sh", "resolve-ops-python.sh", "aiagent-ops", "aiagent-ops.py", "ops-host-probe.py"):
            shutil.copyfile(SCRIPTS / filename, self.scripts / filename)
        for name in ("sh", "dirname", "mkdir", "cp", "mktemp", "rm", "cat"):
            tool = shutil.which(name)
            assert tool
            (self.bin / name).symlink_to(tool)
        self.env = {
            "PATH": str(self.bin),
            "HOME": str(self.home),
            "LOG": str(self.log),
            "AIAGENT_AUTO_PYTHON": "1",
        }
        self.executable(self.bin / "python3", 'echo old-python >> "$LOG"; exit 1')
        self.executable(self.bin / "docker", 'if [ "$1" = context ]; then echo default; fi; exit 0')
        self.executable(self.scripts / "gen-secrets.sh", 'echo secrets >> "$LOG"')
        compose = self.root / "deploy" / "compose"
        compose.mkdir()
        (compose / "egress.json.example").write_text("{}", encoding="utf-8")

    @staticmethod
    def executable(path: Path, body: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)

    def run_script(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.bin / "sh"), str(self.scripts / script), *args],
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
            timeout=15,
        )

    def bare_python(self, path: Path) -> None:
        self.executable(
            path,
            """
if [ "$1" = -c ]; then exit 0; fi
case "$1" in
  */ops-host-probe.py)
    if [ "${2:-}" = --requirement ]; then echo cryptography==50.0.2; exit 0; fi
    [ -f "$(dirname "$0")/crypto-ready" ]; exit $? ;;
esac
echo "operator:$*" >> "$LOG"
exit 0
""",
        )

    def fake_uv(self) -> None:
        fixture = self.bin / "managed-python-fixture"
        self.bare_python(fixture)
        self.env["MANAGED_PYTHON_FIXTURE"] = str(fixture)
        self.executable(
            self.bin / "uv",
            """
case "$1" in
  venv)
    echo uv-venv >> "$LOG"
    [ "$2" = --python ] || exit 1
    mkdir -p "$4/bin"
    cp "$MANAGED_PYTHON_FIXTURE" "$4/bin/python"
    /bin/chmod +x "$4/bin/python" ;;
  pip)
    echo uv-pip >> "$LOG"
    [ "$2" = install ] && [ "$3" = --python ] && [ "$5" = cryptography==50.0.2 ] || exit 1
    [ -x "$4" ] || exit 1
    echo ready > "$(dirname "$4")/crypto-ready" ;;
  *) exit 1 ;;
esac
""",
        )

    def test_old_python_provisions_once_and_resumes_install(self) -> None:
        self.fake_uv()
        result = self.run_script("install.sh", "--profile", "expanded-8g", "--build-local")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.managed.is_file())
        log = self.log.read_text(encoding="utf-8")
        self.assertEqual(log.count("uv-venv\n"), 1)
        self.assertEqual(log.count("uv-pip\n"), 1)
        self.assertIn("secrets\n", log)
        self.assertIn("--resource-profile expanded-8g", log)
        self.assertIn("--build-local", log)
        self.assertLess(log.index("uv-pip\n"), log.index("secrets\n"))
        again = self.run_script("aiagent-ops", "status")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self.log.read_text(encoding="utf-8").count("uv-venv\n"), 1)

    def test_repairs_existing_managed_python_missing_crypto(self) -> None:
        self.fake_uv()
        self.bare_python(self.managed)
        result = self.run_script("install.sh", "--profile", "expanded-8g")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("uv-venv", log)
        self.assertIn("uv-pip", log)
        self.assertLess(log.index("uv-pip"), log.index("secrets"))
        result = self.run_script("aiagent-ops", "status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text(encoding="utf-8").count("uv-pip"), 1)

    def test_bare_developer_venv_does_not_override_ready_managed_env(self) -> None:
        self.fake_uv()
        developer = self.root / "backend" / ".venv" / "bin" / "python"
        self.bare_python(developer)
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.managed.exists())
        self.assertFalse((developer.parent / "crypto-ready").exists())
        resolved = self.run_script("resolve-ops-python.sh")
        self.assertEqual(resolved.stdout.strip(), str(self.managed))

    def test_failed_dependency_install_does_not_write_secrets(self) -> None:
        self.bare_python(self.managed)
        self.executable(self.bin / "uv", 'echo uv-pip >> "$LOG"; exit 7')
        result = self.run_script("install.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("secrets", self.log.read_text(encoding="utf-8"))
        self.assertFalse((self.root / "deploy" / "compose" / "attestation").exists())

    def test_version_only_dry_run_does_not_install_crypto(self) -> None:
        self.bare_python(self.managed)
        self.fake_uv()
        result = self.run_script("install.sh", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.managed.parent / "crypto-ready").exists())
        self.assertFalse(self.log.exists() and "uv-pip" in self.log.read_text(encoding="utf-8"))

    def test_missing_uv_runs_pinned_user_installer(self) -> None:
        self.fake_uv()
        uv_fixture = self.bin / "uv"
        uv_fixture.rename(self.bin / "uv-fixture")
        self.env["UV_FIXTURE"] = str(self.bin / "uv-fixture")
        self.executable(
            self.bin / "curl",
            """
while [ "$#" -gt 0 ]; do
  case "$1" in
    https://astral.sh/uv/0.12.3/install.sh) echo pinned-url >> "$LOG" ;;
    -o) shift; out="$1" ;;
  esac
  shift
done
cat > "$out" <<'INSTALLER'
#!/bin/sh
[ "$UV_NO_MODIFY_PATH" = 1 ] || exit 1
mkdir -p "$UV_INSTALL_DIR"
cp "$UV_FIXTURE" "$UV_INSTALL_DIR/uv"
INSTALLER
""",
        )
        result = self.run_script("install.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.managed.exists())
        self.assertTrue((self.home / ".local" / "bin" / "uv").exists())
        self.assertIn("pinned-url", self.log.read_text(encoding="utf-8"))

    def test_supported_dry_run_remains_read_only(self) -> None:
        self.executable(self.bin / "python3.12", "exit 0")
        result = self.run_script("install.sh", "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[dry-run]", result.stdout)
        self.assertFalse(self.managed.exists())
        self.assertFalse((self.root / "deploy" / "compose" / "attestation").exists())
        self.assertFalse((self.root / "deploy" / "compose" / "egress.json").exists())

    def test_finds_supported_version_instead_of_system_python(self) -> None:
        supported = self.bin / "python3.12"
        self.executable(supported, "exit 0")
        result = self.run_script("resolve-ops-python.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(supported))
        self.assertFalse(self.log.exists())

    def test_compatible_venv_is_preferred(self) -> None:
        developer = self.root / "backend" / ".venv" / "bin" / "python"
        self.executable(developer, "exit 0")
        self.executable(self.bin / "python3.12", "exit 0")
        result = self.run_script("resolve-ops-python.sh", "--install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(developer))

    def test_incompatible_venv_does_not_hide_supported_python(self) -> None:
        developer = self.root / "backend" / ".venv" / "bin" / "python"
        self.executable(developer, "exit 1")
        self.executable(self.bin / "python3.13", "exit 0")
        result = self.run_script("resolve-ops-python.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(self.bin / "python3.13"))
        self.assertTrue(developer.is_file())

    def test_dry_run_does_not_provision_or_modify_deployment(self) -> None:
        self.fake_uv()
        result = self.run_script("install.sh", "--dry-run")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Python 3.12 or 3.13", result.stderr)
        self.assertFalse(self.managed.exists())
        self.assertNotIn("uv-", self.log.read_text(encoding="utf-8"))
        self.assertNotIn("secrets\n", self.log.read_text(encoding="utf-8"))
        self.assertFalse((self.root / "deploy" / "compose" / "egress.json").exists())

    def test_opt_out_fails_before_secrets(self) -> None:
        self.fake_uv()
        self.env["AIAGENT_AUTO_PYTHON"] = "0"
        result = self.run_script("install.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.managed.exists())
        self.assertNotIn("secrets\n", self.log.read_text(encoding="utf-8"))

    def test_existing_broken_managed_env_is_not_overwritten(self) -> None:
        self.fake_uv()
        self.managed.parent.mkdir(parents=True)
        marker = self.managed.parent / "marker"
        marker.write_text("keep", encoding="utf-8")
        result = self.run_script("resolve-ops-python.sh", "--install")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")
        self.assertNotIn("uv-", self.log.read_text(encoding="utf-8"))

    def test_failed_provision_does_not_generate_secrets(self) -> None:
        self.executable(self.bin / "uv", "exit 7")
        result = self.run_script("install.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("secrets\n", self.log.read_text(encoding="utf-8"))


class DirectOperatorPythonTests(unittest.TestCase):
    def test_version_guard_matches_backend_python_range(self) -> None:
        spec = importlib.util.spec_from_file_location("ops_wrapper", SCRIPTS / "aiagent-ops.py")
        assert spec and spec.loader
        wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wrapper)
        for version in ((3, 10), (3, 11), (3, 14)):
            with patch.object(wrapper.sys, "version_info", version):
                self.assertIn("Python 3.12/3.13", wrapper._check_host_prerequisites(["--help"]))
        for version in ((3, 12), (3, 13)):
            with patch.object(wrapper.sys, "version_info", version):
                self.assertIsNone(wrapper._check_host_prerequisites(["--help"]))


class OperatorSigningDependencyTests(unittest.TestCase):
    def test_actual_ed25519_probe_and_version_pin(self) -> None:
        from importlib.metadata import PackageNotFoundError, version

        try:
            installed_version = version("cryptography")
        except PackageNotFoundError:
            self.skipTest("cryptography is unavailable on this test host")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            script = root / "deploy" / "scripts" / "ops-host-probe.py"
            script.parent.mkdir(parents=True)
            shutil.copyfile(SCRIPTS / script.name, script)
            pyproject = root / "backend/packages/core/pyproject.toml"
            pyproject.parent.mkdir(parents=True)
            pyproject.write_text(
                f'[project]\ndependencies = ["cryptography=={installed_version}"]\n', encoding="utf-8"
            )
            result = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            pyproject.write_text('[project]\ndependencies = ["cryptography==0.0.0"]\n', encoding="utf-8")
            wrong_pin = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=False)
            self.assertNotEqual(wrong_pin.returncode, 0)
            self.assertIn("Expected cryptography==0.0.0", wrong_pin.stderr)
