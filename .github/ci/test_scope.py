"""Regression tests for the exact scope policy used by backend CI."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope import backend_scope, changed_paths, group_scope


class ScopeTests(unittest.TestCase):
    def check(
        self,
        paths,
        *,
        dual=False,
        smoke=True,
        event="pull_request",
        force_full_matrix=False,
    ):
        result = backend_scope(event, paths, force_full_matrix=force_full_matrix)
        self.assertTrue(result["full"])
        self.assertEqual(
            {m["python"] for m in result["matrix"]},
            {"3.12", "3.13"} if dual else {"3.13"},
        )
        self.assertEqual(len(result["matrix"]), 4 if dual else 2)
        self.assertEqual(result["compat_smoke"], smoke)
        return result

    def test_backend_ordinary_pr_single_python(self):
        res = self.check(["backend/packages/api/src/aiagent_api/routes.py"])
        self.assertFalse(res["run_marketplace"])
        self.assertFalse(res["run_x_connector"])
        self.assertFalse(res["run_package_isolation"])
        self.assertFalse(res["run_cell_and_compose"])
        self.assertFalse(res["run_runtime_faults"])

    def test_targeted_subsystems(self):
        res_mkt = self.check(["backend/marketplace/src/catalog.py"])
        self.assertTrue(res_mkt["run_marketplace"])
        self.assertFalse(res_mkt["run_x_connector"])

        res_x = self.check(["backend/packages/connectors/src/aiagent_connectors/x_v2/client.py"])
        self.assertTrue(res_x["run_x_connector"])
        self.assertFalse(res_x["run_marketplace"])

        res_rt = self.check(["backend/packages/runtime/src/aiagent_runtime/worker.py"])
        self.assertTrue(res_rt["run_runtime_faults"])
        self.assertFalse(res_rt["run_cell_and_compose"])

        res_sb = self.check(["backend/packages/sandbox/src/aiagent_sandbox/supervisor.py"])
        self.assertTrue(res_sb["run_cell_and_compose"])
        self.assertFalse(res_sb["run_runtime_faults"])

    def test_full_matrix_on_dep_or_ci_change(self):
        for path in (
            "backend/uv.lock",
            "backend/.python-version",
            "backend/packages/browser/pyproject.toml",
            "backend/packages/memory/requirements-test.txt",
            ".github/workflows/backend.yml",
            ".github/ci/scope.py",
        ):
            with self.subTest(path=path):
                res = self.check([path], dual=True, smoke=False)
                self.assertTrue(res["run_cell_and_compose"])
                self.assertTrue(res["run_runtime_faults"])

    def test_fallback_and_manual(self):
        for paths in (None, []):
            res = self.check(paths, dual=True, smoke=False)
            self.assertTrue(res["run_package_isolation"])
            self.assertTrue(res["run_marketplace"])
            self.assertTrue(res["run_x_connector"])
            self.assertTrue(all(group_scope("pull_request", paths).values()))
        res_disp = self.check(["backend/tests/test_x.py"], dual=False, smoke=True, event="workflow_dispatch")
        self.assertTrue(res_disp["run_package_isolation"])
        self.check(["backend/tests/test_x.py"], dual=True, smoke=False, event="workflow_dispatch", force_full_matrix=True)

    def test_package_selection(self):
        self.assertEqual(
            group_scope("pull_request", ["backend/packages/browser/src/x.py"]),
            {"browser": True, "context_memory": False, "development": False, "automation": False},
        )
        self.assertTrue(group_scope("pull_request", ["backend/packages/context/src/x.py"])["context_memory"])
        self.assertTrue(group_scope("pull_request", ["backend/packages/memory/src/x.py"])["context_memory"])
        self.assertTrue(group_scope("pull_request", ["backend/packages/domain/src/x.py"], smoke=True)["development"])
        self.assertFalse(any(group_scope("pull_request", ["docs/readme.md"]).values()))
        for path in (".github/ci/scope.py", ".github/workflows/backend.yml", "backend/uv.lock"):
            self.assertTrue(all(group_scope("pull_request", [path]).values()))

    def test_diff_failure(self):
        for exc in (OSError("missing git"), subprocess.CalledProcessError(1, "git")):
            with patch("scope.subprocess.check_output", side_effect=exc):
                paths = changed_paths("base")
                self.assertIsNone(paths)
                self.check(paths, dual=True, smoke=False)
        self.assertIsNone(changed_paths(""))

    def test_real_git_deletion_and_rename(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def git(*args):
                return subprocess.check_output(["git", "-C", temp, *args])

            git("init", "-q")
            git("config", "user.email", "ci@example.invalid")
            git("config", "user.name", "CI")
            old = root / "backend/packages/browser/src/x.py"
            old.parent.mkdir(parents=True)
            old.write_text("x = 1\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").decode().strip()
            new = root / "docs/x.py"
            new.parent.mkdir()
            old.rename(new)
            git("add", "-A")
            git("commit", "-qm", "move")
            original = subprocess.check_output
            with patch(
                "scope.subprocess.check_output",
                side_effect=lambda cmd: original([cmd[0], "-C", temp, *cmd[1:]]),
            ):
                paths = changed_paths(base)
            self.assertCountEqual(paths, ["backend/packages/browser/src/x.py", "docs/x.py"])
            self.check(paths)
            self.assertTrue(group_scope("pull_request", paths)["browser"])


if __name__ == "__main__":
    unittest.main()
