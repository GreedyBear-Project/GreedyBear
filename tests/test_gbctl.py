# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GBCTL_PATH = REPO_ROOT / "gbctl"


def _find_bash() -> str | None:
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return str(git_bash)
        return None
    return shutil.which("bash")


class TestGbctlUpdateDowngrade(unittest.TestCase):
    def _setup_sandbox(self, tmp: Path, *, current_tag: str, target_version: str) -> tuple[Path, Path, dict[str, str]]:
        workdir = tmp / "gb"
        workdir.mkdir()
        gbctl_copy = workdir / "gbctl"
        gbctl_copy.write_bytes(GBCTL_PATH.read_bytes())
        gbctl_copy.chmod(gbctl_copy.stat().st_mode | stat.S_IXUSR)

        (workdir / ".env").write_text(
            f"COMPOSE_PROJECT_NAME=greedybear\nCOMPOSE_FILE=docker/default.yml:docker/version.override.yml\nREACT_APP_INTELOWL_VERSION={target_version}\n",
            encoding="utf-8",
            newline="\n",
        )
        (workdir / "docker").mkdir()
        (workdir / "docker" / "env_file").write_text("DJANGO_SECRET=testsecret\n", encoding="utf-8", newline="\n")

        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        log_file = tmp / "docker.log"
        state_file = tmp / "container_present"
        state_file.write_text("1", encoding="utf-8")

        fake_docker = bin_dir / "docker"
        fake_docker.write_text(
            "#!/usr/bin/env bash\n"
            f'LOG_FILE="{log_file.as_posix()}"\n'
            f'STATE_FILE="{state_file.as_posix()}"\n'
            'printf "%s\\n" "$*" >> "$LOG_FILE"\n'
            'case "$1" in\n'
            "  ps)\n"
            '    if [ -f "$STATE_FILE" ]; then\n'
            '      echo "greedybear_app"\n'
            "    fi\n"
            "    exit 0\n"
            "    ;;\n"
            "  inspect)\n"
            '    if [ -f "$STATE_FILE" ]; then\n'
            f'      echo "intelowlproject/greedybear:{current_tag}"\n'
            "      exit 0\n"
            "    fi\n"
            "    exit 1\n"
            "    ;;\n"
            "  compose)\n"
            '    if [[ "$*" == *" down "* ]] || [[ "$*" == *" down" ]]; then\n'
            '      rm -f "$STATE_FILE"\n'
            "    fi\n"
            "    exit 0\n"
            "    ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
            newline="\n",
        )
        fake_docker.chmod(fake_docker.stat().st_mode | stat.S_IXUSR)

        env = os.environ.copy()
        path_sep = os.pathsep
        env["PATH"] = f"{bin_dir}{path_sep}{env.get('PATH', '')}"
        return workdir, log_file, env

    def _run_gbctl(self, bash: str, workdir: Path, env: dict[str, str], args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [bash, "./gbctl", *args],
            cwd=workdir,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_update_silent_aborts_on_downgrade_before_pull_or_down(self) -> None:
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as raw_tmp:
            workdir, log_file, env = self._setup_sandbox(Path(raw_tmp), current_tag="3.6.4", target_version="3.6.3")
            proc = self._run_gbctl(bash, workdir, env, ["update", "--silent"])
            self.assertNotEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertIn("Aborting downgrade in silent mode", proc.stderr)
            calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
            self.assertFalse(any("compose " in line for line in calls), f"Unexpected compose calls on aborted downgrade: {calls}")

    def test_update_interactive_decline_aborts_before_pull_or_down(self) -> None:
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as raw_tmp:
            workdir, log_file, env = self._setup_sandbox(Path(raw_tmp), current_tag="3.6.4", target_version="3.6.3")
            proc = self._run_gbctl(bash, workdir, env, ["update"], stdin_text="n\n")
            self.assertNotEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertIn("POTENTIAL DOWNGRADE DETECTED", proc.stdout + proc.stderr)
            calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
            self.assertFalse(any("compose " in line for line in calls), f"Unexpected compose calls when user declined: {calls}")

    def test_update_interactive_confirm_prompts_once_and_completes(self) -> None:
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as raw_tmp:
            workdir, log_file, env = self._setup_sandbox(Path(raw_tmp), current_tag="3.6.4", target_version="3.6.3")
            proc = self._run_gbctl(bash, workdir, env, ["update"], stdin_text="y\n")
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            combined = proc.stdout + proc.stderr
            self.assertEqual(combined.count("POTENTIAL DOWNGRADE DETECTED"), 1, combined)
            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any(" pull" in line for line in calls), calls)
            self.assertTrue(any(" down " in line for line in calls), calls)
            self.assertTrue(any(" up -d" in line for line in calls), calls)

    def test_update_upgrade_and_non_semver_tags_proceed_without_prompt(self) -> None:
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash not available")
        for current_tag, target_version in [("3.6.3", "3.6.4"), ("3.6.4", "3.6.4"), ("latest", "3.6.4")]:
            with self.subTest(current_tag=current_tag, target_version=target_version), tempfile.TemporaryDirectory() as raw_tmp:
                workdir, log_file, env = self._setup_sandbox(Path(raw_tmp), current_tag=current_tag, target_version=target_version)
                proc = self._run_gbctl(bash, workdir, env, ["update", "--silent"])
                self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
                calls = log_file.read_text(encoding="utf-8").splitlines()
                self.assertTrue(any(" pull" in line for line in calls), calls)
                self.assertTrue(any(" up -d" in line for line in calls), calls)


if __name__ == "__main__":
    unittest.main()
