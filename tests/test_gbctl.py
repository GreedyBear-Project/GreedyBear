import os
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from unittest import SkipTest, TestCase, skipUnless

GBCTL = Path(__file__).resolve().parents[1] / "gbctl"


@skipUnless(shutil.which("bash"), "gbctl requires Bash")
class TestGbctlUpdate(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        result = subprocess.run(
            ["bash", "-c", 'declare -A args=([update]=1) && [[ -v args["update"] ]]'],
            capture_output=True,
            check=False,
            timeout=10,
        )
        if result.returncode:
            raise SkipTest("gbctl requires Bash with associative arrays and [[ -v ]]")

    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        shutil.copyfile(GBCTL, self.directory / "gbctl")
        docker_dir = self.directory / "docker"
        docker_dir.mkdir()
        (docker_dir / "env_file").write_text("DJANGO_SECRET=test-only\n")

        fake_docker = self.directory / "docker-bin"
        fake_docker.mkdir()
        docker = fake_docker / "docker"
        docker.write_text(
            dedent("""\
                #!/bin/sh
                case "$1" in
                    ps)
                        if [ "${2:-}" = "-a" ] && [ ! -e app-removed ]; then
                            echo greedybear_app
                        fi
                        ;;
                    inspect)
                        echo ghcr.io/greedybear-project/greedybear:3.6.4
                        ;;
                    compose)
                        # The compose subcommand follows the two option/value pairs.
                        echo "$6" >> compose-commands
                        if [ "$6" = "down" ]; then
                            touch app-removed
                        fi
                        ;;
                    *) exit 1 ;;
                esac
                """)
        )
        docker.chmod(0o755)
        self.env = os.environ | {"PATH": f"{fake_docker}{os.pathsep}{os.environ['PATH']}"}

    def update(self, version, *args, reply=""):
        (self.directory / ".env").write_text(f"COMPOSE_FILE=docker/default.yml:docker/version.override.yml\nREACT_APP_INTELOWL_VERSION={version}\n")
        return subprocess.run(
            ["bash", "gbctl", "update", *args],
            cwd=self.directory,
            env=self.env,
            input=reply,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def test_silent_downgrade_stops_before_compose(self):
        result = self.update("3.6.3", "--silent")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Aborting downgrade in silent mode", result.stderr)
        self.assertFalse((self.directory / "compose-commands").exists())

    def test_declined_downgrade_stops_before_compose(self):
        result = self.update("3.6.3", reply="n\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Operation cancelled", result.stdout)
        self.assertFalse((self.directory / "compose-commands").exists())

    def test_confirmed_downgrade_updates_after_one_warning(self):
        result = self.update("3.6.3", reply="y\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("POTENTIAL DOWNGRADE DETECTED!"), 1)
        self.assertEqual((self.directory / "compose-commands").read_text().splitlines(), ["pull", "down", "up"])

    def test_upgrade_proceeds_in_silent_mode(self):
        result = self.update("3.6.5", "--silent")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.directory / "compose-commands").read_text().splitlines(), ["pull", "down", "up"])
