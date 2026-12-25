import os
import subprocess
import sys
from pathlib import Path

from django.contrib.auth.hashers import get_hasher, make_password
from django.test import SimpleTestCase


class PasswordHasherTests(SimpleTestCase):
    def test_fast_hasher_is_default_for_test_runs(self):
        self.assertEqual(get_hasher("default").algorithm, "md5")
        self.assertTrue(make_password("test-password").startswith("md5$"))

    def test_production_settings_use_pbkdf2_sha256(self):
        # Use a fresh interpreter so the test-run hasher override cannot affect
        # the production-settings assertion.
        env = os.environ.copy()
        env.update(
            {
                "DJANGO_SETTINGS_MODULE": "greedybear.settings",
                "ELASTIC_ENDPOINT": "",
                "ENVIRONMENT": "production",
            }
        )
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "from django.conf import settings; "
                    "from django.contrib.auth.hashers import get_hasher; "
                    "print(settings.SETTINGS_MODULE, get_hasher('default').algorithm)"
                ),
            ],
            cwd=Path(__file__).resolve().parents[2],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "greedybear.settings pbkdf2_sha256")
