from django.contrib.auth.hashers import get_hasher, make_password
from django.test import SimpleTestCase


class PasswordHasherTests(SimpleTestCase):
    def test_fast_hasher_is_default_for_test_runs(self):
        self.assertEqual(get_hasher("default").algorithm, "md5")
        self.assertTrue(make_password("test-password").startswith("md5$"))
