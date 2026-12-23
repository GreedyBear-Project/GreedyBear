from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password, make_password
from django.core.cache import cache
from django.test import tag
from rest_email_auth.models import EmailAddress
from rest_framework.reverse import reverse
from rest_framework.test import APIClient, APITestCase

User = get_user_model()
login_uri = reverse("auth_login")

PASSWORD = "Str0ng!Passw0rd#1"
GENERIC = "Unable to log in with provided credentials."


@tag("api", "user")
class TestLoginAccountState(APITestCase):
    """A wrong password must look the same for every kind of account.
    Status messages are only fine once the right password was given."""

    def setUp(self):
        cache.clear()
        self.accounts = {
            "unverified": self._make("unverified", verified=False, approved=None),
            "pending": self._make("pending", verified=True, approved=None),
            "declined": self._make("declined", verified=True, approved=False),
            "active": self._make("active", verified=True, approved=True, is_active=True),
        }
        self.expected_after_right_password = {
            "unverified": "Your account is pending email verification.",
            "pending": "Your account is pending activation by our team.",
            "declined": "Your account was declined.",
        }

    def tearDown(self):
        cache.clear()

    def _make(self, name, verified, approved, is_active=False):
        user = User.objects.create_user(
            username=name,
            email=f"{name}@example.com",
            password=PASSWORD,
            is_active=is_active,
        )
        user.approved = approved
        user.save()
        EmailAddress.objects.create(user=user, email=user.email, is_verified=verified)
        return user

    def _login(self, identifier, password):
        # a fresh client per call so the throttles never get in the way
        return APIClient().post(login_uri, {"username": identifier, "password": password}, format="json")

    def test_wrong_password_gives_same_answer_for_every_account(self):
        identifiers = ["nobody", "nobody@example.com"]
        for name in self.accounts:
            identifiers += [name, f"{name}@example.com"]

        responses = [self._login(identifier, "wrong") for identifier in identifiers]

        for identifier, response in zip(identifiers, responses, strict=True):
            self.assertEqual(response.status_code, 400, msg=identifier)
            self.assertEqual(response.json()["errors"]["non_field_errors"], [GENERIC], msg=identifier)
        self.assertEqual(len({r.content for r in responses}), 1)

    def test_right_password_still_shows_the_status_message(self):
        for name, message in self.expected_after_right_password.items():
            for identifier in (name, f"{name}@example.com"):
                response = self._login(identifier, PASSWORD)
                self.assertEqual(response.status_code, 400, msg=identifier)
                self.assertEqual(response.json()["errors"]["non_field_errors"], [message], msg=identifier)

    def test_active_account_can_still_log_in(self):
        self.assertEqual(self._login("active", PASSWORD).status_code, 200)

    def test_wrong_password_costs_the_same_hashing_for_every_account(self):
        """Existing and missing accounts must do the same amount of password hashing,
        otherwise the response time tells them apart."""
        counts = {}
        for identifier in ["nobody", "nobody@example.com", "active", "pending", "declined", "unverified", "pending@example.com"]:
            with (
                patch("django.contrib.auth.base_user.check_password", wraps=check_password) as checked,
                patch("django.contrib.auth.base_user.make_password", wraps=make_password) as made,
            ):
                self._login(identifier, "wrong")
            counts[identifier] = checked.call_count + made.call_count

        self.assertEqual(len(set(counts.values())), 1, msg=counts)

    def test_inactive_account_is_still_logged_on_wrong_password(self):
        with self.assertLogs("authentication.serializers", level="INFO") as logs:
            self._login("pending", "wrong")
        self.assertTrue(any("pending" in line and "is not active" in line for line in logs.output), msg=logs.output)
