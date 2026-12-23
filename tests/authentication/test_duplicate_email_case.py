from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import tag
from rest_email_auth.models import EmailAddress
from rest_framework.reverse import reverse
from rest_framework.test import APIClient, APITestCase

User = get_user_model()
login_uri = reverse("auth_login")
register_uri = reverse("auth_register")

LOWER_PASSWORD = "Str0ng!Passw0rd#1"
UPPER_PASSWORD = "Str0ng!Passw0rd#2"
GENERIC = "Unable to log in with provided credentials."


@tag("api", "user")
class TestLoginWithDuplicateEmails(APITestCase):
    """Accounts whose emails differ only in case can already exist, so login must cope with them."""

    def setUp(self):
        cache.clear()
        self.lower = self._make("lower", "example@test.com", LOWER_PASSWORD)
        self.upper = self._make("upper", "Example@test.com", UPPER_PASSWORD)

    def tearDown(self):
        cache.clear()

    def _make(self, username, email, password):
        user = User.objects.create_user(username=username, email=email, password=password, approved=True)
        EmailAddress.objects.create(user=user, email=email, is_verified=True)
        return user

    def _login(self, identifier, password):
        # a fresh client per call so an earlier login does not affect the next one
        return APIClient().post(login_uri, {"username": identifier, "password": password}, format="json")

    def _assert_generic_error(self, response):
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["non_field_errors"], [GENERIC])

    def test_exact_email_selects_the_matching_account(self):
        for user, password in ((self.lower, LOWER_PASSWORD), (self.upper, UPPER_PASSWORD)):
            response = self._login(user.email, password)
            self.assertEqual(response.status_code, 200, msg=user.email)
            self.assertEqual(response.wsgi_request.user, user)

    def test_domain_case_does_not_matter(self):
        response = self._login("Example@TEST.com", UPPER_PASSWORD)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.wsgi_request.user, self.upper)

    def test_wrong_password_gives_generic_error(self):
        self._assert_generic_error(self._login(self.lower.email, "wrong"))

    def test_password_of_the_other_account_is_rejected(self):
        self._assert_generic_error(self._login(self.lower.email, UPPER_PASSWORD))

    def test_ambiguous_email_gives_generic_error(self):
        self._assert_generic_error(self._login("EXAMPLE@test.com", LOWER_PASSWORD))

    def test_username_login_still_works(self):
        self.assertEqual(self._login("lower", LOWER_PASSWORD).status_code, 200)

    def test_identical_emails_give_generic_error(self):
        # User.email is not unique, so accounts created in the admin can share the exact same address
        User.objects.create_user(username="twin", email=self.lower.email, password=LOWER_PASSWORD)
        self._assert_generic_error(self._login(self.lower.email, LOWER_PASSWORD))

    def test_single_account_ignores_case(self):
        self._make("single", "single@test.com", LOWER_PASSWORD)
        self.assertEqual(self._login("SINGLE@test.com", LOWER_PASSWORD).status_code, 200)


@tag("api", "user")
class TestRegisterWithDuplicateEmail(APITestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_email_differing_only_in_case_is_a_duplicate(self):
        user = User.objects.create_user(username="first", email="example@test.com", password=LOWER_PASSWORD)
        EmailAddress.objects.create(user=user, email=user.email, is_verified=True)
        body = {
            "username": "second",
            "email": "Example@test.com",
            "first_name": "second",
            "last_name": "second",
            "password": LOWER_PASSWORD,
            "profile": {
                "company_name": "companytest",
                "company_role": "greedybear test",
                "twitter_handle": "@fake",
                "discover_from": "other",
            },
        }

        response = self.client.post(register_uri, body, format="json")

        # the response must not reveal that the address is already registered
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["email"], body["email"])
        self.assertFalse(User.objects.filter(username="second").exists())
        self.assertEqual(EmailAddress.objects.count(), 1)
        self.assertEqual([message.to for message in mail.outbox], [[user.email]])
