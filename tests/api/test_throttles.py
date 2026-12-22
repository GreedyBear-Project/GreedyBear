from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from rest_framework.test import APIClient

from api.throttles import FeedsAdvancedThrottle
from tests import CustomTestCase


class FeedsAdvancedThrottleTestCase(CustomTestCase):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        user_model = get_user_model()
        cls.first_user = user_model.objects.create_user(username="throttle_first", password="test")
        cls.second_user = user_model.objects.create_user(username="throttle_second", password="test")

    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        rate = patch.object(FeedsAdvancedThrottle, "THROTTLE_RATES", {"feeds_advanced": "1/minute"})
        rate.start()
        self.addCleanup(rate.stop)

    def _client(self, user):
        client = APIClient()
        client.force_authenticate(user=user)
        return client

    def test_429_with_retry_after_on_all_endpoints(self):
        endpoints = [
            ("get", "/api/feeds/advanced/"),
            ("get", "/api/feeds/asn/"),
            ("get", "/api/feeds/tokens/"),
            ("post", "/api/feeds/share"),
            ("post", "/api/feeds/revoke/invalid-token"),
        ]
        client = self._client(self.first_user)

        for method, url in endpoints:
            with self.subTest(url=url):
                cache.clear()
                first = getattr(client, method)(url)
                second = getattr(client, method)(url)

                self.assertNotEqual(first.status_code, 429)
                self.assertEqual(second.status_code, 429)
                self.assertIn("Retry-After", second.headers)

    def test_limit_is_per_user_not_per_ip(self):
        first_client = self._client(self.first_user)
        first_client.get("/api/feeds/advanced/")
        blocked = first_client.get("/api/feeds/advanced/")
        other = self._client(self.second_user).get("/api/feeds/advanced/")

        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(other.status_code, 200)
