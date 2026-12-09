# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
from django.contrib.auth.models import Group
from django.core.files.base import ContentFile
from rest_framework.test import APIClient

from api.permissions import THREAT_RESEARCHER_GROUP
from greedybear.models import Honeypot, HoneypotPayload, PayloadObservation, Sensor
from tests import CustomTestCase

PAYLOADS_URL = "/api/payloads"
SAMPLE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class HoneypotPayloadViewSetTestCase(CustomTestCase):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.payload = HoneypotPayload.objects.create(
            sha256=SAMPLE_SHA256,
            md5="d41d8cd98f00b204e9800998ecf8427e",
            sha1="da39a3ee5e6b4b0d3255bfef95601890afd80709",
            mime_type="application/octet-stream",
            size=0,
        )
        hp = Honeypot.objects.get_or_create(name="Dionaea", defaults={"active": True})[0]
        cls.payload.source_honeypots.add(hp)

        cls.payload_with_file = HoneypotPayload.objects.create(
            sha256="aaaa" * 16,
            md5="bbbb" * 8,
            sha1="cccc" * 10,
            mime_type="application/x-elf",
            size=42,
            payload_file=ContentFile(b"MZ\x90\x00", name="test.vir"),
        )
        cls.payload_with_file.source_honeypots.add(hp)

        cls.researcher_group = Group.objects.get_or_create(name=THREAT_RESEARCHER_GROUP)[0]

    def setUp(self):
        super().setUp()
        self.client = APIClient()


class TestListPayloads(HoneypotPayloadViewSetTestCase):
    def test_unauthenticated_is_rejected(self):
        response = self.client.get(PAYLOADS_URL)
        self.assertEqual(response.status_code, 401)

    def test_authenticated_user_can_list(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(PAYLOADS_URL)
        self.assertEqual(response.status_code, 200)
        results = response.json()["results"]
        self.assertEqual(len(results), 2)

    def test_list_excludes_file_path(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(PAYLOADS_URL)
        for item in response.json()["results"]:
            self.assertNotIn("payload_file", item)
            self.assertNotIn("file_path", item)

    def test_list_contains_expected_fields(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(PAYLOADS_URL)
        item = next(r for r in response.json()["results"] if r["sha256"] == SAMPLE_SHA256)
        self.assertEqual(item["md5"], self.payload.md5)
        self.assertEqual(item["sha1"], self.payload.sha1)
        self.assertEqual(item["mime_type"], "application/octet-stream")
        self.assertEqual(item["size"], 0)
        self.assertIn("Dionaea", item["source_honeypots"])
        self.assertEqual(item["sensors"], [])
        self.assertIs(item["has_file"], False)

        with_file = next(r for r in response.json()["results"] if r["sha256"] == self.payload_with_file.sha256)
        self.assertIs(with_file["has_file"], True)

    def test_list_contains_sensors_that_observed_the_payload(self):
        sensor = Sensor.objects.create(address="198.51.100.1", label="tpot-a")
        PayloadObservation.objects.create(payload=self.payload, sensor=sensor, locator="cowrie/downloads/sample")
        # An observation from the legacy single-server configuration has no sensor to show.
        PayloadObservation.objects.create(payload=self.payload, sensor=None, locator="cowrie/downloads/sample")

        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(PAYLOADS_URL)
        item = next(r for r in response.json()["results"] if r["sha256"] == SAMPLE_SHA256)
        self.assertEqual(item["sensors"], [{"address": "198.51.100.1", "label": "tpot-a"}])
        # Locators are internal to the payload servers and not exposed.
        self.assertNotIn("locator", item)

    def test_page_params_are_accepted(self):
        """page and page_size select a page of the list, which is ordered most recent first."""
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}?page=2&page_size=1")
        self.assertEqual(response.status_code, 200)
        results = response.json()["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["sha256"], SAMPLE_SHA256)

    def test_paginate_false_returns_full_list(self):
        """paginate is read by the paginator rather than a serializer, but it is a documented param."""
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}?paginate=false")
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.json(), list)
        self.assertEqual(len(response.json()), 2)

    def test_filtering_by_payload_field_is_rejected(self):
        """Response serializer fields that are not declared filters are unknown query params."""
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}?size=1234")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"size": ["Unknown query parameter."]})


class TestRetrievePayload(HoneypotPayloadViewSetTestCase):
    def test_retrieve_by_sha256(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}/{SAMPLE_SHA256}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["sha256"], SAMPLE_SHA256)
        self.assertIs(response.json()["has_file"], False)

    def test_retrieve_with_file_reports_has_file_true(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}/{self.payload_with_file.sha256}")
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.json()["has_file"], True)

    def test_retrieve_nonexistent_returns_404(self):
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}/{'0' * 64}")
        self.assertEqual(response.status_code, 404)

    # The hash comes from the URL so it can be any case, but stored hashes are
    # lower-cased. Without a case-insensitive lookup a valid request 404s (#1579).

    def test_retrieve_by_uppercase_sha256(self):
        """Uppercase hash in the URL should still find the row."""
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}/{SAMPLE_SHA256.upper()}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["sha256"], SAMPLE_SHA256)

    def test_retrieve_by_mixed_case_sha256(self):
        """Mixed case should work too, not just all uppercase."""
        self.client.force_authenticate(user=self.regular_user)
        mixed = "".join(c.upper() if i % 2 else c for i, c in enumerate(SAMPLE_SHA256))
        response = self.client.get(f"{PAYLOADS_URL}/{mixed}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["sha256"], SAMPLE_SHA256)

    def test_retrieve_finds_row_stored_uppercase(self):
        """Older rows saved in uppercase should still be found."""
        legacy = HoneypotPayload.objects.create(sha256="E" * 64)
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}/{'e' * 64}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["sha256"], legacy.sha256)

    def test_page_param_is_rejected(self):
        """Only the list is paginated, so retrieve takes no query params at all."""
        self.client.force_authenticate(user=self.regular_user)
        response = self.client.get(f"{PAYLOADS_URL}/{SAMPLE_SHA256}?page=1")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"page": ["Unknown query parameter."]})


class TestDownloadPayload(HoneypotPayloadViewSetTestCase):
    def test_unauthenticated_is_rejected(self):
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha}/download")
        self.assertEqual(response.status_code, 401)

    def test_regular_user_is_forbidden(self):
        self.client.force_authenticate(user=self.regular_user)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha}/download")
        self.assertEqual(response.status_code, 403)

    def test_staff_can_download(self):
        self.client.force_authenticate(user=self.superuser)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha}/download")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Disposition"], f'attachment; filename="{sha}.vir"')
        content = b"".join(response.streaming_content)
        self.assertEqual(content, b"MZ\x90\x00")

    def test_threat_researcher_can_download(self):
        self.regular_user.groups.add(self.researcher_group)
        self.client.force_authenticate(user=self.regular_user)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha}/download")
        self.assertEqual(response.status_code, 200)
        content = b"".join(response.streaming_content)
        self.assertEqual(content, b"MZ\x90\x00")
        self.regular_user.groups.remove(self.researcher_group)

    def test_download_missing_file_returns_404(self):
        self.client.force_authenticate(user=self.superuser)
        response = self.client.get(f"{PAYLOADS_URL}/{SAMPLE_SHA256}/download")
        self.assertEqual(response.status_code, 404)
        self.assertIn("not available", response.json()["detail"])

    # download uses the same lookup as retrieve, so it needs the same checks.

    def test_staff_can_download_with_uppercase_hash(self):
        """Uppercase should work on the download route too."""
        self.client.force_authenticate(user=self.superuser)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha.upper()}/download")
        self.assertEqual(response.status_code, 200)
        content = b"".join(response.streaming_content)
        self.assertEqual(content, b"MZ\x90\x00")

    def test_uppercase_hash_still_enforces_permissions(self):
        """Case-insensitive lookup must not bypass the RBAC check."""
        self.client.force_authenticate(user=self.regular_user)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha.upper()}/download")
        self.assertEqual(response.status_code, 403)

    def test_page_param_is_rejected(self):
        """Like retrieve, download takes no query params at all."""
        self.client.force_authenticate(user=self.superuser)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha}/download?page=1")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"page": ["Unknown query parameter."]})

    def test_unknown_param_still_enforces_permissions(self):
        """The query param check must not replace the RBAC check's 403 with a 400."""
        self.client.force_authenticate(user=self.regular_user)
        sha = self.payload_with_file.sha256
        response = self.client.get(f"{PAYLOADS_URL}/{sha}/download?page=1")
        self.assertEqual(response.status_code, 403)


class TestFilterPayloads(HoneypotPayloadViewSetTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_authenticate(user=self.regular_user)

    def _shas(self, query):
        response = self.client.get(f"{PAYLOADS_URL}?{query}")
        self.assertEqual(response.status_code, 200)
        return {r["sha256"] for r in response.json()["results"]}

    def test_search_by_sha256_partial(self):
        self.assertEqual(self._shas("search=e3b0c442"), {SAMPLE_SHA256})

    def test_search_by_sha1_is_case_insensitive(self):
        self.assertEqual(self._shas("search=DA39A3EE"), {SAMPLE_SHA256})

    def test_search_by_md5(self):
        self.assertEqual(self._shas("search=bbbbbbbb"), {self.payload_with_file.sha256})

    def test_filter_by_mime_type_is_case_insensitive(self):
        self.assertEqual(self._shas("mime_type=APPLICATION/X-ELF"), {self.payload_with_file.sha256})

    def test_filter_by_honeypot(self):
        self.assertEqual(len(self._shas("honeypot=dionaea")), 2)

    def test_filter_by_unknown_honeypot_returns_nothing(self):
        self.assertEqual(self._shas("honeypot=Cowrie"), set())

    def test_filters_combine(self):
        self.assertEqual(self._shas("honeypot=Dionaea&mime_type=application/octet-stream"), {SAMPLE_SHA256})
