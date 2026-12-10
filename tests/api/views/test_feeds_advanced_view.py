import hashlib
import json
from datetime import datetime, timedelta
from unittest.mock import patch

from certego_saas.apps.user.models import User
from django.conf import settings
from django.core import signing
from django.core.cache import cache
from rest_framework.test import APIClient

from api.throttles import SharedFeedRateThrottle
from greedybear.models import IOC, AutonomousSystem, Credential, HoneypotPayload, IocType, Sensor, ShareToken, Tag
from tests import CustomTestCase


class FeedsAdvancedViewTestCase(CustomTestCase):
    def setUp(self):
        super().setUp()
        self.client = APIClient()
        self.client.force_authenticate(user=self.superuser)

    def test_200_all_feeds(self):
        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        if settings.FEEDS_LICENSE:
            self.assertEqual(response.json()["license"], settings.FEEDS_LICENSE)
        else:
            self.assertNotIn("license", response.json())

        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)

        self.assertEqual(set(target_ioc["feed_type"]), {"log4pot", "cowrie", "heralding", "ciscoasa"})
        self.assertEqual(target_ioc["attack_count"], 1)
        self.assertEqual(target_ioc["scanner"], True)
        self.assertEqual(target_ioc["payload_request"], True)
        self.assertEqual(target_ioc["recurrence_probability"], self.ioc.recurrence_probability)
        self.assertEqual(target_ioc["expected_interactions"], self.ioc.expected_interactions)

    def test_verbose_field(self):
        response = self.client.get("/api/feeds/advanced/?format=ndjson&verbose=true")
        body = b"".join(response.streaming_content).decode("utf-8")
        lines = [line for line in body.split("\n") if line.strip()]
        iocs = [json.loads(line) for line in lines]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIn("days_seen", target_ioc)

    def test_firehol_tags_in_feed(self):
        """FireHol blocklist membership reaches consumers through tags."""
        Tag.objects.create(ioc=self.ioc, key="blocklist", value="greensnow", source="firehol")

        response = self.client.get("/api/feeds/advanced/?format=ndjson")
        body = b"".join(response.streaming_content).decode("utf-8")
        lines = [line for line in body.split("\n") if line.strip()]
        iocs = [json.loads(line) for line in lines]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)

        firehol_values = [t["value"] for t in target_ioc["tags"] if t["source"] == "firehol"]
        self.assertEqual(firehol_values, ["greensnow"])

    def test_delimeter(self):
        response = self.client.get("/api/feeds/advanced/?format=ndjson")
        body = b"".join(response.streaming_content).decode("utf-8")
        lines = [line for line in body.split("\n") if line.strip()]
        value = 1
        self.assertGreater(len(lines), value)
        for line in lines:
            json.loads(line)

    def test_200_general_feeds(self):
        response = self.client.get("/api/feeds/advanced/?feed_type=heralding")
        self.assertEqual(response.status_code, 200)
        if settings.FEEDS_LICENSE:
            self.assertEqual(response.json()["license"], settings.FEEDS_LICENSE)
        else:
            self.assertNotIn("license", response.json())

        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)

        self.assertEqual(set(target_ioc["feed_type"]), {"log4pot", "cowrie", "heralding", "ciscoasa"})
        self.assertEqual(target_ioc["attack_count"], 1)
        self.assertEqual(target_ioc["scanner"], True)
        self.assertEqual(target_ioc["payload_request"], True)
        self.assertEqual(target_ioc["recurrence_probability"], self.ioc.recurrence_probability)
        self.assertEqual(target_ioc["expected_interactions"], self.ioc.expected_interactions)

    def test_400_feeds(self):
        response = self.client.get("/api/feeds/advanced/?attack_type=test")
        self.assertEqual(response.status_code, 400)

    def test_400_feeds_unknown_param(self):
        # include_mass_scanners belongs to the public feeds; the advanced feed filters with include_reputation/exclude_reputation
        response = self.client.get("/api/feeds/advanced/?include_mass_scanners")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"include_mass_scanners": ["Unknown query parameter."]})

    def test_400_feeds_legacy_format_name(self):
        # format_ was the old name of format and is no longer accepted
        response = self.client.get("/api/feeds/advanced/?format_=txt")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"format_": ["Unknown query parameter."]})

    def test_200_feeds_pagination(self):
        response = self.client.get("/api/feeds/advanced/?paginate=true&page_size=10&page=1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 4)
        self.assertEqual(response.json()["total_pages"], 1)

    def test_200_feeds_pagination_include(self):
        response = self.client.get("/api/feeds/advanced/?paginate=true&page_size=10&page=1&include_reputation=mass%20scanner")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["total_pages"], 1)

    def test_200_feeds_pagination_exclude_mass(self):
        response = self.client.get("/api/feeds/advanced/?paginate=true&page_size=10&page=1&exclude_reputation=mass%20scanner")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 3)
        self.assertEqual(response.json()["total_pages"], 1)

    def test_200_feeds_pagination_exclude_tor(self):
        response = self.client.get("/api/feeds/advanced/?paginate=true&page_size=10&page=1&exclude_reputation=tor%20exit")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 3)
        self.assertEqual(response.json()["total_pages"], 1)

    def test_200_feeds_include_reputation_blank_entry_includes_unlabelled_iocs(self):
        """A blank entry, e.g. the trailing `;` in `mass scanner;`, stands for IOCs without reputation."""
        response = self.client.get("/api/feeds/advanced/?include_reputation=mass%20scanner;")
        self.assertEqual(response.status_code, 200)
        values = {ioc["value"] for ioc in response.json()["iocs"]}
        self.assertEqual(values, {self.ioc.name, self.ioc_2.name, self.ioc_domain.name})

    def test_200_feeds_exclude_reputation_blank_entry_excludes_unlabelled_iocs(self):
        response = self.client.get("/api/feeds/advanced/?exclude_reputation=tor%20exit;")
        self.assertEqual(response.status_code, 200)
        values = {ioc["value"] for ioc in response.json()["iocs"]}
        self.assertEqual(values, {self.ioc_2.name})

    def test_400_feeds_pagination(self):
        response = self.client.get("/api/feeds/advanced/?paginate=true&page_size=10&page=1&attack_type=test")
        self.assertEqual(response.status_code, 400)

    def test_200_feed_contains_attacker_country(self):
        """
        Ensures that the response includes the attacker_country field.
        """
        self.ioc.attacker_country = "Nepal"
        self.ioc.save()

        response = self.client.get("/api/feeds/advanced/")

        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)

        self.assertIsNotNone(target_ioc)
        self.assertEqual(target_ioc["attacker_country"], "Nepal")

    def test_200_feed_contains_attacker_country_code(self):
        """
        Ensures that the response includes the attacker_country_code field.
        """
        self.ioc.attacker_country_code = "NP"
        self.ioc.save()
        response = self.client.get("/api/feeds/advanced/")
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertEqual(target_ioc["attacker_country_code"], "NP")

    def test_400_invalid_credential_count_range(self):
        """min_credential_count greater than max_credential_count returns 400."""
        response = self.client.get("/api/feeds/advanced/?min_credential_count=10&max_credential_count=5")
        self.assertEqual(response.status_code, 400)

    def test_start_date_after_end_date_raises_validation_error(self):
        """Should return 400 Bad Request when start_date is later than end_date."""
        response = self.client.get("/api/feeds/advanced/?start_date=2026-01-20&end_date=2026-01-10")
        self.assertEqual(response.status_code, 400)

    def test_feeds_advanced_includes_sensors(self):
        """Sensors field appears in feeds_advanced response for authenticated users."""
        sensor = Sensor.objects.create(address="10.0.0.1", label="test-sensor")
        self.ioc.sensors.add(sensor)
        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertIn("sensors", target_ioc)
        self.assertEqual(len(target_ioc["sensors"]), 1)
        self.assertEqual(target_ioc["sensors"][0]["address"], "10.0.0.1")
        self.assertEqual(target_ioc["sensors"][0]["label"], "test-sensor")

    def test_public_feeds_excludes_sensors(self):
        """Sensors field must NOT appear in public feeds response."""
        sensor = Sensor.objects.create(address="10.0.0.2", label="secret-sensor")
        self.ioc.sensors.add(sensor)
        self.client.logout()
        response = self.client.get("/api/feeds/cowrie/all/recent.json")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        for ioc in iocs:
            self.assertNotIn("sensors", ioc)

    def test_feeds_advanced_includes_http_attack_types(self):
        """http_attack_types appears in the feeds_advanced response."""
        self.ioc.http_attack_types = ["lfi", "sqli"]
        self.ioc.save()

        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertEqual(target_ioc["http_attack_types"], ["lfi", "sqli"])

    def test_public_feeds_includes_http_attack_types(self):
        """http_attack_types is a base field, so it must appear in the public feed too."""
        self.ioc.http_attack_types = ["lfi", "sqli"]
        self.ioc.save()
        self.client.logout()

        response = self.client.get("/api/feeds/cowrie/all/recent.json")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertEqual(target_ioc["http_attack_types"], ["lfi", "sqli"])

    def test_feeds_ioc_without_http_attack_types(self):
        """An IOC with no attack types is returned with an empty list, not a missing key."""
        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc_domain.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertEqual(target_ioc["http_attack_types"], [])

    def _row(self, response, ioc):
        self.assertEqual(response.status_code, 200)
        return next(i for i in response.json()["iocs"] if i["value"] == ioc.name)

    def test_feeds_advanced_includes_cves_and_protocols(self):
        self.ioc.cves = ["CVE-2021-44228"]
        self.ioc.protocols = ["ssh", "telnet"]
        self.ioc.save()

        row = self._row(self.client.get("/api/feeds/advanced/"), self.ioc)
        self.assertEqual(row["cves"], ["CVE-2021-44228"])
        self.assertEqual(row["protocols"], ["ssh", "telnet"])

    def test_public_feeds_includes_cves_and_protocols(self):
        self.ioc.cves = ["CVE-2021-44228"]
        self.ioc.protocols = ["ssh"]
        self.ioc.save()
        self.client.logout()

        row = self._row(self.client.get("/api/feeds/cowrie/all/recent.json"), self.ioc)
        self.assertEqual(row["cves"], ["CVE-2021-44228"])
        self.assertEqual(row["protocols"], ["ssh"])

    def test_feeds_includes_cves_and_protocols_in_ndjson(self):
        self.ioc.cves = ["CVE-2021-44228"]
        self.ioc.protocols = ["ssh"]
        self.ioc.save()

        response = self.client.get("/api/feeds/advanced/?format=ndjson")
        body = b"".join(response.streaming_content).decode("utf-8")
        rows = [json.loads(line) for line in body.split("\n") if line.strip()]
        row = next(r for r in rows if r["value"] == self.ioc.name)
        self.assertEqual(row["cves"], ["CVE-2021-44228"])
        self.assertEqual(row["protocols"], ["ssh"])

    def test_feeds_includes_cves_and_protocols_in_paginated_feed(self):
        self.ioc.cves = ["CVE-2021-44228"]
        self.ioc.save()

        response = self.client.get("/api/feeds/advanced/?paginate=true")
        self.assertEqual(response.status_code, 200)
        rows = response.json()["results"]["iocs"]
        row = next(r for r in rows if r["value"] == self.ioc.name)
        self.assertEqual(row["cves"], ["CVE-2021-44228"])

    def test_feeds_ioc_without_cves_and_protocols(self):
        """An IOC without CVEs or protocols is returned with empty lists, not missing keys."""
        row = self._row(self.client.get("/api/feeds/advanced/"), self.ioc_domain)
        self.assertEqual(row["cves"], [])
        self.assertEqual(row["protocols"], [])

    def test_min_credential_count_filter(self):
        """IOCs with fewer credentials than min_credential_count are excluded."""
        cred1 = Credential.objects.create(username="admin", password="admin")
        cred2 = Credential.objects.create(username="root", password="1234")
        self.ioc.credentials.add(cred1, cred2)

        response = self.client.get("/api/feeds/advanced/?min_credential_count=2")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertGreaterEqual(target_ioc["credential_count"], 2)

    def test_max_credential_count_filter(self):
        """IOCs with more credentials than max_credential_count are excluded."""
        cred1 = Credential.objects.create(username="admin", password="admin")
        cred2 = Credential.objects.create(username="root", password="1234")
        self.ioc.credentials.add(cred1, cred2)

        response = self.client.get("/api/feeds/advanced/?max_credential_count=1")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        # self.ioc has 2 credentials so it should be excluded
        self.assertIsNone(target_ioc)

    def test_credential_count_in_response(self):
        """credential_count field is present in JSON response when filtering by credential count."""
        cred1 = Credential.objects.create(username="admin", password="admin")
        self.ioc.credentials.add(cred1)
        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertIn("credential_count", target_ioc)
        self.assertEqual(target_ioc["credential_count"], 1)

    def test_feeds_advanced_includes_high_credential_reuse(self):
        """high_credential_reuse appears in the feeds_advanced response."""
        self.ioc.high_credential_reuse = True
        self.ioc.save()

        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertIs(target_ioc["high_credential_reuse"], True)

    def test_public_feeds_includes_high_credential_reuse(self):
        """high_credential_reuse is a base field, so it must appear in the public feed too."""
        self.ioc.high_credential_reuse = True
        self.ioc.save()
        self.client.logout()

        response = self.client.get("/api/feeds/cowrie/all/recent.json")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertIs(target_ioc["high_credential_reuse"], True)

    def test_feeds_ioc_without_high_credential_reuse(self):
        """An unflagged IOC is returned with False, not a missing key."""
        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc_2.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertIs(target_ioc["high_credential_reuse"], False)


class FeedsEnhancementsTestCase(CustomTestCase):
    """Tests for advanced filtering, STIX export, and shareable feeds functionality."""

    def setUp(self):
        super().setUp()
        self.client = APIClient()
        self.client.force_authenticate(user=self.superuser)

        as_obj1, _ = AutonomousSystem.objects.get_or_create(asn=11111, defaults={"name": ""})
        as_obj2, _ = AutonomousSystem.objects.get_or_create(asn=22222, defaults={"name": ""})
        self.ioc.autonomous_system = as_obj1
        # Give the base IOC unique values to isolate filter tests
        self.ioc.destination_ports = [9001, 9002]
        self.ioc.cves = ["CVE-2021-44228", "CVE-2022-1234"]
        self.ioc.protocols = ["ssh", "telnet"]
        self.ioc.recurrence_probability = 0.8
        self.ioc.expected_interactions = 10.0
        self.ioc.save()

        # Second IOC for contrast
        self.ioc2 = IOC.objects.create(
            name="10.0.0.50",
            type=IocType.IP.value,
            days_seen=[datetime.now()],
            number_of_days_seen=1,
            scanner=True,
            payload_request=True,
            related_urls=[],
            first_seen=datetime.now() - timedelta(days=1),
            last_seen=datetime.now(),
            recurrence_probability=0.2,
            expected_interactions=1.0,
            autonomous_system=as_obj2,
            destination_ports=[9003],
            cves=["CVE-2022-1234", "CVE-2023-9999"],
            protocols=["http"],
            attack_count=1,
            interaction_count=1,
            login_attempts=0,
        )
        self.ioc2.honeypots.add(self.cowrie_hp)
        self.ioc2.save()

    # ── Advanced filtering ────────────────────────────────────────────────────

    def test_filter_by_asn(self):
        """Return the matching IOC and its numeric ASN with either pagination setting."""
        for paginate in ("false", "true"):
            with self.subTest(paginate=paginate):
                response = self.client.get(f"/api/feeds/advanced/?asn=11111&paginate={paginate}")
                self.assertEqual(response.status_code, 200)
                data = response.json()
                iocs = data["results"]["iocs"] if paginate == "true" else data["iocs"]
                self.assertEqual(len(iocs), 1)
                self.assertEqual(iocs[0]["value"], self.ioc.name)
                self.assertEqual(iocs[0]["asn"], 11111)
                self.assertNotIn("autonomous_system_id", iocs[0])

    def test_filter_by_min_score(self):
        """Filter by min_score=0.5 excludes low-score IOC."""
        response = self.client.get("/api/feeds/advanced/?min_score=0.5")
        self.assertEqual(response.status_code, 200)
        values = [i["value"] for i in response.json()["iocs"]]
        self.assertIn(self.ioc.name, values)
        self.assertNotIn(self.ioc2.name, values)

    def test_filter_by_min_score_zero(self):
        """Edge case: min_score=0 must NOT be ignored (previously a bug)."""
        response = self.client.get("/api/feeds/advanced/?asn=11111&min_score=0")
        self.assertEqual(response.status_code, 200)
        # ioc has recurrence_probability=0.8 >= 0, so it should be returned
        values = [i["value"] for i in response.json()["iocs"]]
        self.assertIn(self.ioc.name, values)

    def test_filter_by_min_expected_interactions(self):
        """Filter by min_expected_interactions=5.0 excludes low-score IOC."""
        response = self.client.get("/api/feeds/advanced/?min_expected_interactions=5.0")
        self.assertEqual(response.status_code, 200)
        values = [i["value"] for i in response.json()["iocs"]]
        self.assertIn(self.ioc.name, values)
        self.assertNotIn(self.ioc2.name, values)

    def test_filter_by_min_expected_interactions_zero(self):
        """Edge case: min_expected_interactions=0 must NOT be ignored."""
        response = self.client.get("/api/feeds/advanced/?asn=11111&min_expected_interactions=0")
        self.assertEqual(response.status_code, 200)
        # ioc has expected_interactions=10.0 >= 0, so it should be returned
        values = [i["value"] for i in response.json()["iocs"]]
        self.assertIn(self.ioc.name, values)

    def test_filter_by_port(self):
        """Filter by destination port returns only matching IOC."""
        response = self.client.get("/api/feeds/advanced/?port=9001")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        self.assertEqual(len(iocs), 1)
        self.assertEqual(iocs[0]["value"], self.ioc.name)

        response = self.client.get("/api/feeds/advanced/?port=9003")
        self.assertEqual(len(response.json()["iocs"]), 1)
        self.assertEqual(response.json()["iocs"][0]["value"], self.ioc2.name)

    def _feed_values(self, query: str) -> set[str]:
        response = self.client.get(f"/api/feeds/advanced/?{query}")
        self.assertEqual(response.status_code, 200)
        return {i["value"] for i in response.json()["iocs"]}

    def test_filter_by_cve(self):
        """Filter by CVE returns only the IOCs that exploited it."""
        self.assertEqual(self._feed_values("cve=CVE-2021-44228"), {self.ioc.name})
        self.assertEqual(self._feed_values("cve=CVE-2023-9999"), {self.ioc2.name})
        self.assertEqual(self._feed_values("cve=CVE-2022-1234"), {self.ioc.name, self.ioc2.name})
        self.assertEqual(self._feed_values("cve=CVE-2000-0001"), set())

    def test_filter_by_cve_matches_any_of_several(self):
        self.assertEqual(self._feed_values("cve=CVE-2021-44228;CVE-2023-9999"), {self.ioc.name, self.ioc2.name})

    def test_filter_by_cve_ignores_case(self):
        self.assertEqual(self._feed_values("cve=cve-2021-44228"), {self.ioc.name})

    def test_filter_by_cve_empty_value_does_not_filter(self):
        self.assertGreaterEqual(len(self._feed_values("cve=")), 2)

    def test_400_malformed_cve(self):
        for value in ("log4shell", "CVE-2021", "CVE-21-44228", "CVE-2021-44228;", "CVE-2021-44228;nope"):
            with self.subTest(cve=value):
                response = self.client.get(f"/api/feeds/advanced/?cve={value}")
                self.assertEqual(response.status_code, 400)
                self.assertIn("cve", response.json().get("errors", response.json()))

    def test_filter_by_protocol(self):
        self.assertEqual(self._feed_values("protocol=ssh"), {self.ioc.name})
        self.assertEqual(self._feed_values("protocol=http"), {self.ioc2.name})
        self.assertEqual(self._feed_values("protocol=ssh;http"), {self.ioc.name, self.ioc2.name})
        self.assertEqual(self._feed_values("protocol=SSH"), {self.ioc.name})
        self.assertEqual(self._feed_values("protocol=ftp"), set())

    def test_400_invalid_protocol(self):
        for value in ("ssh;", "a" * 51):
            with self.subTest(protocol=value):
                response = self.client.get(f"/api/feeds/advanced/?protocol={value}")
                self.assertEqual(response.status_code, 400)
                self.assertIn("protocol", response.json().get("errors", response.json()))

    def test_filter_cve_and_protocol_combined(self):
        self.assertEqual(self._feed_values("cve=CVE-2022-1234&protocol=http"), {self.ioc2.name})
        self.assertEqual(self._feed_values("cve=CVE-2021-44228&protocol=http"), set())

    def test_filter_by_cve_in_asn_feed(self):
        """The ASN feed accepts the same filters and aggregates only the matching IOCs."""
        response = self.client.get("/api/feeds/asn/?cve=CVE-2021-44228")
        self.assertEqual(response.status_code, 200)
        self.assertEqual([row["asn"] for row in response.json()], [11111])

    def test_share_token_keeps_cve_filter(self):
        share_response = self.client.post("/api/feeds/share?cve=CVE-2023-9999")
        self.assertEqual(share_response.status_code, 200)
        token = share_response.json()["url"].split("/")[-1]
        self.client.logout()
        consume_response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(consume_response.status_code, 200)
        self.assertEqual({i["value"] for i in consume_response.json()["iocs"]}, {self.ioc2.name})

    def test_public_feed_rejects_cve_param(self):
        """The filters belong to the authenticated feeds only."""
        self.client.logout()
        response = self.client.get("/api/feeds/all/all/recent.json?cve=CVE-2021-44228")
        self.assertEqual(response.status_code, 400)

    def test_filter_combined(self):
        """Combined filter (asn + min_score + min_expected_interactions + port) narrows results correctly."""
        response = self.client.get("/api/feeds/advanced/?asn=11111&min_score=0.5&min_expected_interactions=5.0&port=9001")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        self.assertEqual(len(iocs), 1)
        self.assertEqual(iocs[0]["value"], self.ioc.name)

    def test_filter_by_date_range(self):
        """Date range filter: today range returns IOCs, future range returns none."""
        today = datetime.now().strftime("%Y-%m-%d")
        tomorrow = (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d")

        response = self.client.get(f"/api/feeds/advanced/?start_date={today}&end_date={tomorrow}")
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(len(response.json()["iocs"]), 1)

        future_start = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%d")
        response = self.client.get(f"/api/feeds/advanced/?start_date={future_start}")
        self.assertEqual(response.json()["iocs"], [])

    def test_date_range_overrides_max_age_default(self):
        """A historical date range must return IOCs older than the max_age default."""
        old_ioc_date = datetime.now() - timedelta(days=10)
        self.ioc.last_seen = old_ioc_date
        self.ioc.save()

        start = (old_ioc_date - timedelta(days=2)).strftime("%Y-%m-%d")
        end = (old_ioc_date + timedelta(days=2)).strftime("%Y-%m-%d")
        response = self.client.get(f"/api/feeds/advanced/?start_date={start}&end_date={end}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.ioc.name, {ioc["value"] for ioc in response.json()["iocs"]})

    def test_end_date_only_includes_end_day(self):
        """Bare ?end_date=X must include IOCs seen at any hour of day X."""
        self.ioc.last_seen = datetime(2026, 9, 30, 12, 0)
        self.ioc.save()
        response = self.client.get("/api/feeds/advanced/?end_date=2026-09-30")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.ioc.name, {ioc["value"] for ioc in response.json()["iocs"]})

    def test_end_date_includes_whole_end_day(self):
        """Same-day start=end=X must include IOCs seen at any hour of day X."""
        self.ioc.last_seen = datetime(2026, 9, 30, 23, 59)
        self.ioc.save()
        response = self.client.get("/api/feeds/advanced/?start_date=2026-09-30&end_date=2026-09-30")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.ioc.name, {ioc["value"] for ioc in response.json()["iocs"]})

    def test_end_date_excludes_next_midnight(self):
        """End bound stays exclusive of the next day: X+1 00:00 must not leak in."""
        self.ioc.last_seen = datetime(2026, 10, 1, 0, 0)
        self.ioc.save()
        response = self.client.get("/api/feeds/advanced/?start_date=2026-09-30&end_date=2026-09-30")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(self.ioc.name, {ioc["value"] for ioc in response.json()["iocs"]})

    def test_end_date_max(self):
        """end_date=9999-12-31 has no next day, so it must not be used to compute one."""
        response = self.client.get("/api/feeds/advanced/?end_date=9999-12-31")
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.ioc.name, {ioc["value"] for ioc in response.json()["iocs"]})

    def test_400_max_age_too_large(self):
        """A max_age reaching back before year 1 is rejected instead of overflowing."""
        response = self.client.get("/api/feeds/advanced/?max_age=1000000")
        self.assertEqual(response.status_code, 400)
        self.assertIn("max_age", response.json()["errors"])

    def test_filter_by_country_code(self):
        """Filter by country_code returns only matching IOCs."""
        self.ioc.attacker_country_code = "IT"
        self.ioc.save()
        self.ioc2.attacker_country_code = "FR"
        self.ioc2.save()

        response = self.client.get("/api/feeds/advanced/?country_code=IT")
        self.assertEqual(response.status_code, 200)
        iocs = response.json()["iocs"]
        self.assertEqual(len(iocs), 1)
        self.assertEqual(iocs[0]["value"], self.ioc.name)

    # ── STIX 2.1 export ──────────────────────────────────────────────────────

    def test_stix_21_export_ip(self):
        """STIX export for IP-type IOC produces a valid bundle with ipv4-addr indicator."""
        response = self.client.get("/api/feeds/advanced/?format=stix21")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["type"], "bundle")
        patterns = [obj["pattern"] for obj in data["objects"]]
        self.assertIn(f"[ipv4-addr:value = '{self.ioc.name}']", patterns)

    def test_stix_21_export_domain(self):
        """STIX export for domain-type IOC produces a domain-name indicator."""
        # ioc_domain is built by CustomTestCase.setUpTestData
        response = self.client.get("/api/feeds/advanced/?format=stix21")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        patterns = [obj["pattern"] for obj in data["objects"]]
        self.assertIn(f"[domain-name:value = '{self.ioc_domain.name}']", patterns)

    # ── Shareable feeds ───────────────────────────────────────────────────────

    def test_shareable_feeds_flow(self):
        """Full flow: share → consume unauthenticated returns correct IOCs."""
        share_response = self.client.post("/api/feeds/share?asn=11111&port=9001")
        self.assertEqual(share_response.status_code, 200)
        share_data = share_response.json()
        share_url = share_data["url"]
        self.assertIn("/api/feeds/consume/", share_url)
        self.assertIn("revoke_url", share_data)
        self.assertIn("/api/feeds/revoke/", share_data["revoke_url"])

        token = share_url.split("/")[-1]

        self.client.logout()
        consume_response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(consume_response.status_code, 200)
        iocs = consume_response.json()["iocs"]
        self.assertEqual(len(iocs), 1)
        self.assertEqual(iocs[0]["value"], self.ioc.name)

    def test_shareable_feed_invalid_token(self):
        """Consuming a malformed token returns 400."""
        self.client.logout()
        response = self.client.get("/api/feeds/consume/invalid-token-123")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["non_field_errors"][0], "Invalid or expired token")

    def test_consume_feed_params_in_query_are_rejected(self):
        """A consumed feed takes its params from the token, so feed params in the query string are rejected."""
        share_response = self.client.post("/api/feeds/share?asn=11111")
        token = share_response.json()["url"].split("/")[-1]
        self.client.logout()
        response = self.client.get(f"/api/feeds/consume/{token}?min_score=0.5")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"min_score": ["Unknown query parameter."]})

    def test_consume_page_params_are_accepted(self):
        """Page params still work on a consumed paginated feed."""
        share_response = self.client.post("/api/feeds/share?paginate=true")
        token = share_response.json()["url"].split("/")[-1]
        self.client.logout()
        response = self.client.get(f"/api/feeds/consume/{token}?page=1&page_size=1")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["results"]["iocs"]), 1)

    def test_share_unknown_param_is_rejected(self):
        """Params the advanced feed does not know are rejected instead of being stored in the token."""
        response = self.client.post("/api/feeds/share?asn=11111&page=2")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"page": ["Unknown query parameter."]})

    def test_share_max_age_too_large_is_rejected(self):
        response = self.client.post("/api/feeds/share?max_age=1000000")
        self.assertEqual(response.status_code, 400)

    def test_consume_shared_feed_with_end_date_max(self):
        share_response = self.client.post("/api/feeds/share?end_date=9999-12-31")
        token = share_response.json()["url"].split("/")[-1]
        self.client.logout()
        response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(response.status_code, 200)

    def test_shareable_feed_tampered_token(self):
        """Consuming a tampered token with a matching DB record returns 400."""
        data = {
            "feed_type": "all",
            "attack_type": "all",
            "ioc_type": "all",
            "max_age": "3",
            "min_days_seen": "1",
            "include_reputation": "",
            "exclude_reputation": "",
            "feed_size": "5000",
            "ordering": "-last_seen",
            "verbose": "false",
            "paginate": "false",
            "format": "json",
            "asn": None,
            "min_score": None,
            "port": None,
            "start_date": None,
            "end_date": None,
        }
        token = signing.dumps(data, salt=ShareToken.salt_for_user(self.superuser.pk))
        tampered = token + "TAMPERED"
        ShareToken.objects.create(
            user=self.superuser,
            token_hash=hashlib.sha256(tampered.encode()).hexdigest(),
        )
        self.client.logout()
        response = self.client.get(f"/api/feeds/consume/{tampered}")
        self.assertEqual(response.status_code, 400)
        self.assertIn("errors", response.json())

    def test_consume_valid_token_without_db_record_is_rejected(self):
        """A valid signed token that was never saved to the DB is rejected (allowlist check)."""
        data = {
            "feed_type": "all",
            "attack_type": "all",
            "ioc_type": "all",
            "max_age": "3",
            "min_days_seen": "1",
            "include_reputation": "",
            "exclude_reputation": "",
            "feed_size": "5000",
            "ordering": "-last_seen",
            "verbose": "false",
            "paginate": "false",
            "format": "json",
            "asn": None,
            "min_score": None,
            "port": None,
            "start_date": None,
            "end_date": None,
        }
        token = signing.dumps(data, salt=ShareToken.salt_for_user(self.superuser.pk))
        token_hash = hashlib.sha256(token.encode()).hexdigest()

        self.assertFalse(ShareToken.objects.filter(token_hash=token_hash).exists())

        self.client.logout()
        response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["non_field_errors"][0], "Invalid or expired token")

    def test_consume_token_deleted_from_db_is_rejected(self):
        """A token whose DB record has been deleted is rejected even though the signature is valid."""
        share_response = self.client.post("/api/feeds/share?asn=11111")
        self.assertEqual(share_response.status_code, 200)
        token = share_response.json()["url"].split("/")[-1]

        self.client.logout()
        self.assertEqual(self.client.get(f"/api/feeds/consume/{token}").status_code, 200)

        token_hash = hashlib.sha256(token.encode()).hexdigest()
        ShareToken.objects.filter(token_hash=token_hash).delete()

        response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["non_field_errors"][0], "Invalid or expired token")

    def test_rate_limiting_consume(self):
        """
        Shared feed endpoint enforces rate limiting on the /feeds/consume/ endpoint.

        Patches SharedFeedRateThrottle.THROTTLE_RATES to enforce a 1/minute rate,
        then verifies the second request within the window returns 429.
        cache.clear() is scoped to this test to avoid leaking throttle state.
        """
        share_response = self.client.post("/api/feeds/share")
        token = share_response.json()["url"].split("/")[-1]
        anon = APIClient()

        cache.clear()
        with patch.object(SharedFeedRateThrottle, "THROTTLE_RATES", {"feeds_shared": "1/minute"}):
            r1 = anon.get(f"/api/feeds/consume/{token}")
            r2 = anon.get(f"/api/feeds/consume/{token}")
        cache.clear()

        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 429)

    def test_token_revocation(self):
        """Revoking a token makes subsequent consume calls return 400."""
        share_response = self.client.post("/api/feeds/share?asn=11111")
        self.assertEqual(share_response.status_code, 200)
        token = share_response.json()["url"].split("/")[-1]

        revoke_response = self.client.post(f"/api/feeds/revoke/{token}")
        self.assertEqual(revoke_response.status_code, 200)

        self.client.logout()
        consume_response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(consume_response.status_code, 400)
        self.assertEqual(consume_response.json()["errors"]["non_field_errors"][0], "Token has been revoked")

    def test_token_revoke_already_revoked(self):
        """Revoking an already-revoked token returns 200 (idempotent)."""
        share_response = self.client.post("/api/feeds/share?asn=11111")
        token = share_response.json()["url"].split("/")[-1]

        self.client.post(f"/api/feeds/revoke/{token}")
        second = self.client.post(f"/api/feeds/revoke/{token}")
        self.assertEqual(second.status_code, 200)
        self.assertIn("already revoked", second.json()["detail"])

    def test_token_revoke_invalid_token(self):
        """Revoking an invalid/expired token returns 400."""
        revoke_response = self.client.post("/api/feeds/revoke/not-a-valid-token")
        self.assertEqual(revoke_response.status_code, 400)
        self.assertIn("errors", revoke_response.json())

    def test_200_format_txt(self):
        """Ensures ?format=txt returns plain text, not JSON."""
        response = self.client.get("/api/feeds/advanced/?format=txt")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/plain")

    def test_200_format_csv(self):
        """Ensures ?format=csv returns CSV, not JSON."""
        response = self.client.get("/api/feeds/advanced/?format=csv")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/csv")


class ConsumeFeedDeactivatedOwnerTestCase(CustomTestCase):
    """A share link stops working while the account that created it is deactivated."""

    def setUp(self):
        super().setUp()
        self.owner = User.objects.create_user(
            username="share-owner",
            email="share-owner@example.com",
            password="test-password",
        )
        self.owner_client = APIClient()
        self.owner_client.force_authenticate(user=self.owner)
        self.anon_client = APIClient()

    def _share(self, query: str = "") -> str:
        """Share a feed as the owner and return the token of the link."""
        response = self.owner_client.post(f"/api/feeds/share{query}")
        self.assertEqual(response.status_code, 200)
        return response.json()["url"].split("/api/feeds/consume/")[1]

    def _consume(self, token: str):
        return self.anon_client.get(f"/api/feeds/consume/{token}")

    def _set_owner_active(self, is_active: bool) -> None:
        self.owner.is_active = is_active
        self.owner.save(update_fields=["is_active"])

    def _assert_rejected(self, response) -> None:
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"]["non_field_errors"][0], "Invalid or expired token")

    def test_consume_rejected_after_owner_deactivated(self):
        """Links are rejected in every output shape once their owner is deactivated."""
        queries = {"json": "", "paginated": "?paginate=true", "ndjson": "?format=ndjson"}
        tokens = {output: self._share(query) for output, query in queries.items()}
        for output, token in tokens.items():
            with self.subTest(output=output):
                self.assertEqual(self._consume(token).status_code, 200)

        self._set_owner_active(False)

        for output, token in tokens.items():
            with self.subTest(output=output):
                self._assert_rejected(self._consume(token))

    def test_cached_response_not_served_after_owner_deactivated(self):
        """The token is validated before the response cache is read, so a cached feed is not served either."""
        token = self._share()
        response = self._consume(token)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["iocs"])

        self._set_owner_active(False)

        self._assert_rejected(self._consume(token))

    def test_consume_works_again_after_owner_reactivated(self):
        """Unlike revoking, deactivating is reversible: the link works again once the owner is reactivated."""
        token = self._share()
        self._set_owner_active(False)
        self._assert_rejected(self._consume(token))

        self._set_owner_active(True)

        response = self._consume(token)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["iocs"])

    def test_staff_can_revoke_link_of_deactivated_owner(self):
        """Revoking does not check the owner, so staff can still revoke such a link for good."""
        token = self._share()
        self._set_owner_active(False)
        staff_client = APIClient()
        staff_client.force_authenticate(user=self.superuser)

        response = staff_client.post(f"/api/feeds/revoke/{token}")

        self.assertEqual(response.status_code, 200)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        self.assertTrue(ShareToken.objects.get(token_hash=token_hash).revoked)


class FeedsAdvancedPayloadHashesTestCase(CustomTestCase):
    """Payload hashes are exposed on the authenticated per-IOC feeds only."""

    def setUp(self):
        super().setUp()
        self.client = APIClient()
        self.client.force_authenticate(user=self.superuser)

        self.hash_b = "b" * 64
        self.hash_a = "a" * 64
        self.hash_other = "c" * 64
        # stored uppercase to cover rows written before the Lower("sha256") constraint
        self.hash_upper = "D" * 64

        for sha256_hash in (self.hash_b, self.hash_a, self.hash_upper):
            HoneypotPayload.objects.create(sha256=sha256_hash).iocs.add(self.ioc)
        HoneypotPayload.objects.create(sha256=self.hash_other).iocs.add(self.ioc_2)

    @property
    def expected_hashes(self) -> list[str]:
        """The IOC's hashes, lowercased and sorted, as the feed should return them."""
        return sorted([self.hash_a, self.hash_b, self.hash_upper.lower()])

    def get_ioc(self, iocs: list[dict], value: str) -> dict:
        target_ioc = next((i for i in iocs if i["value"] == value), None)
        self.assertIsNotNone(target_ioc)
        return target_ioc

    def test_payload_hashes_in_json_feed(self):
        response = self.client.get("/api/feeds/advanced/?verbose=true")
        self.assertEqual(response.status_code, 200)

        target_ioc = self.get_ioc(response.json()["iocs"], self.ioc.name)
        self.assertEqual(target_ioc["payload_hashes"], self.expected_hashes)

    def test_payload_hashes_in_ndjson_feed(self):
        response = self.client.get("/api/feeds/advanced/?format=ndjson&verbose=true")
        body = b"".join(response.streaming_content).decode("utf-8")
        iocs = [json.loads(line) for line in body.split("\n") if line.strip()]

        target_ioc = self.get_ioc(iocs, self.ioc.name)
        self.assertEqual(target_ioc["payload_hashes"], self.expected_hashes)

    def test_payload_hashes_in_paginated_feed(self):
        response = self.client.get("/api/feeds/advanced/?paginate=true&page_size=10&page=1&verbose=true")
        self.assertEqual(response.status_code, 200)

        target_ioc = self.get_ioc(response.json()["results"]["iocs"], self.ioc.name)
        self.assertEqual(target_ioc["payload_hashes"], self.expected_hashes)

    def test_payload_hashes_are_not_shared_between_iocs(self):
        response = self.client.get("/api/feeds/advanced/?verbose=true")
        iocs = response.json()["iocs"]

        self.assertEqual(self.get_ioc(iocs, self.ioc.name)["payload_hashes"], self.expected_hashes)
        self.assertEqual(self.get_ioc(iocs, self.ioc_2.name)["payload_hashes"], [self.hash_other])

    def test_empty_list_when_ioc_has_no_payloads(self):
        response = self.client.get("/api/feeds/advanced/?verbose=true")

        target_ioc = self.get_ioc(response.json()["iocs"], self.ioc_3.name)
        self.assertEqual(target_ioc["payload_hashes"], [])

    def test_payload_hashes_absent_without_verbose(self):
        """Not gated behind verbose: the field is omitted, not just emptied, to keep the default payload small."""
        response = self.client.get("/api/feeds/advanced/")
        self.assertEqual(response.status_code, 200)

        target_ioc = self.get_ioc(response.json()["iocs"], self.ioc.name)
        self.assertNotIn("payload_hashes", target_ioc)

    def test_payload_hashes_in_consumed_shared_feed(self):
        """A shared token replays the advanced feed, so a verbose share carries the hashes too."""
        share_response = self.client.post("/api/feeds/share?verbose=true")
        token = share_response.json()["url"].split("/")[-1]

        self.client.logout()
        consume_response = self.client.get(f"/api/feeds/consume/{token}")
        self.assertEqual(consume_response.status_code, 200)

        target_ioc = self.get_ioc(consume_response.json()["iocs"], self.ioc.name)
        self.assertEqual(target_ioc["payload_hashes"], self.expected_hashes)

    def test_no_payload_hashes_in_txt_and_csv_feeds(self):
        for feed_format, content_type in (("txt", "text/plain"), ("csv", "text/csv")):
            with self.subTest(format=feed_format):
                response = self.client.get(f"/api/feeds/advanced/?format={feed_format}&verbose=true")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response["Content-Type"], content_type)
                self.assertNotIn(self.hash_a, response.content.decode("utf-8"))
