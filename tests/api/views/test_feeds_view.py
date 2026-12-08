import json
from unittest.mock import patch

from django.conf import settings
from django.core.cache import cache
from django.test import override_settings

from api.throttles import FeedsThrottle
from greedybear.models import HoneypotPayload
from tests import CustomTestCase


class FeedsViewTestCase(CustomTestCase):
    def test_200_log4pot_feeds(self):
        response = self.client.get("/api/feeds/log4pot/all/recent.json")
        self.assertEqual(response.status_code, 200)
        if settings.FEEDS_LICENSE:
            self.assertEqual(response.json()["license"], settings.FEEDS_LICENSE)
        else:
            self.assertNotIn("license", response.json())

        iocs = response.json()["iocs"]
        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)

        # feed_type now derived from honeypot M2M
        self.assertIn("log4pot", target_ioc["feed_type"])
        self.assertIn("cowrie", target_ioc["feed_type"])
        self.assertIn("heralding", target_ioc["feed_type"])
        self.assertIn("ciscoasa", target_ioc["feed_type"])
        self.assertEqual(target_ioc["attack_count"], 1)
        self.assertEqual(target_ioc["scanner"], True)
        self.assertEqual(target_ioc["payload_request"], True)
        self.assertEqual(target_ioc["recurrence_probability"], self.ioc.recurrence_probability)
        self.assertEqual(target_ioc["expected_interactions"], self.ioc.expected_interactions)

    def test_200_ndjson_feed(self):
        response = self.client.get("/api/feeds/all/all/recent.ndjson")
        self.assertIn("application/x-ndjson", response.headers.get("Content-Type", ""))
        self.assertEqual(response.headers.get("X-Accel-Buffering"), "no")
        self.assertEqual(response.status_code, 200)
        body = b"".join(response.streaming_content).decode("utf-8")
        lines = [line for line in body.split("\n") if line.strip()]
        iocs = [json.loads(line) for line in lines]
        values = [ioc["value"] for ioc in iocs]
        self.assertIn(self.ioc.name, values)

    @override_settings(FEEDS_LICENSE="https://example.com/license")
    def test_200_all_feeds_with_license(self):
        """Test feeds endpoint when FEEDS_LICENSE is populated"""
        response = self.client.get("/api/feeds/all/all/recent.json")
        self.assertEqual(response.status_code, 200)
        self.assertIn("license", response.json())
        self.assertEqual(response.json()["license"], "https://example.com/license")

    @override_settings(FEEDS_LICENSE="")
    def test_200_all_feeds_without_license(self):
        """Test feeds endpoint when FEEDS_LICENSE is empty"""
        response = self.client.get("/api/feeds/all/all/recent.json")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("license", response.json())

    def test_200_general_feeds(self):
        response = self.client.get("/api/feeds/heralding/all/recent.json")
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

    def test_200_feeds_scanner_inclusion(self):
        response = self.client.get("/api/feeds/heralding/all/recent.json?include_mass_scanners")
        self.assertEqual(response.status_code, 200)
        if settings.FEEDS_LICENSE:
            self.assertEqual(response.json()["license"], settings.FEEDS_LICENSE)
        else:
            self.assertNotIn("license", response.json())
        # Expecting 3 because setupTestData creates 3 IOCs (ioc, ioc_2, ioc_domain) associated with Heralding
        self.assertEqual(len(response.json()["iocs"]), 3)

    def test_400_feeds_rejects_advanced_only_params(self):
        # feed_size is only accepted by the advanced feed
        response = self.client.get("/api/feeds/all/all/recent.json?feed_size=1")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"feed_size": ["Unknown query parameter."]})

    def test_400_feeds(self):
        response = self.client.get("/api/feeds/test/all/recent.json")
        self.assertEqual(response.status_code, 400)

    def test_200_feeds_pagination(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 2)
        self.assertEqual(response.json()["total_pages"], 1)

    def test_200_feeds_pagination_inclusion_mass(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all&include_mass_scanners")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 3)

    def test_200_feeds_pagination_inclusion_tor(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all&include_tor_exit_nodes")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 3)

    def test_tpot_tor_exit_label_is_excluded_by_default(self):
        # T-Pot (listbot) labels Tor exit nodes as "tor exit"
        self.ioc_3.ip_reputation = "tor exit"
        self.ioc_3.save()

        response = self.client.get("/api/feeds/all/all/recent.json")
        self.assertNotIn(self.ioc_3.name, [ioc["value"] for ioc in response.json()["iocs"]])

        response = self.client.get("/api/feeds/all/all/recent.json?include_tor_exit_nodes")
        self.assertIn(self.ioc_3.name, [ioc["value"] for ioc in response.json()["iocs"]])

    def test_200_feeds_pagination_inclusion_mass_and_tor(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all&include_mass_scanners&include_tor_exit_nodes")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 4)

    def test_200_feeds_filter_ip_only(self):
        response = self.client.get("/api/feeds/all/all/recent.json?ioc_type=ip")
        self.assertEqual(response.status_code, 200)
        # Should only return IP addresses, not domains
        for ioc in response.json()["iocs"]:
            # Verify all returned values are IPs (contain dots and numbers pattern)
            self.assertRegex(ioc["value"], r"^\d+\.\d+\.\d+\.\d+$")

    def test_200_feeds_filter_domain_only(self):
        response = self.client.get("/api/feeds/all/all/recent.json?ioc_type=domain")
        self.assertEqual(response.status_code, 200)
        # Should only return domains, not IPs
        self.assertGreater(len(response.json()["iocs"]), 0)
        for ioc in response.json()["iocs"]:
            # Verify all returned values are domains (contain alphabetic characters)
            self.assertRegex(ioc["value"], r"[a-zA-Z]")

    def test_200_feeds_pagination_filter_ip(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all&ioc_type=ip&include_mass_scanners&include_tor_exit_nodes")
        self.assertEqual(response.status_code, 200)
        # Should return only IPs (3 in test data)
        self.assertEqual(response.json()["count"], 3)

    def test_200_feeds_pagination_filter_domain(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all&ioc_type=domain")
        self.assertEqual(response.status_code, 200)
        # Should return only domains (1 in test data)
        self.assertEqual(response.json()["count"], 1)

    def test_200_feeds_multi_type_union(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=cowrie,heralding&attack_type=all")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 2)
        returned_values = {ioc["value"] for ioc in response.json()["results"]["iocs"]}
        self.assertIn(self.ioc.name, returned_values)
        self.assertIn(self.ioc_domain.name, returned_values)

    def test_paginated_feed_asn(self):
        """Expose an integer for a known ASN and null for an IOC without one."""
        response = self.client.get("/api/feeds/?page=1")
        self.assertEqual(response.status_code, 200)
        iocs = {ioc["value"]: ioc for ioc in response.json()["results"]["iocs"]}
        for name, expected_asn in ((self.ioc.name, int(self.as_obj.asn)), (self.ioc_domain.name, None)):
            with self.subTest(name=name):
                self.assertEqual(iocs[name]["asn"], expected_asn)
                self.assertNotIn("autonomous_system_id", iocs[name])

    def test_400_feeds_pagination_rejects_advanced_only_params(self):
        # feed_size is only accepted by the advanced feed
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all&feed_size=1")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"feed_size": ["Unknown query parameter."]})

    def test_400_feeds_pagination_rejects_format(self):
        # the paginated feed is always JSON
        response = self.client.get("/api/feeds/?page_size=10&page=1&format=csv")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"], {"format": ["Unknown query parameter."]})

    def test_400_feeds_rejects_path_params_in_query(self):
        # the URL path already sets these, so query params with the same names would be ignored
        response = self.client.get("/api/feeds/all/all/recent.json?feed_type=cowrie&attack_type=scanner&prioritize=persistent&format=csv")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(set(response.json()["errors"]), {"feed_type", "attack_type", "prioritize", "format"})

    def test_400_feeds_multi_type_with_invalid(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=cowrie,invalid_type&attack_type=all")
        self.assertEqual(response.status_code, 400)

    def test_400_feeds_pagination(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=test")
        self.assertEqual(response.status_code, 400)

    def test_200_feeds_pagination_ordering_value_desc(self):
        response = self.client.get(
            "/api/feeds/?page_size=50&page=1&feed_type=all&attack_type=all&prioritize=recent&ordering=-value&include_mass_scanners&include_tor_exit_nodes"
        )
        self.assertEqual(response.status_code, 200)

        values = [ioc["value"] for ioc in response.json()["results"]["iocs"]]
        self.assertEqual(values, sorted(values, reverse=True))

    def test_200_feeds_pagination_ordering_value_asc(self):
        response = self.client.get(
            "/api/feeds/?page_size=50&page=1&feed_type=all&attack_type=all&prioritize=recent&ordering=value&include_mass_scanners&include_tor_exit_nodes"
        )
        self.assertEqual(response.status_code, 200)

        values = [ioc["value"] for ioc in response.json()["results"]["iocs"]]
        self.assertEqual(values, sorted(values))

    def test_400_feeds_ordering_multi_valued_relation(self):
        """Relation names are off the allowlist; the join used to duplicate IOCs."""
        for name in ("tags", "honeypots", "sensors", "credentials", "payloads", "related_ioc", "cowriesession"):
            with self.subTest(ordering=name):
                response = self.client.get(f"/api/feeds/all/all/recent.json?ordering={name}")
                self.assertEqual(response.status_code, 400)
                errors = response.json()
                self.assertIn("ordering", errors.get("errors", errors))

    def test_400_feeds_ordering_list_field(self):
        """Array columns are off the allowlist too."""
        for name in ("days_seen", "related_urls", "http_attack_types", "destination_ports", "protocols", "cves"):
            with self.subTest(ordering=name):
                response = self.client.get(f"/api/feeds/all/all/recent.json?ordering={name}")
                self.assertEqual(response.status_code, 400)
                errors = response.json()
                self.assertIn("ordering", errors.get("errors", errors))

    def test_400_feeds_pagination_ordering_multi_valued_relation(self):
        """The paginated feed inflated count/total_pages by the number of related rows."""
        response = self.client.get("/api/feeds/?feed_type=all&attack_type=all&ordering=honeypots")
        self.assertEqual(response.status_code, 400)

    def test_200_feeds_returns_each_ioc_once(self):
        """self.ioc sits on four honeypots; it must still produce a single feed row."""
        response = self.client.get("/api/feeds/all/all/recent.json?ordering=-last_seen")
        self.assertEqual(response.status_code, 200)
        values = [ioc["value"] for ioc in response.json()["iocs"]]
        self.assertEqual(len(values), len(set(values)))
        self.assertEqual(values.count(self.ioc.name), 1)

    def test_feeds_endpoint_uses_feeds_throttle(self):
        cache.clear()
        try:
            with patch.object(FeedsThrottle, "THROTTLE_RATES", {"feeds": "1/minute"}):
                first = self.client.get("/api/feeds/all/all/recent.json")
                second = self.client.get("/api/feeds/all/all/recent.json")
        finally:
            cache.clear()

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)

    def test_feeds_pagination_endpoint_uses_feeds_throttle(self):
        url = "/api/feeds/?page_size=10&page=1&feed_type=all&attack_type=all"
        cache.clear()
        try:
            with patch.object(FeedsThrottle, "THROTTLE_RATES", {"feeds": "1/minute"}):
                first = self.client.get(url)
                second = self.client.get(url)
        finally:
            cache.clear()

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)


class PublicFeedsPayloadHashesTestCase(CustomTestCase):
    """Payload hashes are reserved for the authenticated feeds."""

    def setUp(self):
        super().setUp()
        self.payload_hash = "e" * 64
        HoneypotPayload.objects.create(sha256=self.payload_hash).iocs.add(self.ioc)

    def test_no_payload_hashes_in_simple_feed(self):
        response = self.client.get("/api/feeds/all/all/recent.json")
        self.assertEqual(response.status_code, 200)

        target_ioc = next((i for i in response.json()["iocs"] if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertNotIn("payload_hashes", target_ioc)

    def test_no_payload_hashes_in_public_paginated_feed(self):
        response = self.client.get("/api/feeds/?page_size=10&page=1")
        self.assertEqual(response.status_code, 200)

        target_ioc = next((i for i in response.json()["results"]["iocs"] if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertNotIn("payload_hashes", target_ioc)

    def test_no_payload_hashes_in_simple_ndjson_feed(self):
        response = self.client.get("/api/feeds/all/all/recent.ndjson")
        body = b"".join(response.streaming_content).decode("utf-8")
        iocs = [json.loads(line) for line in body.split("\n") if line.strip()]

        target_ioc = next((i for i in iocs if i["value"] == self.ioc.name), None)
        self.assertIsNotNone(target_ioc)
        self.assertNotIn("payload_hashes", target_ioc)
