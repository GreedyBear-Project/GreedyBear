from datetime import date, datetime
from unittest.mock import Mock, patch

from greedybear.consts import IP
from greedybear.cronjobs.extraction.hit import Hit
from greedybear.cronjobs.extraction.utils import (
    get_ip_reputation_tags,
    group_valid_hits_by_ip,
    iocs_from_hits,
    is_whatsmyip_domain,
    threatfox_submission,
)
from greedybear.enums import IpReputation, IpReputationSource
from greedybear.models import MassScanner, TorExitNode

from . import CustomTestCase, ExtractionTestCase


class TestIsWhatsmyipDomain(CustomTestCase):
    def test_returns_true_for_known_domain(self):
        result = is_whatsmyip_domain("some.domain.com", {"some.domain.com"})
        self.assertTrue(result)

    def test_returns_false_for_unknown_domain(self):
        result = is_whatsmyip_domain("another.domain.com", {"some.domain.com"})
        self.assertFalse(result)


class TestGetIpReputationTags(CustomTestCase):
    def test_listbot_value_becomes_listbot_tag(self):
        result = get_ip_reputation_tags("1.2.3.4", IpReputation.KNOWN_ATTACKER, set(), set())
        self.assertEqual(result, {IpReputationSource.LISTBOT: IpReputation.KNOWN_ATTACKER})

    def test_mass_scanner_list_adds_maltrail_tag(self):
        result = get_ip_reputation_tags("1.2.3.4", "", {"1.2.3.4"}, set())
        self.assertEqual(result, {IpReputationSource.MALTRAIL: IpReputation.MASS_SCANNER})

    def test_tor_list_adds_tor_tag(self):
        result = get_ip_reputation_tags("1.2.3.4", "", set(), {"1.2.3.4"})
        self.assertEqual(result, {IpReputationSource.TOR: IpReputation.TOR_EXIT_NODE})

    def test_sources_do_not_overwrite_each_other(self):
        result = get_ip_reputation_tags("1.2.3.4", IpReputation.KNOWN_ATTACKER, {"1.2.3.4"}, {"1.2.3.4"})
        self.assertEqual(
            result,
            {
                IpReputationSource.LISTBOT: IpReputation.KNOWN_ATTACKER,
                IpReputationSource.MALTRAIL: IpReputation.MASS_SCANNER,
                IpReputationSource.TOR: IpReputation.TOR_EXIT_NODE,
            },
        )

    def test_no_reputation_gives_no_tags(self):
        result = get_ip_reputation_tags("1.2.3.4", "", {"5.6.7.8"}, {"5.6.7.8"})
        self.assertEqual(result, {})


class TestGroupValidHitsByIp(CustomTestCase):
    def _hit(self, src_ip):
        return Hit({"src_ip": src_ip})

    def test_keeps_valid_grouped_by_ip(self):
        grouped = group_valid_hits_by_ip([self._hit("1.2.3.4"), self._hit("1.2.3.4"), self._hit("5.6.7.8")])
        self.assertEqual(set(grouped), {"1.2.3.4", "5.6.7.8"})
        self.assertEqual(len(grouped["1.2.3.4"]), 2)
        self.assertEqual(type(grouped), dict)

    def test_drops_malformed_ips(self):
        grouped = group_valid_hits_by_ip([self._hit("1.2.3.4"), self._hit("unknown"), self._hit("-")])
        self.assertEqual(set(grouped), {"1.2.3.4"})

    def test_empty_input_returns_empty_dict(self):
        self.assertEqual(group_valid_hits_by_ip([]), {})

    def test_equivalent_ip_forms_are_grouped_together(self):
        grouped = group_valid_hits_by_ip(
            [
                self._hit("2001:DB8::1"),
                self._hit("2001:db8::1"),
                self._hit("2001:0db8:0:0:0:0:0:0001"),
                self._hit("::ffff:1.2.3.4"),
            ]
        )
        self.assertEqual(set(grouped), {"2001:db8::1", "1.2.3.4"})
        self.assertEqual(len(grouped["2001:db8::1"]), 3)


class IocsFromHitsTestCase(CustomTestCase):
    def _create_hit(
        self,
        src_ip="1.2.3.4",
        dest_port=22,
        timestamp="2025-01-01T12:00:00.000Z",
        hit_type="Cowrie",
        ip_rep="",
        asn=None,
        sensor=None,
        username=None,
        password=None,
    ):
        hit = {
            "src_ip": src_ip,
            "dest_port": dest_port,
            "@timestamp": timestamp,
            "type": hit_type,
            "ip_rep": ip_rep,
        }
        if asn:
            hit["geoip"] = {"asn": asn}
        if sensor:
            hit["_sensor"] = sensor
        if username is not None:
            hit["username"] = username
        if password is not None:
            hit["password"] = password
        return Hit(hit)

    def test_creates_ioc_from_single_hit(self):
        hits = [self._create_hit(src_ip="8.8.8.8", dest_port=22)]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.name, "8.8.8.8")
        self.assertEqual(ioc.type, IP)

    def test_groups_hits_by_ip(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", dest_port=22),
            self._create_hit(src_ip="8.8.8.8", dest_port=80),
            self._create_hit(src_ip="8.8.8.8", dest_port=443),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.attack_count, 1)
        self.assertEqual(ioc.interaction_count, 3)

    def test_creates_separate_iocs_for_different_ips(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8"),
            self._create_hit(src_ip="1.1.1.1"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 2)
        names = {ioc.name for ioc in iocs}
        self.assertEqual(names, {"8.8.8.8", "1.1.1.1"})

    def test_malformed_src_ip_skipped_without_dropping_chunk(self):
        # A single malformed address must not poison the bulk prefetch
        # queries (GenericIPAddressField rejects non-IP strings) nor abort
        # the whole chunk: valid IPs around it still produce IOCs.
        hits = [
            self._create_hit(src_ip="1.2.3.4"),
            self._create_hit(src_ip="unknown"),
            self._create_hit(src_ip="5.6.7.8"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual({ioc.name for ioc in iocs}, {"1.2.3.4", "5.6.7.8"})

    def test_collects_every_day_with_a_hit(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-03T23:59:00.000Z"),
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T08:00:00.000Z"),
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T09:00:00.000Z"),
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-05T00:01:00.000Z"),
        ]
        ioc = iocs_from_hits(hits)[0]
        self.assertEqual(ioc.days_seen, [date(2025, 1, 1), date(2025, 1, 3), date(2025, 1, 5)])

    def test_single_day_gives_single_day_seen(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T12:00:00.000Z"),
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T12:05:00.000Z"),
        ]
        ioc = iocs_from_hits(hits)[0]
        self.assertEqual(ioc.days_seen, [date(2025, 1, 1)])

    def test_days_seen_are_kept_per_ip(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T12:00:00.000Z"),
            self._create_hit(src_ip="1.1.1.1", timestamp="2025-01-02T12:00:00.000Z"),
        ]
        days_by_ip = {ioc.name: ioc.days_seen for ioc in iocs_from_hits(hits)}
        self.assertEqual(days_by_ip, {"8.8.8.8": [date(2025, 1, 1)], "1.1.1.1": [date(2025, 1, 2)]})

    def test_aggregates_destination_ports(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", dest_port=22),
            self._create_hit(src_ip="8.8.8.8", dest_port=80),
            self._create_hit(src_ip="8.8.8.8", dest_port=443),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.destination_ports, [22, 80, 443])

    def test_deduplicates_ports(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", dest_port=22),
            self._create_hit(src_ip="8.8.8.8", dest_port=22),
            self._create_hit(src_ip="8.8.8.8", dest_port=22),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.destination_ports, [22])

    def test_handles_missing_dest_port(self):
        hits = [
            Hit({"src_ip": "8.8.8.8", "@timestamp": "2025-01-01T12:00:00.000Z"}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.destination_ports, [])

    def test_extracts_asn_from_geoip(self):
        hits = [self._create_hit(src_ip="8.8.8.8", asn=15169)]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.autonomous_system.asn, 15169)

    def test_handles_missing_geoip(self):
        hits = [Hit({"src_ip": "8.8.8.8", "@timestamp": "2025-01-01T12:00:00.000Z"})]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertIsNone(ioc.autonomous_system)

    def test_geoip_from_later_hit_when_first_has_none(self):
        """ASN and country must be taken from any geoip-enriched hit, not only hits[0]."""
        hits = [
            self._create_hit(src_ip="1.2.3.4"),
            self._create_hit(src_ip="1.2.3.4", asn=13335),
        ]
        hits[1]["geoip"]["as_org"] = "CLOUDFLARE"
        hits[1]["geoip"]["country_name"] = "United States"

        iocs = iocs_from_hits(hits)
        ioc = iocs[0]

        self.assertIsNotNone(ioc.autonomous_system)
        self.assertEqual(ioc.autonomous_system.asn, 13335)
        self.assertEqual(ioc.attacker_country, "United States")

    def test_ip_rep_from_later_hit_when_first_has_none(self):
        """ip_rep should be read from first hit that carries it, not blindly hits[0]."""
        hits = [
            self._create_hit(src_ip="1.2.3.4", ip_rep=""),
            self._create_hit(src_ip="1.2.3.4", ip_rep="known_attacker"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc._reputation_tags_to_add, {IpReputationSource.LISTBOT: "known_attacker"})

    def test_extracts_timestamps(self):
        hits = [
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T10:00:00.000Z"),
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T12:00:00.000Z"),
            self._create_hit(src_ip="8.8.8.8", timestamp="2025-01-01T11:00:00.000Z"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.first_seen, datetime.fromisoformat("2025-01-01T10:00:00.000"))
        self.assertEqual(ioc.last_seen, datetime.fromisoformat("2025-01-01T12:00:00.000"))

    def test_filters_loopback_addresses(self):
        hits = [
            self._create_hit(src_ip="127.0.0.1"),
            self._create_hit(src_ip="8.8.8.8"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.name, "8.8.8.8")

    def test_filters_private_addresses(self):
        hits = [
            self._create_hit(src_ip="192.168.1.1"),
            self._create_hit(src_ip="10.0.0.1"),
            self._create_hit(src_ip="172.16.0.1"),
            self._create_hit(src_ip="8.8.8.8"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.name, "8.8.8.8")

    def test_keeps_non_global_addresses_when_allowed(self):
        hits = [
            self._create_hit(src_ip="192.168.1.1"),
            self._create_hit(src_ip="127.0.0.1"),
            self._create_hit(src_ip="fc00::1"),
            self._create_hit(src_ip="8.8.8.8"),
        ]
        iocs = iocs_from_hits(hits, allow_non_global=True)
        self.assertEqual({ioc.name for ioc in iocs}, {"192.168.1.1", "127.0.0.1", "fc00::1", "8.8.8.8"})

    def test_filters_multicast_addresses(self):
        hits = [
            self._create_hit(src_ip="224.0.0.1"),
            self._create_hit(src_ip="8.8.8.8"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.name, "8.8.8.8")

    def test_filters_link_local_addresses(self):
        hits = [
            self._create_hit(src_ip="169.254.1.1"),
            self._create_hit(src_ip="8.8.8.8"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.name, "8.8.8.8")

    def test_filters_reserved_addresses(self):
        hits = [
            self._create_hit(src_ip="0.0.0.0"),
            self._create_hit(src_ip="8.8.8.8"),
        ]
        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        self.assertEqual(ioc.name, "8.8.8.8")

    def test_counts_login_attempts_from_credentials(self):
        """Hits with username or password fields are counted as login attempts."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", username="root", password="1234"),
            self._create_hit(src_ip="8.8.8.8", username="admin", password="admin"),
            self._create_hit(src_ip="8.8.8.8", username="test", password="test"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.login_attempts, 3)

    def test_counts_login_attempts_username_only(self):
        """Hits with only username field are counted as login attempts."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", username="root"),
            self._create_hit(src_ip="8.8.8.8", username="admin"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.login_attempts, 2)

    def test_counts_login_attempts_password_only(self):
        """Hits with only password field are counted as login attempts."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", password="1234"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.login_attempts, 1)

    def test_no_login_attempts_without_credentials(self):
        """Hits without username/password fields are not counted as login attempts."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", hit_type="Cowrie"),
            self._create_hit(src_ip="8.8.8.8", hit_type="Cowrie"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.login_attempts, 0)

    def test_mixed_hits_counts_only_credential_hits(self):
        """Only hits with credentials are counted, regardless of honeypot type."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", hit_type="Dionaea", username="admin", password="pass"),
            self._create_hit(src_ip="8.8.8.8", hit_type="Dionaea"),
            self._create_hit(src_ip="8.8.8.8", hit_type="Dionaea", username="root", password="root"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.login_attempts, 2)

    def test_heralding_counts_login_attempts(self):
        """Heralding hits with credentials are counted as login attempts."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", hit_type="Heralding", username="root", password="1234"),
            self._create_hit(src_ip="8.8.8.8", hit_type="Heralding", username="admin", password="admin"),
            self._create_hit(src_ip="8.8.8.8", hit_type="Heralding", username="test", password="test"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.login_attempts, 3)

    def test_mass_scanner_list_adds_maltrail_tag(self):
        MassScanner.objects.create(ip_address="8.8.8.8")
        hits = [self._create_hit(src_ip="8.8.8.8", ip_rep=IpReputation.KNOWN_ATTACKER)]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(
            ioc._reputation_tags_to_add,
            {IpReputationSource.LISTBOT: IpReputation.KNOWN_ATTACKER, IpReputationSource.MALTRAIL: IpReputation.MASS_SCANNER},
        )

    def test_tor_list_adds_tor_tag(self):
        TorExitNode.objects.create(ip_address="9.9.9.9")
        hits = [self._create_hit(src_ip="9.9.9.9")]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc._reputation_tags_to_add, {IpReputationSource.TOR: IpReputation.TOR_EXIT_NODE})

    def test_empty_hits_returns_empty_list(self):
        iocs = iocs_from_hits([])
        self.assertEqual(iocs, [])

    def test_collects_sensors_from_hits(self):
        """Test that sensors are collected from hits and returned"""
        from greedybear.models import Sensor

        sensor1 = Sensor.objects.create(address="10.0.0.1")
        sensor2 = Sensor.objects.create(address="10.0.0.2")

        hits = [
            self._create_hit(src_ip="8.8.8.8", sensor=sensor1),
            self._create_hit(src_ip="8.8.8.8", sensor=sensor2),
            self._create_hit(src_ip="8.8.8.8", sensor=sensor1),  # Duplicate - should be deduplicated
        ]
        iocs = iocs_from_hits(hits)

        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        sensors = ioc._sensors_to_add
        self.assertEqual(len(sensors), 2)
        sensor_addresses = {s.address for s in sensors}
        self.assertEqual(sensor_addresses, {"10.0.0.1", "10.0.0.2"})

    def test_returns_empty_sensors_when_no_sensor_in_hits(self):
        """Test that empty sensor list is returned when hits have no sensor"""
        hits = [self._create_hit(src_ip="8.8.8.8")]
        iocs = iocs_from_hits(hits)

        self.assertEqual(len(iocs), 1)
        ioc = iocs[0]
        sensor = getattr(ioc, "_sensors_to_add", [])
        self.assertEqual(sensor, [])

    def test_ioc_attacker_country_set_correctly(self):
        """Verify that iocs_from_hits sets src_ip and attacker_country correctly."""
        hits = [
            self._create_hit(
                src_ip="8.8.8.8",
                dest_port=22,
                hit_type="Cowrie",
                asn=12345,
            )
        ]

        # manually injecting the geo
        hits[0] = Hit({**hits[0], "geoip": {"country_name": "Nepal"}})

        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)

        ioc = iocs[0]

        # verifying the ip and country
        self.assertEqual(ioc.name, "8.8.8.8")
        self.assertEqual(ioc.attacker_country, "Nepal")

        self.assertEqual(ioc.interaction_count, 1)

    def test_ioc_attacker_country_code_set_correctly(self):
        """Verify that iocs_from_hits extracts country_code2 from geoip."""
        hits = [
            self._create_hit(
                src_ip="8.8.8.8",
                dest_port=22,
                hit_type="Cowrie",
            )
        ]

        hits[0] = Hit({**hits[0], "geoip": {"country_name": "Nepal", "country_code2": "NP"}})

        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)

        ioc = iocs[0]
        self.assertEqual(ioc.attacker_country, "Nepal")
        self.assertEqual(ioc.attacker_country_code, "NP")

    def test_ioc_attacker_country_code_defaults_to_empty(self):
        """Verify that attacker_country_code defaults to empty when geoip has no country_code2."""
        hits = [
            self._create_hit(
                src_ip="8.8.8.8",
                dest_port=22,
                hit_type="Cowrie",
            )
        ]

        hits[0] = Hit({**hits[0], "geoip": {"country_name": "Nepal"}})

        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)

        ioc = iocs[0]
        self.assertEqual(ioc.attacker_country, "Nepal")
        self.assertEqual(ioc.attacker_country_code, "")

    def test_ioc_attacker_country_code_rejects_invalid_length(self):
        """Verify that country codes longer than 2 chars are discarded."""
        hits = [
            self._create_hit(
                src_ip="8.8.8.8",
                dest_port=22,
                hit_type="Cowrie",
            )
        ]

        hits[0] = Hit({**hits[0], "geoip": {"country_name": "Nepal", "country_code2": "NPL"}})

        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)

        ioc = iocs[0]
        self.assertEqual(ioc.attacker_country_code, "")

    def test_ioc_autonomous_system_set_correctly(self):
        """Verify that iocs_from_hits sets autonomous_system FK correctly from hits."""

        hits = [
            self._create_hit(
                src_ip="8.8.8.8",
                dest_port=80,
                hit_type="Cowrie",
            )
        ]

        # Manually injecting the geoip info to simulate AS enrichment
        hits[0] = Hit({**hits[0], "geoip": {"asn": 2945, "as_org": "greedybear", "country_name": "Nepal"}})

        iocs = iocs_from_hits(hits)
        self.assertEqual(len(iocs), 1)

        ioc = iocs[0]

        # Verify autonomous_system is properly created
        self.assertIsNotNone(ioc.autonomous_system)
        self.assertEqual(ioc.autonomous_system.asn, 2945)
        self.assertEqual(ioc.autonomous_system.name, "greedybear")

        # Also check attacker_country is still set correctly
        self.assertEqual(ioc.attacker_country, "Nepal")

    def test_aggregates_protocols_from_hits(self):
        """Protocols from all hits for the same IP are collected and lowercased."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8"), "protocol": "SSH"}),
            Hit({**self._create_hit(src_ip="8.8.8.8"), "protocol": "telnet"}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.protocols, ["ssh", "telnet"])

    def test_deduplicates_protocols(self):
        """Duplicate protocols for the same IP are deduplicated."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8"), "protocol": "ssh"}),
            Hit({**self._create_hit(src_ip="8.8.8.8"), "protocol": "ssh"}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.protocols, ["ssh"])

    def test_dionaea_protocol(self):
        """Dionaea connection.protocol is extracted correctly."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Dionaea"), "connection": {"protocol": "smbd"}}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.protocols, ["smbd"])

    def test_heralding_proto(self):
        """Heralding proto field is extracted correctly."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Heralding"), "proto": "vnc"}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.protocols, ["vnc"])

    def test_suricata_app_proto(self):
        """Suricata app_proto is extracted correctly."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Suricata"), "app_proto": "rfb"}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.protocols, ["rfb"])

    def test_aggregates_cves_from_hits(self):
        """CVEs from all hits for the same IP are collected and uppercased."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Suricata"), "alert": {"cve_id": "cve-2021-44228"}}),
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Suricata"), "alert": {"cve_id": "CVE-2022-0001"}}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.cves, ["CVE-2021-44228", "CVE-2022-0001"])

    def test_deduplicates_cves(self):
        """Duplicate CVEs for the same IP are deduplicated."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Suricata"), "alert": {"cve_id": "CVE-2021-44228"}}),
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Suricata"), "alert": {"cve_id": "CVE-2021-44228"}}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.cves, ["CVE-2021-44228"])

    def test_space_separated_cves_in_single_hit(self):
        """A single hit with multiple space-separated CVEs splits them all."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Suricata"), "alert": {"cve_id": "CVE-2019-12263 CVE-2019-12261 CVE-2019-12260"}}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.cves, ["CVE-2019-12260", "CVE-2019-12261", "CVE-2019-12263"])

    def test_cowrie_cve(self):
        """Cowrie cve field is extracted correctly."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Cowrie"), "cve": "CVE-2026-24061"}),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.cves, ["CVE-2026-24061"])

    def test_cve_with_too_many_digits_is_ignored(self):
        """An over long CVE would not fit the IOC.cves column."""
        hits = [
            Hit({**self._create_hit(src_ip="8.8.8.8", hit_type="Cowrie"), "cve": "CVE-2026-" + "1" * 45}),
        ]
        self.assertEqual(iocs_from_hits(hits)[0].cves, [])

    def test_ciscoasa_hardcoded_cve(self):
        """Every Ciscoasa hit gets CVE-2018-0101 hardcoded."""
        hits = [
            self._create_hit(src_ip="8.8.8.8", hit_type="Ciscoasa"),
        ]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.cves, ["CVE-2018-0101"])

    def test_empty_protocols_and_cves_when_not_in_hits(self):
        """IOC has empty protocols and cves when hits carry neither field."""
        hits = [self._create_hit(src_ip="8.8.8.8")]
        iocs = iocs_from_hits(hits)
        ioc = iocs[0]
        self.assertEqual(ioc.protocols, [])
        self.assertEqual(ioc.cves, [])


class ThreatfoxSubmissionTestCase(ExtractionTestCase):
    def setUp(self):
        self.mock_log = Mock()

    def _create_mock_payload_request(self):
        mock = self._create_mock_ioc()
        mock.payload_request = True
        mock.honeypots.all.return_value = []
        return mock

    def test_skips_non_payload_request_iocs(self):
        ioc_record = self._create_mock_ioc()
        threatfox_submission(ioc_record, ["http://malicious.com/payload"], self.mock_log)
        self.mock_log.warning.assert_not_called()

    @patch("greedybear.cronjobs.extraction.utils.settings")
    def test_warns_when_api_key_missing(self, mock_settings):
        mock_settings.THREATFOX_API_KEY = None
        ioc_record = self._create_mock_payload_request()
        threatfox_submission(ioc_record, ["http://malicious.com/payload"], self.mock_log)
        self.mock_log.warning.assert_called_once_with("Threatfox API Key not available")

    @patch("greedybear.cronjobs.extraction.utils.settings")
    def test_skips_urls_without_path(self, mock_settings):
        mock_settings.THREATFOX_API_KEY = "test-key"
        ioc_record = self._create_mock_payload_request()
        threatfox_submission(ioc_record, ["http://malicious.com", "http://evil.com/"], self.mock_log)
        self.assertTrue(any("skipping" in str(call) for call in self.mock_log.info.call_args_list))

    @patch("greedybear.cronjobs.extraction.utils.HttpClient.post")
    @patch("greedybear.cronjobs.extraction.utils.settings")
    def test_submits_urls_with_path(self, mock_settings, mock_post):
        mock_settings.THREATFOX_API_KEY = "test-key"
        mock_post.return_value = Mock(text='{"status": "ok"}')
        mock_honeypot_cowrie = Mock()
        mock_honeypot_cowrie.name = "Cowrie"
        ioc_record = self._create_mock_payload_request()
        ioc_record.honeypots.all.return_value = [mock_honeypot_cowrie]
        threatfox_submission(ioc_record, ["http://malicious.com/payload.sh"], self.mock_log)
        mock_post.assert_called_once()
        call_kwargs = mock_post.call_args[1]
        self.assertEqual(call_kwargs["headers"]["Auth-Key"], "test-key")
        self.assertIn("http://malicious.com/payload.sh", call_kwargs["json"]["iocs"])

    @patch("greedybear.cronjobs.extraction.utils.HttpClient.post")
    @patch("greedybear.cronjobs.extraction.utils.settings")
    def test_includes_honeypot_names_in_comment(self, mock_settings, mock_post):
        mock_settings.THREATFOX_API_KEY = "test-key"
        mock_post.return_value = Mock(text='{"status": "ok"}')
        ioc_record = self._create_mock_payload_request()
        mock_honeypot_cowrie = Mock()
        mock_honeypot_cowrie.name = "Cowrie"
        mock_honeypot_log4pot = Mock()
        mock_honeypot_log4pot.name = "Log4pot"
        mock_honeypot_dionaea = Mock()
        mock_honeypot_dionaea.name = "Dionaea"
        ioc_record.honeypots.all.return_value = [mock_honeypot_cowrie, mock_honeypot_log4pot, mock_honeypot_dionaea]
        threatfox_submission(ioc_record, ["http://malicious.com/payload.sh"], self.mock_log)
        call_kwargs = mock_post.call_args[1]
        comment = call_kwargs["json"]["comment"]
        self.assertIn("Cowrie", comment)
        self.assertIn("Log4pot", comment)
        self.assertIn("Dionaea", comment)

    @patch("greedybear.cronjobs.extraction.utils.HttpClient.post")
    @patch("greedybear.cronjobs.extraction.utils.settings")
    def test_logs_successful_submission(self, mock_settings, mock_post):
        mock_settings.THREATFOX_API_KEY = "test-key"
        mock_post.return_value = Mock(text='{"status": "ok"}')
        ioc_record = self._create_mock_payload_request()
        threatfox_submission(ioc_record, ["http://malicious.com/payload.sh"], self.mock_log)
        self.assertTrue(any("successful" in str(call) for call in self.mock_log.info.call_args_list))

    @patch("greedybear.cronjobs.extraction.utils.settings")
    def test_filters_mixed_urls(self, mock_settings):
        mock_settings.THREATFOX_API_KEY = "test-key"
        ioc_record = self._create_mock_payload_request()

        with patch("greedybear.cronjobs.extraction.utils.HttpClient.post") as mock_post:
            mock_post.return_value = Mock(text='{"status": "ok"}')
            urls = [
                "http://malicious.com",  # No path - skip
                "http://evil.com/",  # Root path - skip
                "http://bad.com/malware.exe",  # Has path - submit
                "http://worse.com/path/to/payload",  # Has path - submit
            ]
            threatfox_submission(ioc_record, urls, self.mock_log)

            call_kwargs = mock_post.call_args[1]
            submitted_urls = call_kwargs["json"]["iocs"]
            self.assertEqual(len(submitted_urls), 2)
            self.assertIn("http://bad.com/malware.exe", submitted_urls)
            self.assertIn("http://worse.com/path/to/payload", submitted_urls)
