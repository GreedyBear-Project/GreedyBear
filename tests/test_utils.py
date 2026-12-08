# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.

from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from typing import cast

from django.core.exceptions import FieldDoesNotExist
from django.test import SimpleTestCase

from greedybear.consts import DOMAIN, IP, MAX_HOSTNAME_LENGTH
from greedybear.models import IOC, CommandSequence, Credential
from greedybear.utils import (
    PAYLOAD_REQUEST,
    SCANNER,
    clamp_to_field,
    field_max_length,
    fits_field,
    get_attack_type,
    get_catch_up_window,
    get_ioc_type,
    get_nested_value,
    get_time_window,
    hash_command_sequence,
    is_ip_address,
    is_non_global_ip,
    is_sha256hash,
    is_valid_cidr,
    is_valid_domain,
    is_valid_ipv4,
    is_valid_url,
    normalize_ip,
    normalize_sha256,
    parse_url_hostname,
    split_time_window,
)

from . import CustomTestCase


class TestIsValidCIDR(CustomTestCase):
    def test_valid_cidr_returns_true_and_cleaned_cidr(self):
        is_valid, cidr = is_valid_cidr("192.168.1.0/24")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "192.168.1.0/24")

    def test_valid_cidr_edge_cases(self):
        is_valid, cidr = is_valid_cidr("0.0.0.0/0")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "0.0.0.0/0")

        is_valid, cidr = is_valid_cidr("255.255.255.255/32")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "255.255.255.255/32")

        is_valid, cidr = is_valid_cidr("10.0.0.0/8")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "10.0.0.0/8")

    def test_cidr_with_whitespace_strips_and_validates(self):
        is_valid, cidr = is_valid_cidr("  192.168.1.0/24")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "192.168.1.0/24")

        is_valid, cidr = is_valid_cidr("192.168.1.0/24  ")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "192.168.1.0/24")

        is_valid, cidr = is_valid_cidr("  192.168.1.0/24  ")
        self.assertTrue(is_valid)
        self.assertEqual(cidr, "192.168.1.0/24")

    def test_invalid_cidr_out_of_range_octets(self):
        invalid = [
            "256.1.1.0/24",
            "1.256.1.0/24",
            "1.1.256.0/24",
            "999.999.999.999/24",
        ]

        for value in invalid:
            is_valid, cidr = is_valid_cidr(value)
            self.assertFalse(is_valid)
            self.assertIsNone(cidr)

    def test_invalid_cidr_incomplete_format(self):
        invalid = [
            "192.168.1/24",
            "192.168/24",
            "192/24",
            "/24",
        ]

        for value in invalid:
            is_valid, cidr = is_valid_cidr(value)
            self.assertFalse(is_valid)
            self.assertIsNone(cidr)

    def test_invalid_cidr_too_many_octets(self):
        is_valid, cidr = is_valid_cidr("1.2.3.4.5/24")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

    def test_invalid_cidr_domains(self):
        is_valid, cidr = is_valid_cidr("example.com/24")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("sub.example.com/16")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

    def test_invalid_cidr_ipv6_addresses(self):
        is_valid, cidr = is_valid_cidr("2001:db8::/32")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("::1/128")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

    def test_invalid_cidr_random_strings(self):
        is_valid, cidr = is_valid_cidr("/w00tw00t.at.ISC.SANS.DFind:)")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("not a cidr")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

    def test_invalid_cidr_special_characters(self):
        is_valid, cidr = is_valid_cidr("192.168.1.0/24#comment")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("192.168.1.0/24 # comment")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("10.0.0.0/8 some text")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

    def test_invalid_cidr_negative_numbers(self):
        invalid = [
            "-1.1.1.1/24",
            "192.168.1.0/-1",
            "192.168.1.0/33",
        ]

        for value in invalid:
            is_valid, cidr = is_valid_cidr(value)
            self.assertFalse(is_valid)
            self.assertIsNone(cidr)

    def test_invalid_cidr_mask_after_slash(self):
        """Python accepts a mask after the slash, Postgres cidr does not."""
        invalid = [
            "192.168.1.0/255.255.255.0",
            "192.168.1.0/0.0.0.255",
        ]

        for value in invalid:
            is_valid, cidr = is_valid_cidr(value)
            self.assertFalse(is_valid)
            self.assertIsNone(cidr)

    def test_invalid_cidr_host_bits_set(self):
        """A network with host bits set cannot be stored in the cidr column."""
        is_valid, cidr = is_valid_cidr("192.168.1.5/24")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)

        is_valid, cidr = is_valid_cidr("10.0.0.1/8")
        self.assertFalse(is_valid)
        self.assertIsNone(cidr)


class TestIsValidIpv4(CustomTestCase):
    def test_valid_ipv4_returns_true_and_cleaned_ip(self):
        is_valid, ip = is_valid_ipv4("1.2.3.4")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "1.2.3.4")

    def test_valid_ipv4_edge_cases(self):
        # Test boundary values
        is_valid, ip = is_valid_ipv4("0.0.0.0")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "0.0.0.0")

        is_valid, ip = is_valid_ipv4("255.255.255.255")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "255.255.255.255")

        is_valid, ip = is_valid_ipv4("192.168.1.1")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "192.168.1.1")

    def test_ipv4_with_whitespace_strips_and_validates(self):
        # Test leading whitespace
        is_valid, ip = is_valid_ipv4("  1.2.3.4")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "1.2.3.4")

        # Test trailing whitespace
        is_valid, ip = is_valid_ipv4("1.2.3.4  ")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "1.2.3.4")

        # Test both
        is_valid, ip = is_valid_ipv4("  1.2.3.4  ")
        self.assertTrue(is_valid)
        self.assertEqual(ip, "1.2.3.4")

    def test_invalid_ipv4_out_of_range_octets(self):
        # Test octets > 255
        is_valid, ip = is_valid_ipv4("256.1.1.1")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1.256.1.1")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1.1.256.1")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1.1.1.256")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("999.999.999.999")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_incomplete_format(self):
        # Too few octets
        is_valid, ip = is_valid_ipv4("1.2.3")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1.2")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_too_many_octets(self):
        is_valid, ip = is_valid_ipv4("1.2.3.4.5")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_domains(self):
        is_valid, ip = is_valid_ipv4("example.com")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("sub.example.com")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_ipv6_addresses(self):
        # IPv6 should not be valid for IPv4 validation
        is_valid, ip = is_valid_ipv4("2001:0db8:85a3::8a2e:0370:7334")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("::1")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_random_strings(self):
        is_valid, ip = is_valid_ipv4("/w00tw00t.at.ISC.SANS.DFind:)")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("not an ip")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_special_characters(self):
        is_valid, ip = is_valid_ipv4("1.2.3.4#comment")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1.2.3.4 # comment")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

    def test_invalid_ipv4_negative_numbers(self):
        is_valid, ip = is_valid_ipv4("-1.2.3.4")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)

        is_valid, ip = is_valid_ipv4("1.-2.3.4")
        self.assertFalse(is_valid)
        self.assertIsNone(ip)


class TestNormalizeIp(CustomTestCase):
    def test_normalize_ip(self):
        cases = {
            "2001:DB8::1": "2001:db8::1",
            "2001:0db8:0:0:0:0:0:0001": "2001:db8::1",
            "::ffff:1.2.3.4": "1.2.3.4",
            "1.2.3.4": "1.2.3.4",
            " 1.2.3.4 ": "1.2.3.4",
            "not-an-ip": "not-an-ip",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(normalize_ip(raw), expected)


class TestGetIocType(CustomTestCase):
    def test_ipv4_returns_ip(self):
        self.assertEqual(get_ioc_type("1.2.3.4"), IP)

    def test_ipv4_edge_cases(self):
        self.assertEqual(get_ioc_type("0.0.0.0"), IP)
        self.assertEqual(get_ioc_type("255.255.255.255"), IP)
        self.assertEqual(get_ioc_type("192.168.1.1"), IP)

    def test_ipv6_returns_ip(self):
        self.assertEqual(get_ioc_type("2001:db8::1"), IP)
        self.assertEqual(get_ioc_type("::1"), IP)
        self.assertEqual(get_ioc_type("fe80::1ff:fe23:4567:890a"), IP)

    def test_padded_ipv4_still_returns_ip(self):
        self.assertEqual(get_ioc_type("  1.2.3.4  "), IP)

    def test_domain_returns_domain(self):
        self.assertEqual(get_ioc_type("example.com"), DOMAIN)

    def test_subdomain_returns_domain(self):
        self.assertEqual(get_ioc_type("sub.example.com"), DOMAIN)

    def test_invalid_ip_returns_domain(self):
        self.assertEqual(get_ioc_type("256.1.1.1"), DOMAIN)
        self.assertEqual(get_ioc_type("1.2.3"), DOMAIN)


class UtilsTestCase(SimpleTestCase):
    def test_is_ip_address(self):
        # Valid IPv4
        self.assertTrue(is_ip_address("192.168.1.1"))
        self.assertTrue(is_ip_address("8.8.8.8"))
        # Valid IPv6
        self.assertTrue(is_ip_address("2001:0db8:85a3:0000:0000:8a2e:0370:7334"))
        self.assertTrue(is_ip_address("::1"))
        # Invalid IP
        self.assertFalse(is_ip_address("256.256.256.256"))
        self.assertFalse(is_ip_address("not_an_ip"))
        self.assertFalse(is_ip_address(""))

    def test_is_valid_domain(self):
        # Valid domains
        self.assertTrue(is_valid_domain("example.com"))
        self.assertTrue(is_valid_domain("sub.example.co.uk"))
        self.assertTrue(is_valid_domain("valid-domain.org"))

        # Invalid domains (empty)
        self.assertFalse(is_valid_domain(""))

        # Invalid domains (STIX injection characters)
        self.assertFalse(is_valid_domain("example.com'"))
        self.assertFalse(is_valid_domain('example.com"'))
        self.assertFalse(is_valid_domain("example.com\\"))
        self.assertFalse(is_valid_domain("example.com\n"))
        self.assertFalse(is_valid_domain("example.com\r"))

    def test_is_sha256hash(self):
        # Valid SHA-256
        self.assertTrue(is_sha256hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
        self.assertTrue(is_sha256hash("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"))
        # Invalid SHA-256
        self.assertFalse(is_sha256hash("not_a_hash"))
        self.assertFalse(is_sha256hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85"))  # 63 chars
        self.assertFalse(is_sha256hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8555"))  # 65 chars
        self.assertFalse(is_sha256hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4g49b934ca495991b7852b855"))  # Invalid char 'g'
        self.assertFalse(is_sha256hash(""))

    def test_normalize_sha256(self):
        self.assertEqual(normalize_sha256(f"  {'A' * 64}  "), "a" * 64)

        with self.assertRaises(TypeError):
            normalize_sha256(None)

        for invalid in ("g" * 64, "a" * 63):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_sha256(invalid)

    def test_is_non_global_ip(self):
        self.assertTrue(is_non_global_ip(ip_address("127.0.0.1")))
        self.assertTrue(is_non_global_ip(ip_address("10.0.0.1")))
        self.assertTrue(is_non_global_ip(ip_address("169.254.1.1")))
        self.assertTrue(is_non_global_ip(ip_address("224.0.0.1")))
        self.assertTrue(is_non_global_ip(ip_address("240.0.0.1")))
        self.assertTrue(is_non_global_ip(ip_address("::1")))
        self.assertTrue(is_non_global_ip(ip_address("fc00::1")))

        self.assertFalse(is_non_global_ip(ip_address("8.8.8.8")))
        self.assertFalse(is_non_global_ip(ip_address("2001:4860:4860::8888")))

    def test_is_valid_url(self):
        # Valid URLs (Must have http/https, a domain, and a path)
        self.assertTrue(is_valid_url("https://example.com/payload.exe"))
        self.assertTrue(is_valid_url("http://192.168.1.100/malware/sh"))

        # Invalid URLs (Missing path)
        self.assertFalse(is_valid_url("https://example.com"))
        self.assertFalse(is_valid_url("https://example.com/"))

        # Invalid URLs (Bad or missing schemes)
        self.assertFalse(is_valid_url("ftp://example.com/file.zip"))
        self.assertFalse(is_valid_url("example.com/payload.php"))

        # Invalid URLs (Malformatted/empty netloc)
        self.assertFalse(is_valid_url("https:///path/to/file"))
        self.assertFalse(is_valid_url(""))

    def test_get_attack_type(self):
        scanner_hits = [
            {"_related_url": "https://example.com/"},  # Invalid: no path
            {"_related_url": "ftp://badsite.com/payload.exe"},  # Invalid: bad scheme
            {"something_else": "no_url_key_at_all"},
        ]
        self.assertEqual(get_attack_type(scanner_hits), SCANNER)

        payload_hits = [
            {"_related_url": "https://example.com/"},  # Invalid hit
            {"_related_url": "https://example.com/download.exe"},  # Valid hit!
            {"_related_url": "ftp://badsite.com/payload.exe"},  # Invalid hit
        ]
        self.assertEqual(get_attack_type(payload_hits), PAYLOAD_REQUEST)

        self.assertEqual(get_attack_type([]), SCANNER)


class TestParseUrlHostname(SimpleTestCase):
    def test_valid_http(self):
        """Test URL parsing with valid HTTP URL."""
        self.assertEqual(parse_url_hostname("http://example.com/path"), "example.com")

    def test_valid_https(self):
        """Test URL parsing with valid HTTPS URL."""
        self.assertEqual(parse_url_hostname("https://malware.site/payload.exe"), "malware.site")

    def test_with_port(self):
        """Test URL parsing with port number."""
        self.assertEqual(parse_url_hostname("http://evil.com:8080/download"), "evil.com")

    def test_ipv6(self):
        """Test URL parsing with IPv6 address."""
        self.assertEqual(parse_url_hostname("http://[2001:db8::1]/foo"), "2001:db8::1")

    def test_invalid_url(self):
        """Test URL parsing with invalid URL."""
        self.assertIsNone(parse_url_hostname("not_a_url"))

    def test_empty_string(self):
        """Test URL parsing with empty string."""
        self.assertIsNone(parse_url_hostname(""))

    def test_hostname_at_dns_limit_is_accepted(self):
        hostname = f"{'a' * (MAX_HOSTNAME_LENGTH - 4)}.com"
        self.assertEqual(len(hostname), MAX_HOSTNAME_LENGTH)
        self.assertEqual(parse_url_hostname(f"http://{hostname}/payload"), hostname)

    def test_hostname_over_dns_limit_is_rejected(self):
        hostname = f"{'a' * (MAX_HOSTNAME_LENGTH - 3)}.com"
        self.assertEqual(len(hostname), MAX_HOSTNAME_LENGTH + 1)
        self.assertIsNone(parse_url_hostname(f"http://{hostname}/payload"))

    def test_hostname_over_ioc_name_width_is_rejected(self):
        """A hostname wider than the IOC.name column never reaches it."""
        hostname = f"{'a' * 300}.com"
        self.assertIsNone(parse_url_hostname(f"http://{hostname}/payload"))

    def test_dns_limit_fits_the_ioc_name_column(self):
        """If IOC.name ever shrinks below the DNS limit, this guard stops protecting it."""
        name_width = cast("int", IOC._meta.get_field("name").max_length)
        self.assertLessEqual(MAX_HOSTNAME_LENGTH, name_width)


class TestGetNestedValue(SimpleTestCase):
    def test_single_key_returns_value(self):
        result = get_nested_value({"protocol": "ssh"}, "protocol")
        self.assertEqual(result, "ssh")

    def test_nested_path_returns_value(self):
        hit = {"connection": {"protocol": "smbd", "transport": "tcp"}}
        result = get_nested_value(hit, "connection", "protocol")
        self.assertEqual(result, "smbd")

    def test_deep_path_returns_value(self):
        hit = {"a": {"b": {"c": "value"}}}
        result = get_nested_value(hit, "a", "b", "c")
        self.assertEqual(result, "value")

    def test_missing_key_returns_none(self):
        # missing at the first level
        result = get_nested_value({"protocol": "ssh"}, "proto")
        self.assertIsNone(result)
        # missing at the last level
        result = get_nested_value({"connection": {"transport": "tcp"}}, "connection", "protocol")
        self.assertIsNone(result)
        # missing in the middle of the path
        result = get_nested_value({"a": {"b": {}}}, "a", "x", "c")
        self.assertIsNone(result)

    def test_non_dict_intermediate_returns_none(self):
        # T-Pot data is messy: nested fields may be null, list, etc
        result = get_nested_value({"alert": None}, "alert", "cve_id")
        self.assertIsNone(result)
        result = get_nested_value({"alert": "CVE-2021-44228"}, "alert", "cve_id")
        self.assertIsNone(result)
        result = get_nested_value({"alert": [{"cve_id": "CVE-2021-44228"}]}, "alert", "cve_id")
        self.assertIsNone(result)
        result = get_nested_value({"connection": 22}, "connection", "protocol")
        self.assertIsNone(result)

    def test_non_dict_input_returns_none(self):
        result = get_nested_value("not a dict", "protocol")
        self.assertIsNone(result)
        result = get_nested_value(None, "protocol")
        self.assertIsNone(result)

    def test_empty_path_returns_none(self):
        # honeypot types without a field mapping must not yield the whole hit
        hit = {"type": "Honeytrap", "src_ip": "1.2.3.4", "protocol": "ssh"}
        self.assertIsNone(get_nested_value(hit))
        self.assertIsNone(get_nested_value(hit, *()))

    def test_falsy_values_returned_verbatim(self):
        result = get_nested_value({"protocol": ""}, "protocol")
        self.assertEqual(result, "")
        result = get_nested_value({"dest_port": 0}, "dest_port")
        self.assertEqual(result, 0)
        result = get_nested_value({"alert": {"cve_id": []}}, "alert", "cve_id")
        self.assertEqual(result, [])
        result = get_nested_value({"protocol": None}, "protocol")
        self.assertIsNone(result)

    def test_input_not_mutated(self):
        hit = {"connection": {"protocol": "smbd"}}
        get_nested_value(hit, "connection", "protocol")
        get_nested_value(hit, "connection", "missing")
        self.assertEqual(hit, {"connection": {"protocol": "smbd"}})


class TestClampToField(SimpleTestCase):
    def test_clamps_to_char_field_width(self):
        result = clamp_to_field(Credential, "username", "x" * 300)
        self.assertEqual(len(result), 256)

    def test_clamps_to_array_inner_field_width(self):
        """An ArrayField stores each element in its inner field, so that is the limit."""
        result = clamp_to_field(CommandSequence, "commands", "x" * 2000)
        self.assertEqual(len(result), 1024)

    def test_short_value_is_untouched(self):
        self.assertEqual(clamp_to_field(Credential, "username", "admin"), "admin")

    def test_empty_value_is_untouched(self):
        self.assertEqual(clamp_to_field(Credential, "username", ""), "")

    def test_field_without_max_length_is_untouched(self):
        value = "x" * 5000
        self.assertEqual(clamp_to_field(CommandSequence, "commands_hash", value[:64]), value[:64])
        self.assertEqual(clamp_to_field(CommandSequence, "first_seen", value), value)

    def test_limit_follows_the_schema(self):
        """The point of the helper: widen the column and the clamp widens with it."""
        oversized = "x" * 5000
        for model, field_name in ((Credential, "username"), (Credential, "password")):
            with self.subTest(field=field_name):
                declared = model._meta.get_field(field_name).max_length
                self.assertEqual(len(clamp_to_field(model, field_name, oversized)), declared)

    def test_unknown_field_raises(self):
        with self.assertRaises(FieldDoesNotExist):
            clamp_to_field(Credential, "not_a_field", "value")


class TestFitsField(SimpleTestCase):
    def test_value_at_the_width_fits(self):
        self.assertTrue(fits_field(Credential, "username", "x" * 256))

    def test_value_over_the_width_does_not_fit(self):
        self.assertFalse(fits_field(Credential, "username", "x" * 257))

    def test_array_field_measures_the_inner_field(self):
        """An ArrayField stores each element in its inner field, so that is the limit."""
        self.assertTrue(fits_field(IOC, "related_urls", "x" * 900))
        self.assertFalse(fits_field(IOC, "related_urls", "x" * 901))

    def test_empty_value_fits(self):
        self.assertTrue(fits_field(IOC, "related_urls", ""))

    def test_field_without_max_length_always_fits(self):
        self.assertTrue(fits_field(CommandSequence, "first_seen", "x" * 5000))


class TestFieldMaxLength(SimpleTestCase):
    def test_reads_char_field_width(self):
        self.assertEqual(field_max_length(Credential, "username"), 256)

    def test_reads_array_inner_field_width(self):
        self.assertEqual(field_max_length(IOC, "related_urls"), 900)

    def test_field_without_max_length_returns_none(self):
        self.assertIsNone(field_max_length(CommandSequence, "first_seen"))

    def test_reads_hash_field_width(self):
        self.assertEqual(field_max_length(CommandSequence, "commands_hash"), 64)

    def test_unknown_field_raises(self):
        with self.assertRaises(FieldDoesNotExist):
            field_max_length(IOC, "not_a_field")


class TestHashCommandSequence(SimpleTestCase):
    def test_hash_is_sha256_of_newline_joined_commands(self):
        cmds = ["uname -a", "cat /proc/cpuinfo | grep name | wc -l", "free -m"]
        self.assertEqual(hash_command_sequence(cmds), sha256("\n".join(cmds).encode()).hexdigest())

    def test_order_matters(self):
        self.assertNotEqual(hash_command_sequence(["ls", "id"]), hash_command_sequence(["id", "ls"]))

    def test_single_command(self):
        self.assertEqual(hash_command_sequence(["uname -a"]), sha256(b"uname -a").hexdigest())


class TestTimeWindowCalculation(SimpleTestCase):
    def test_basic_10min_window(self):
        """Test a basic window without custom lookback"""
        reference = datetime(2024, 1, 10, 14, 23)  # 14:23
        start, end = get_time_window(reference, lookback_minutes=10, extraction_interval=10)

        expected_end = datetime(2024, 1, 10, 14, 20)  # 14:20
        expected_start = datetime(2024, 1, 10, 14, 10)  # 14:10

        self.assertEqual(start, expected_start)
        self.assertEqual(end, expected_end)

    def test_with_custom_lookback(self):
        """Test window with custom lookback time"""
        reference = datetime(2024, 1, 10, 14, 23)  # 14:23
        start, end = get_time_window(reference, lookback_minutes=15, extraction_interval=10)

        expected_end = datetime(2024, 1, 10, 14, 20)  # 14:20
        expected_start = datetime(2024, 1, 10, 14, 5)  # 14:05

        self.assertEqual(start, expected_start)
        self.assertEqual(end, expected_end)

    def test_with_custom_extraction_interval(self):
        """Test window with custom extraction interval time"""
        reference = datetime(2024, 1, 10, 14, 23)  # 14:23
        start, end = get_time_window(reference, lookback_minutes=15, extraction_interval=15)

        expected_end = datetime(2024, 1, 10, 14, 15)  # 14:15
        expected_start = datetime(2024, 1, 10, 14, 00)  # 14:00

        self.assertEqual(start, expected_start)
        self.assertEqual(end, expected_end)

    def test_exact_boundary(self):
        """Test behavior when reference time is exactly on a window boundary"""
        reference = datetime(2024, 1, 10, 14, 20)  # 14:20 exactly
        start, end = get_time_window(reference, lookback_minutes=10, extraction_interval=10)

        expected_end = datetime(2024, 1, 10, 14, 20)  # 14:20
        expected_start = datetime(2024, 1, 10, 14, 10)  # 14:10

        self.assertEqual(start, expected_start)
        self.assertEqual(end, expected_end)

    def test_invalid_lookback(self):
        """Test that function raises ValueError for invalid lookback"""
        reference = datetime(2024, 1, 10, 14, 23)

        with self.assertRaises(ValueError):
            get_time_window(reference, lookback_minutes=5, extraction_interval=10)

    def test_invalid_extraction_interval(self):
        """Test that function raises ValueError for invalid extraction interval"""
        reference = datetime(2024, 1, 10, 14, 23)

        with self.assertRaises(ValueError):
            get_time_window(reference, lookback_minutes=10, extraction_interval=9)

    def test_day_boundary_crossing(self):
        """Test behavior when window crosses a day boundary"""
        reference = datetime(2024, 1, 11, 0, 5)  # 00:00
        start, end = get_time_window(reference, lookback_minutes=10, extraction_interval=10)

        expected_end = datetime(2024, 1, 11, 0, 0)  # 00:00
        expected_start = datetime(2024, 1, 10, 23, 50)  # 23:50 on previous day

        self.assertEqual(start, expected_start)
        self.assertEqual(end, expected_end)

    def test_large_lookback(self):
        """Test with a large lookback that crosses multiple days"""
        reference = datetime(2024, 1, 10, 14, 23)  # 14:23
        start, end = get_time_window(reference, lookback_minutes=60 * 24 * 3, extraction_interval=10)

        expected_end = datetime(2024, 1, 10, 14, 20)  # 14:20
        expected_start = datetime(2024, 1, 7, 14, 20)  # 14:20, 3 days earlier

        self.assertEqual(start, expected_start)
        self.assertEqual(end, expected_end)


class TestCatchUpWindow(SimpleTestCase):
    def test_without_watermark_uses_max_lookback(self):
        """Without a watermark the window spans the full max lookback"""
        reference = datetime(2024, 1, 10, 14, 23)
        start, end = get_catch_up_window(reference, None, max_lookback_minutes=60, extraction_interval=10)

        self.assertEqual(start, datetime(2024, 1, 10, 13, 20))
        self.assertEqual(end, datetime(2024, 1, 10, 14, 20))

    def test_continues_from_watermark(self):
        """The window starts at the watermark, however many intervals were missed"""
        reference = datetime(2024, 1, 10, 14, 23)
        watermark = datetime(2024, 1, 10, 11, 30)
        start, end = get_catch_up_window(reference, watermark, max_lookback_minutes=60 * 24 * 3, extraction_interval=10)

        self.assertEqual(start, watermark)
        self.assertEqual(end, datetime(2024, 1, 10, 14, 20))

    def test_watermark_older_than_max_lookback_is_capped(self):
        """Data older than the max lookback is skipped"""
        reference = datetime(2024, 1, 10, 14, 23)
        watermark = datetime(2024, 1, 1, 0, 0)
        start, end = get_catch_up_window(reference, watermark, max_lookback_minutes=60 * 24 * 3, extraction_interval=10)

        self.assertEqual(start, datetime(2024, 1, 7, 14, 20))
        self.assertEqual(end, datetime(2024, 1, 10, 14, 20))

    def test_up_to_date_watermark_gives_empty_window(self):
        """A second run within the same interval has nothing to do"""
        reference = datetime(2024, 1, 10, 14, 23)
        watermark = datetime(2024, 1, 10, 14, 20)
        start, end = get_catch_up_window(reference, watermark, max_lookback_minutes=60, extraction_interval=10)

        self.assertGreaterEqual(start, end)

    def test_watermark_in_the_future_gives_empty_window(self):
        """A watermark ahead of the clock (e.g. after a clock change) never widens the window"""
        reference = datetime(2024, 1, 10, 14, 23)
        watermark = datetime(2024, 1, 10, 16, 0)
        start, end = get_catch_up_window(reference, watermark, max_lookback_minutes=60, extraction_interval=10)

        self.assertGreaterEqual(start, end)


class TestSplitTimeWindow(SimpleTestCase):
    def test_produces_correct_chunks(self):
        """A 30-minute window with 10-minute chunks yields 3 chunks"""
        start = datetime(2025, 1, 1, 12, 0)
        end = datetime(2025, 1, 1, 12, 30)

        chunks = list(split_time_window(start, end, 10))

        self.assertEqual(
            chunks,
            [
                (start, start + timedelta(minutes=10)),
                (start + timedelta(minutes=10), start + timedelta(minutes=20)),
                (start + timedelta(minutes=20), end),
            ],
        )

    def test_last_chunk_shorter_when_not_divisible(self):
        """A 25-minute window with 10-minute chunks yields 3 chunks, the last covering only 5 minutes"""
        start = datetime(2025, 1, 1, 12, 0)
        end = datetime(2025, 1, 1, 12, 25)

        chunks = list(split_time_window(start, end, 10))

        self.assertEqual(len(chunks), 3)
        self.assertEqual(chunks[-1], (start + timedelta(minutes=20), end))

    def test_empty_window_yields_no_chunks(self):
        """When window_start >= window_end, no chunks are yielded"""
        same_time = datetime(2025, 1, 1, 12, 0)

        self.assertEqual(list(split_time_window(same_time, same_time, 10)), [])
        self.assertEqual(list(split_time_window(same_time, same_time - timedelta(minutes=10), 10)), [])
