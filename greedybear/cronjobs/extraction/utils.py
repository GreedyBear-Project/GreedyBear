import logging
import re
from collections import defaultdict
from collections.abc import Sequence
from ipaddress import ip_address
from logging import Logger
from urllib.parse import urlparse

import requests
from django.conf import settings

from greedybear.consts import CVE_FIELD_MAP, PROTOCOL_FIELD_MAP
from greedybear.cronjobs.extraction.hit import Hit, InvalidHitError
from greedybear.cronjobs.http_client import HttpClient
from greedybear.cronjobs.repositories import ASRepository
from greedybear.enums import IpReputation, IpReputationSource
from greedybear.models import IOC, Credential, MassScanner, TorExitNode
from greedybear.regex import REGEX_CVE
from greedybear.utils import clamp_to_field, get_ioc_type, get_nested_value, is_non_global_ip

log = logging.getLogger(__name__)


def normalize_credential_field(value: object) -> str:
    """
    Normalize a credential field from untrusted input.

    Args:
        value: Raw field value.

    Returns:
        Sanitized credential field string, truncated to the width of the
        column it is stored in. Credential.password has the same width.
    """
    text = "" if value is None else str(value)
    return clamp_to_field(Credential, "username", text.replace("\x00", "[NUL]"))


def is_whatsmyip_domain(domain: str, whatsmyip_domains: set) -> bool:
    """
    Check if a domain is a known "what's my IP" service.

    Args:
        domain: Domain name to check.
        whatsmyip_domains: Set of known whats-my-ip domains.

    Returns:
        True if the domain is in the WhatsMyIP list, False otherwise.
    """
    return domain in whatsmyip_domains


def get_ip_reputation_tags(ip: str, listbot_reputation: str, mass_scanner_ips: set, tor_exit_ips: set) -> dict[str, str]:
    """
    Collect the IP reputation tags of one IP, one value per source.

    Each source gets its own tag, so they never overwrite each other.
    The MassScanner and TorExitNode checks catch IPs that were on those
    lists before they first attacked: the weekly jobs only tag IPs they
    add for the first time, so they would miss them.

    Args:
        ip: IP address to check.
        listbot_reputation: Reputation sent by T-Pot (listbot), may be empty.
        mass_scanner_ips: A set of known mass scanner IPs.
        tor_exit_ips: A set of known Tor exit node IPs.

    Returns:
        Dict mapping source to reputation value.
    """
    reputation_tags = {}
    if listbot_reputation:
        reputation_tags[IpReputationSource.LISTBOT] = listbot_reputation
    if ip in mass_scanner_ips:
        reputation_tags[IpReputationSource.MALTRAIL] = IpReputation.MASS_SCANNER
    if ip in tor_exit_ips:
        reputation_tags[IpReputationSource.TOR] = IpReputation.TOR_EXIT_NODE
    return reputation_tags


def group_valid_hits_by_ip(hits: Sequence[Hit]) -> dict[str, list[Hit]]:
    """
    Group hits by source IP, dropping malformed addresses.

    A single bad address must not poison the bulk prefetch queries
    (GenericIPAddressField-backed tables reject non-IP strings) nor the
    per-IP processing loop, so validation happens here, once, up front.
    Pure logic with no database access, shared by every ingestion path.

    Args:
        hits: List of raw hit dictionaries with a "src_ip" key.

    Returns:
        Mapping of valid source IP to its wrapped hits.
    """
    hits_by_ip: dict[str, list[Hit]] = defaultdict(list)
    for hit in hits:
        try:
            hits_by_ip[hit.require_str("src_ip")].append(hit)
        except InvalidHitError as exc:
            log.debug(f"skipping hit: {exc}")

    valid_hits_by_ip = {}
    for ip, ip_hits in hits_by_ip.items():
        try:
            ip_address(ip)
        except ValueError:
            log.warning(f"skipping {len(ip_hits)} hit(s) with malformed src_ip: {ip!r}")
            continue
        valid_hits_by_ip[ip] = ip_hits
    return valid_hits_by_ip


def iocs_from_hits(hits: Sequence[Hit], allow_non_global: bool = False) -> list[IOC]:
    """
    Convert Elasticsearch hits into IOC objects with associated sensors.
    Groups hits by source IP, filters out non-global addresses unless allowed,
    and constructs IOC objects with aggregated data.

    Performs bulk prefetching before the main loop to eliminate N+1 queries
    by injecting the bulk data into the helper evaluation functions.

    Args:
        hits: List of Elasticsearch hit dictionaries.
        allow_non_global: Keep IOCs for non-global addresses.

    Returns:
        List of IOC instances, one per unique source IP.
    """
    valid_hits_by_ip = group_valid_hits_by_ip(hits)

    all_ips = list(valid_hits_by_ip.keys())

    # --- Bulk prefetch: MassScanner IPs ---
    mass_scanner_ips = set(
        MassScanner.objects.filter(
            ip_address__in=all_ips,
        ).values_list("ip_address", flat=True)
    )

    # --- Bulk prefetch: Tor exit node IPs ---
    tor_exit_ips = set(
        TorExitNode.objects.filter(
            ip_address__in=all_ips,
        ).values_list("ip_address", flat=True)
    )

    iocs = []
    as_repository = ASRepository()  # single instance for this batch
    for ip, ip_hits in valid_hits_by_ip.items():
        extracted_ip = ip_address(ip)  # infallible: validated above
        if not allow_non_global and is_non_global_ip(extracted_ip):
            continue

        # Single pass over ip_hits to accumulate all derived data
        dest_ports: set[int] = set()
        sensors_map = {}
        timestamps = []
        login_attempts = 0
        protocols: set[str] = set()
        cves: set[str] = set()
        for hit in ip_hits:
            dest_port = hit.get_int("dest_port")
            if dest_port is not None:
                dest_ports.add(dest_port)
            sensor = hit.get("_sensor")
            if sensor is not None and getattr(sensor, "id", None):
                sensors_map[sensor.id] = sensor
            timestamp = hit.get_time("@timestamp")
            if timestamp is not None:
                timestamps.append(timestamp)
            if hit.get("username") or hit.get("password"):
                login_attempts += 1

            # cve and protocol extraction, mapped explicitly by honeypot type
            # to avoid ambiguity (e.g. Suricata has both proto=TCP and app_proto=rfb)
            honeypot_type = hit.get_str("type").lower()
            cve_field_path = CVE_FIELD_MAP.get(honeypot_type, ())
            cve_value = get_nested_value(hit, *cve_field_path)
            if cve_value:
                for cve in str(cve_value).strip().split():
                    if re.fullmatch(REGEX_CVE, cve, re.IGNORECASE):
                        cves.add(cve.upper())
            # Ciscoasa: hardcoded CVE see https://github.com/Cymmetria/ciscoasa_honeypot
            if honeypot_type == "ciscoasa":
                cves.add("CVE-2018-0101")

            protocol_field_path = PROTOCOL_FIELD_MAP.get(honeypot_type, ())
            protocol = get_nested_value(hit, *protocol_field_path)
            if isinstance(protocol, str):
                protocol = protocol.strip().lower()[:50]  # truncate to match DB field
                if protocol and protocol not in ("failed", "unknown"):
                    protocols.add(protocol)

        # Sort sensors by ID for consistent processing order
        sensors = sorted(sensors_map.values(), key=lambda s: s.id)

        geoip = next((h.get_dict("geoip") for h in ip_hits if h.get("geoip")), {})
        attacker_country = geoip.get("country_name", "")
        raw_country_code = geoip.get("country_code2", "")
        attacker_country_code = raw_country_code.upper() if len(raw_country_code) == 2 else ""

        asn = geoip.get("asn")
        as_name = geoip.get("as_org", "")
        autonomous_system = as_repository.get_or_create(asn, as_name) if asn else None

        ioc = IOC(
            name=ip,
            type=get_ioc_type(ip),
            interaction_count=len(ip_hits),
            autonomous_system=autonomous_system,
            destination_ports=sorted(dest_ports),
            # every day with a hit, not just the latest: event batches can span several days
            days_seen=sorted({timestamp.date() for timestamp in timestamps}),
            login_attempts=login_attempts,
            attacker_country=attacker_country,
            attacker_country_code=attacker_country_code,
            protocols=sorted(protocols),
            cves=sorted(cves),
        )
        # Attach sensors to temporary attribute for later processing.
        # We cannot use `ioc.sensors.add()` here because the IOC instance is not yet saved
        # to the database, and Django requires an ID for M2M relationships.
        ioc._sensors_to_add = sensors

        # Same reason: tags need a saved IOC, so add_ioc writes them after the save.
        listbot_reputation = next((h.get("ip_rep", "") for h in ip_hits if h.get("ip_rep")), "")
        ioc._reputation_tags_to_add = get_ip_reputation_tags(ip, listbot_reputation, mass_scanner_ips, tor_exit_ips)

        if timestamps:
            # already datetimes: get_time parses per hit, so one unparsable
            # value is skipped instead of raising out of the whole chunk here
            ioc.first_seen = min(timestamps)
            ioc.last_seen = max(timestamps)
        iocs.append(ioc)
    return iocs


def threatfox_submission(ioc_record: IOC, related_urls: list, log: Logger) -> None:
    """
    Submit IOC URLs to ThreatFox threat intelligence platform.
    Only submits payload request IOCs with URLs containing paths,
    because they are more reliable than scanners.
    Requires THREATFOX_API_KEY to be configured in settings.

    Args:
        ioc_record: IOC record containing honeypot associations.
        related_urls: List of URLs to potentially submit.
        log: Logger instance for status messages.
    """
    if not ioc_record.payload_request:
        return

    if not settings.THREATFOX_API_KEY:
        log.warning("Threatfox API Key not available")
        return

    urls_to_submit = []
    # submit only URLs with paths to avoid false positives
    for related_url in related_urls:
        parsed_url = urlparse(related_url)
        if parsed_url.path not in ["", "/"]:
            urls_to_submit.append(related_url)
        else:
            log.info(f"skipping export of {related_url} cause has no path")

    if not urls_to_submit:
        log.info("No URLs with paths to submit")
        return

    headers = {"Auth-Key": settings.THREATFOX_API_KEY}
    log.info(f"submitting IOC {urls_to_submit} to Threatfox")

    seen_honeypots = ioc_record._seen_honeypots if hasattr(ioc_record, "_seen_honeypots") else [hp.name for hp in ioc_record.honeypots.all()]

    seen_honeypots_str = ", ".join(seen_honeypots)

    json_data = {
        "query": "submit_ioc",
        "threat_type": "payload_delivery",
        "ioc_type": "url",
        "malware": "unknown",
        "confidence_level": "75",
        "reference": "https://greedybear.honeynet.org",
        "comment": f"Seen requesting a payload from {seen_honeypots_str} honeypot and collected in Greedybear, the Threat Intel Platform for T-POTs.",
        "anonymous": 0,
        "tags": ["honeypot"],
        "iocs": urls_to_submit,
    }
    try:
        with HttpClient() as client:
            r = client.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                headers=headers,
                json=json_data,
                timeout=5,
            )
    except requests.RequestException:
        log.exception("Threatfox push error")
    else:
        log.info(f"Threatfox submission successful. Received response: {r.text}")
