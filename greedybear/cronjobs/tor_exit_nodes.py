import re

import requests

from greedybear.cache import invalidate_ioc_cache
from greedybear.cronjobs.base import Cronjob
from greedybear.cronjobs.http_client import HttpClient
from greedybear.cronjobs.repositories.tag import TagRepository
from greedybear.cronjobs.repositories.tor import TorRepository
from greedybear.enums import IpReputation, IpReputationSource
from greedybear.utils import is_valid_ipv4


class TorExitNodesCron(Cronjob):
    """Fetch and store Tor exit node IP addresses from Tor Project."""

    def __init__(self, tor_repo=None, tag_repo=None):
        super().__init__()
        self.tor_repo = tor_repo if tor_repo is not None else TorRepository()
        self.tag_repo = tag_repo if tag_repo is not None else TagRepository()

    def run(self) -> None:
        """Fetch Tor exit node IPs from torproject.org and store them."""
        ip_regex = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")

        try:
            self.log.info("Starting download of Tor exit node list from torproject.org")

            with HttpClient() as client:
                r = client.get("https://check.torproject.org/exit-addresses")

            findings = ip_regex.findall(r.text)

            new_tor_ips = []
            for ip_candidate in findings:
                _, ip_address = is_valid_ipv4(ip_candidate)
                if ip_address is None:
                    self.log.debug(f"Invalid IPv4 address: {ip_candidate}")
                    continue

                _, created = self.tor_repo.get_or_create(ip_address)
                if created:
                    self.log.info(f"Added new Tor exit node {ip_address}")
                    new_tor_ips.append(ip_address)
            self.tag_repo.add_ip_reputation_tags(IpReputationSource.TOR, new_tor_ips, IpReputation.TOR_EXIT_NODE)
            self.log.info("Completed download of Tor exit node list")
            invalidate_ioc_cache()

        except requests.RequestException:
            self.log.exception("Failed to fetch Tor exit nodes")
            raise
