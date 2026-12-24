import logging

from django.db import transaction

from greedybear.consts import IP_REPUTATION_TAG_KEY
from greedybear.models import IOC, Tag
from greedybear.utils import normalize_ip


class TagRepository:
    """Repository for data access to Tag entries."""

    def __init__(self):
        self.log = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    def replace_tags_for_source(self, source: str, tag_entries: list[dict]) -> int:
        """
        Replace all tags for a given source with new ones.

        This is the core operation for the "fetch and join directly" approach:
        1. Delete all existing tags from this source
        2. Bulk-create new tags from the current feed data

        Wrapped in a transaction to ensure atomicity — API consumers never
        see incomplete tag data during the replacement.

        Args:
            source: Source name (e.g., "threatfox", "abuseipdb").
            tag_entries: List of dicts with keys: ioc_id, key, value.

        Returns:
            Number of tags created.
        """
        with transaction.atomic():
            self.delete_tags_by_source(source)

            if not tag_entries:
                return 0

            # Bulk-create new tags
            tags_to_create = [
                Tag(
                    ioc_id=entry["ioc_id"],
                    key=entry["key"],
                    value=entry["value"],
                    source=source,
                )
                for entry in tag_entries
            ]

            Tag.objects.bulk_create(tags_to_create, batch_size=1000, ignore_conflicts=True)
            self.log.info(f"Created {len(tags_to_create)} tags from source '{source}'")
            return len(tags_to_create)

    def add_tags(self, source: str, tag_entries: list[dict]) -> int:
        """
        Incrementally add tags for a source without removing existing ones.

        Unlike replace_tags_for_source, this only creates new tags and
        leaves previously stored tags intact. Suitable for sources that
        build up results over many runs (e.g., reverse DNS lookups).

        Use this when the calling job only processes a subset of new
        candidates each run (typically by excluding IOCs already tagged
        by that source in its query). replace_tags_for_source would be
        incorrect here, since it deletes all existing tags for the source
        before writing, which would wipe out tags from previous runs for
        IOCs that simply weren't part of the current batch.


        Args:
            source: Source name (e.g., "rdns").
            tag_entries: List of dicts with keys: ioc_id, key, value.

        Returns:
            Number of tags created.
        """
        if not tag_entries:
            return 0

        tags_to_create = [
            Tag(
                ioc_id=entry["ioc_id"],
                key=entry["key"],
                value=entry["value"],
                source=source,
            )
            for entry in tag_entries
        ]

        Tag.objects.bulk_create(tags_to_create, batch_size=1000, ignore_conflicts=True)
        self.log.info(f"Added {len(tags_to_create)} tags from source '{source}'")
        return len(tags_to_create)

    def add_ip_reputation_tags(self, source: str, ip_addresses: list[str], reputation: str) -> int:
        """
        Add an ip_reputation tag to every known IOC among the given IPs.

        IPs without an IOC are skipped. An IOC that already has an
        ip_reputation tag from this source keeps it.

        Args:
            source: Source name (e.g., "maltrail", "tor").
            ip_addresses: IP addresses to tag.
            reputation: Reputation value (e.g., "mass scanner").

        Returns:
            Number of tags passed on to add_tags.
        """
        if not ip_addresses:
            return 0
        normalized_ips = [normalize_ip(ip) for ip in ip_addresses]
        ioc_ids = IOC.objects.filter(name__in=normalized_ips).values_list("pk", flat=True)
        tag_entries = [{"ioc_id": ioc_id, "key": IP_REPUTATION_TAG_KEY, "value": reputation} for ioc_id in ioc_ids]
        return self.add_tags(source, tag_entries)

    def set_ip_reputation_tag(self, ioc_id: int, source: str, reputation: str) -> None:
        """
        Set the ip_reputation tag of one IOC from one source, latest value wins.

        Creates the tag if the IOC has none from this source yet, otherwise
        replaces its value. Tags from other sources are not touched.

        Args:
            ioc_id: ID of the IOC to tag.
            source: Source name (e.g., "listbot").
            reputation: Reputation value (e.g., "mass scanner").
        """
        Tag.objects.update_or_create(ioc_id=ioc_id, source=source, key=IP_REPUTATION_TAG_KEY, defaults={"value": reputation})

    def get_tags_by_ioc(self, ioc):
        """
        Get all tags for a specific IOC.

        Args:
            ioc: IOC instance to get tags for.

        Returns:
            QuerySet of Tag objects.
        """
        return Tag.objects.filter(ioc=ioc)

    def get_tags_by_source(self, source: str):
        """
        Get all tags from a specific source.

        Args:
            source: Source name (e.g., "threatfox", "abuseipdb").

        Returns:
            QuerySet of Tag objects.
        """
        return Tag.objects.filter(source=source)

    def delete_tags_by_source(self, source: str) -> int:
        """
        Delete all tags from a specific source.

        Args:
            source: Source name (e.g., "threatfox", "abuseipdb").

        Returns:
            Number of tags deleted.
        """
        deleted_count, _ = Tag.objects.filter(source=source).delete()
        self.log.debug(f"Deleted {deleted_count} tags from source '{source}'")
        return deleted_count
