from greedybear.cronjobs.repositories.tag import TagRepository
from greedybear.models import IOC, Tag
from tests import CustomTestCase


class TestTagRepository(CustomTestCase):
    """Tests for TagRepository."""

    def setUp(self):
        self.repo = TagRepository()

    def test_replace_tags_for_source_creates_tags(self):
        """Should create new tags for a source."""
        tag_entries = [
            {"ioc_id": self.ioc.id, "key": "malware", "value": "Mirai"},
            {"ioc_id": self.ioc.id, "key": "threat_type", "value": "botnet_cc"},
        ]

        count = self.repo.replace_tags_for_source("threatfox", tag_entries)

        self.assertEqual(count, 2)
        self.assertEqual(Tag.objects.filter(source="threatfox").count(), 2)

    def test_replace_tags_for_source_replaces_existing(self):
        """Should delete existing tags and create new ones."""
        Tag.objects.create(ioc=self.ioc, key="malware", value="OldMalware", source="threatfox")

        tag_entries = [
            {"ioc_id": self.ioc.id, "key": "malware", "value": "NewMalware"},
        ]

        count = self.repo.replace_tags_for_source("threatfox", tag_entries)

        self.assertEqual(count, 1)
        tags = Tag.objects.filter(source="threatfox")
        self.assertEqual(tags.count(), 1)
        self.assertEqual(tags.first().value, "NewMalware")

    def test_replace_tags_preserves_other_sources(self):
        """Should not affect tags from other sources."""
        Tag.objects.create(ioc=self.ioc, key="confidence_of_abuse", value="84%", source="abuseipdb")

        self.repo.replace_tags_for_source("threatfox", [])

        self.assertEqual(Tag.objects.filter(source="abuseipdb").count(), 1)

    def test_replace_tags_with_empty_list_clears_source(self):
        """Should delete all tags for a source when given empty list."""
        Tag.objects.create(ioc=self.ioc, key="malware", value="Mirai", source="threatfox")
        Tag.objects.create(ioc=self.ioc, key="threat_type", value="botnet_cc", source="threatfox")

        count = self.repo.replace_tags_for_source("threatfox", [])

        self.assertEqual(count, 0)
        self.assertEqual(Tag.objects.filter(source="threatfox").count(), 0)

    def test_get_tags_by_ioc(self):
        """Should return all tags for a specific IOC."""
        Tag.objects.create(ioc=self.ioc, key="malware", value="Mirai", source="threatfox")
        Tag.objects.create(ioc=self.ioc, key="confidence_of_abuse", value="84%", source="abuseipdb")
        Tag.objects.create(ioc=self.ioc_2, key="malware", value="Emotet", source="threatfox")

        tags = self.repo.get_tags_by_ioc(self.ioc)

        self.assertEqual(tags.count(), 2)

    def test_get_tags_by_source(self):
        """Should return all tags from a specific source."""
        Tag.objects.create(ioc=self.ioc, key="malware", value="Mirai", source="threatfox")
        Tag.objects.create(ioc=self.ioc_2, key="malware", value="Emotet", source="threatfox")
        Tag.objects.create(ioc=self.ioc, key="confidence_of_abuse", value="84%", source="abuseipdb")

        tags = self.repo.get_tags_by_source("threatfox")

        self.assertEqual(tags.count(), 2)

    def test_delete_tags_by_source(self):
        """Should delete all tags from a specific source."""
        Tag.objects.create(ioc=self.ioc, key="malware", value="Mirai", source="threatfox")
        Tag.objects.create(ioc=self.ioc, key="confidence_of_abuse", value="84%", source="abuseipdb")

        deleted = self.repo.delete_tags_by_source("threatfox")

        self.assertEqual(deleted, 1)
        self.assertEqual(Tag.objects.filter(source="threatfox").count(), 0)
        self.assertEqual(Tag.objects.filter(source="abuseipdb").count(), 1)

    def test_add_tags_creates_tags(self):
        """Should create new tags without removing existing ones."""
        tag_entries = [
            {"ioc_id": self.ioc.id, "key": "ptr_record", "value": "scanner.shodan.io"},
            {"ioc_id": self.ioc_2.id, "key": "ptr_record", "value": "probe.censys.io"},
        ]

        count = self.repo.add_tags("rdns", tag_entries)

        self.assertEqual(count, 2)
        self.assertEqual(Tag.objects.filter(source="rdns").count(), 2)

    def test_add_tags_preserves_existing_tags(self):
        """Should not delete existing tags from the same source."""
        Tag.objects.create(ioc=self.ioc, key="ptr_record", value="old.example.com", source="rdns")

        tag_entries = [
            {"ioc_id": self.ioc_2.id, "key": "ptr_record", "value": "new.example.com"},
        ]

        self.repo.add_tags("rdns", tag_entries)

        self.assertEqual(Tag.objects.filter(source="rdns").count(), 2)

    def test_add_tags_with_empty_list_returns_zero(self):
        """Should return 0 and create nothing when given an empty list."""
        count = self.repo.add_tags("rdns", [])

        self.assertEqual(count, 0)
        self.assertEqual(Tag.objects.filter(source="rdns").count(), 0)

    def test_tags_deleted_when_ioc_deleted(self):
        """Tags should be cascade deleted when their IOC is deleted."""
        Tag.objects.create(ioc=self.ioc, key="malware", value="Mirai", source="threatfox")
        Tag.objects.create(ioc=self.ioc, key="confidence_of_abuse", value="84%", source="abuseipdb")

        ioc_id = self.ioc.id
        self.ioc.delete()

        self.assertEqual(Tag.objects.filter(ioc_id=ioc_id).count(), 0)

    def test_add_ip_reputation_tags_tags_known_iocs(self):
        """Every IP with an IOC gets one ip_reputation tag from the given source."""
        first = IOC.objects.create(name="10.0.0.1", type="ip")
        second = IOC.objects.create(name="10.0.0.2", type="ip")

        result = self.repo.add_ip_reputation_tags("maltrail", ["10.0.0.1", "10.0.0.2"], "mass scanner")

        self.assertEqual(result, 2)
        for ioc in (first, second):
            tag = Tag.objects.get(ioc=ioc, key="ip_reputation")
            self.assertEqual((tag.source, tag.value), ("maltrail", "mass scanner"))

    def test_add_ip_reputation_tags_normalizes_ips(self):
        """An IPv6 address written another way still finds its IOC."""
        ioc = IOC.objects.create(name="2001:db8::1", type="ip")

        result = self.repo.add_ip_reputation_tags("maltrail", ["2001:DB8:0:0:0:0:0:1"], "mass scanner")

        self.assertEqual(result, 1)
        self.assertTrue(Tag.objects.filter(ioc=ioc, key="ip_reputation", source="maltrail").exists())

    def test_add_ip_reputation_tags_ignores_unknown_ips(self):
        """IPs without an IOC are skipped."""
        known = IOC.objects.create(name="10.0.0.3", type="ip")

        result = self.repo.add_ip_reputation_tags("tor", ["10.0.0.3", "254.254.254.254"], "tor exit")

        self.assertEqual(result, 1)
        self.assertTrue(Tag.objects.filter(ioc=known, key="ip_reputation", source="tor").exists())
        self.assertFalse(IOC.objects.filter(name="254.254.254.254").exists())

    def test_add_ip_reputation_tags_does_not_affect_other_iocs(self):
        """Only the given IPs are tagged."""
        IOC.objects.create(name="10.0.0.4", type="ip")
        other = IOC.objects.create(name="10.0.0.5", type="ip")

        self.repo.add_ip_reputation_tags("maltrail", ["10.0.0.4"], "mass scanner")

        self.assertFalse(Tag.objects.filter(ioc=other, key="ip_reputation").exists())

    def test_add_ip_reputation_tags_returns_zero_for_empty_list(self):
        """An empty list does nothing."""
        self.assertEqual(self.repo.add_ip_reputation_tags("maltrail", [], "mass scanner"), 0)

    def test_add_ip_reputation_tags_keeps_existing_tag_of_source(self):
        """A second value from the same source is skipped, so the first one stays."""
        ioc = IOC.objects.create(name="10.0.0.6", type="ip")
        Tag.objects.create(ioc=ioc, key="ip_reputation", value="known attacker", source="listbot")

        self.repo.add_ip_reputation_tags("listbot", ["10.0.0.6"], "mass scanner")

        tags = Tag.objects.filter(ioc=ioc, key="ip_reputation", source="listbot")
        self.assertEqual(list(tags.values_list("value", flat=True)), ["known attacker"])

    def test_set_ip_reputation_tag_creates_tag(self):
        """An IOC without a tag from this source gets one."""
        ioc = IOC.objects.create(name="10.0.0.7", type="ip")

        self.repo.set_ip_reputation_tag(ioc.id, "listbot", "known attacker")

        tag = Tag.objects.get(ioc=ioc, key="ip_reputation", source="listbot")
        self.assertEqual(tag.value, "known attacker")

    def test_set_ip_reputation_tag_replaces_value_of_source(self):
        """A second value from the same source replaces the first one."""
        ioc = IOC.objects.create(name="10.0.0.8", type="ip")

        self.repo.set_ip_reputation_tag(ioc.id, "listbot", "known attacker")
        self.repo.set_ip_reputation_tag(ioc.id, "listbot", "mass scanner")

        tags = Tag.objects.filter(ioc=ioc, key="ip_reputation", source="listbot")
        self.assertEqual(list(tags.values_list("value", flat=True)), ["mass scanner"])

    def test_set_ip_reputation_tag_leaves_other_sources_alone(self):
        """Only the tag of the given source changes."""
        ioc = IOC.objects.create(name="10.0.0.9", type="ip")
        Tag.objects.create(ioc=ioc, key="ip_reputation", value="mass scanner", source="maltrail")

        self.repo.set_ip_reputation_tag(ioc.id, "listbot", "known attacker")

        self.assertEqual(Tag.objects.get(ioc=ioc, source="maltrail").value, "mass scanner")
        self.assertEqual(Tag.objects.get(ioc=ioc, source="listbot").value, "known attacker")
