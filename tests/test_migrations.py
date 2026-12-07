from datetime import datetime

from django.db import IntegrityError, connection, transaction
from django.test import tag

from . import MigrationTestCase


@tag("migration")
class TestRemoveHardcodedHoneypots(MigrationTestCase):
    """Tests that hardcoded honeypots are removed only when no IOC references them."""

    migrate_from = "0028_generalhoneypot_unique_generalhoneypot_name_ci"
    migrate_to = "0029_remove_hardcoded_honeypots"

    def test_honeypots_deleted_only_if_unused(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        GeneralHoneypot = self.old_state.apps.get_model(self.app_name, "GeneralHoneypot")

        used_hp = GeneralHoneypot.objects.get(name="Ciscoasa")

        ioc = IOC.objects.create()
        ioc.general_honeypot.add(used_hp)

        new_state = self.apply_tested_migration()
        hp_new = new_state.apps.get_model(self.app_name, "GeneralHoneypot")

        self.assertFalse(
            hp_new.objects.filter(name="Heralding").exists(),
            "Unused honeypot should be deleted",
        )

        self.assertTrue(
            hp_new.objects.filter(name="Ciscoasa").exists(),
            "Honeypot linked to IOC must not be deleted",
        )


@tag("migration")
class TestCowrieLog4jMigration(MigrationTestCase):
    """Tests migration of cowrie and log4j boolean flags into the GeneralHoneypot M2M relation."""

    migrate_from = "0029_remove_hardcoded_honeypots"
    migrate_to = "0030_migrate_cowrie_log4j"

    def test_boolean_flags_are_migrated_to_m2m(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        self.old_state.apps.get_model(self.app_name, "GeneralHoneypot")

        # creating iocs covering all flag combinations
        ioc_cowrie = IOC.objects.create(cowrie=True, log4j=False)
        ioc_log4j = IOC.objects.create(cowrie=False, log4j=True)
        ioc_both = IOC.objects.create(cowrie=True, log4j=True)
        ioc_none = IOC.objects.create(cowrie=False, log4j=False)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")
        hp_new = new_state.apps.get_model(self.app_name, "GeneralHoneypot")

        # fetching migrated honeypots
        cowrie_hp = hp_new.objects.get(name="Cowrie")
        log4pot_hp = hp_new.objects.get(name="Log4pot")

        self.assertEqual(
            set(ioc_new.objects.get(id=ioc_cowrie.id).general_honeypot.all()),
            {cowrie_hp},
        )
        self.assertEqual(
            set(ioc_new.objects.get(id=ioc_log4j.id).general_honeypot.all()),
            {log4pot_hp},
        )
        self.assertEqual(
            set(ioc_new.objects.get(id=ioc_both.id).general_honeypot.all()),
            {cowrie_hp, log4pot_hp},
        )
        self.assertEqual(
            ioc_new.objects.get(id=ioc_none.id).general_honeypot.count(),
            0,
        )


@tag("migration")
class TestRemoveUnusedLog4pot(MigrationTestCase):
    """Tests that Log4pot is removed only when it has no associated IOCs.

    Fixes issue #773: Log4pot is active despite having no data.
    """

    migrate_from = "0033_disable_additional_honeypots"
    migrate_to = "0034_remove_unused_log4pot"

    def test_log4pot_deleted_if_unused(self):
        """Log4pot should be deleted if it has no associated IOCs."""
        GeneralHoneypot = self.old_state.apps.get_model(self.app_name, "GeneralHoneypot")

        # Ensure Log4pot exists (created by migration 0030)
        GeneralHoneypot.objects.get_or_create(name="Log4pot", defaults={"active": True})

        new_state = self.apply_tested_migration()
        hp_new = new_state.apps.get_model(self.app_name, "GeneralHoneypot")

        self.assertFalse(
            hp_new.objects.filter(name="Log4pot").exists(),
            "Log4pot with no IOCs should be deleted",
        )

    def test_log4pot_kept_if_has_iocs(self):
        """Log4pot should NOT be deleted if it has associated IOCs."""
        GeneralHoneypot = self.old_state.apps.get_model(self.app_name, "GeneralHoneypot")
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        log4pot_hp, _ = GeneralHoneypot.objects.get_or_create(name="Log4pot", defaults={"active": True})

        # Create an IOC and link it to Log4pot
        ioc = IOC.objects.create()
        ioc.general_honeypot.add(log4pot_hp)

        new_state = self.apply_tested_migration()
        hp_new = new_state.apps.get_model(self.app_name, "GeneralHoneypot")

        self.assertTrue(
            hp_new.objects.filter(name="Log4pot").exists(),
            "Log4pot with IOCs should NOT be deleted",
        )


@tag("migration")
class TestIocAsnToAutonomousSystem(MigrationTestCase):
    """Tests migration from IOC.asn -> IOC.autonomous_system."""

    migrate_from = "0042_credential_model_and_data_migration"
    migrate_to = "0043_autonomoussystem_remove_ioc_asn_and_more"

    def test_asn_migrated_to_autonomous_system(self):
        ioc_old = self.old_state.apps.get_model(self.app_name, "IOC")

        ioc1 = ioc_old.objects.create(asn=12345)
        ioc2 = ioc_old.objects.create(asn=67890)
        ioc3 = ioc_old.objects.create(asn=None)

        # Apply migration
        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")
        as_new = new_state.apps.get_model(self.app_name, "AutonomousSystem")

        ioc1_new = ioc_new.objects.get(pk=ioc1.pk)
        ioc2_new = ioc_new.objects.get(pk=ioc2.pk)
        ioc3_new = ioc_new.objects.get(pk=ioc3.pk)

        self.assertIsNotNone(ioc1_new.autonomous_system)
        self.assertEqual(ioc1_new.autonomous_system.asn, 12345)

        self.assertIsNotNone(ioc2_new.autonomous_system)
        self.assertEqual(ioc2_new.autonomous_system.asn, 67890)

        self.assertIsNone(ioc3_new.autonomous_system)

        self.assertEqual(as_new.objects.count(), 2)
        asns = set(as_new.objects.values_list("asn", flat=True))
        self.assertSetEqual(asns, {12345, 67890})

    def test_duplicate_asns_with_different_names(self):
        """Ensure migration does not duplicate ASNs."""
        ioc_old = self.old_state.apps.get_model(self.app_name, "IOC")

        ioc_old.objects.create(asn=12345)
        ioc_old.objects.create(asn=12345)

        new_state = self.apply_tested_migration()
        as_new = new_state.apps.get_model(self.app_name, "AutonomousSystem")

        self.assertEqual(as_new.objects.count(), 1)

    def test_large_number_of_iocs(self):
        """Ensure migration works correctly for many IOCs."""
        ioc_old = self.old_state.apps.get_model(self.app_name, "IOC")

        num_iocs = 3500
        asns = [10000 + i % 10 for i in range(num_iocs)]

        for asn in asns:
            ioc_old.objects.create(asn=asn)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")
        as_new = new_state.apps.get_model(self.app_name, "AutonomousSystem")

        for ioc in ioc_new.objects.all():
            self.assertIsNotNone(ioc.autonomous_system)
            self.assertIn(ioc.autonomous_system.asn, range(10000, 10010))

        self.assertEqual(as_new.objects.count(), 10)


@tag("migration")
class TestCredentialModelMigration(MigrationTestCase):
    """Tests that credentials are correctly migrated from ArrayField to Credential model."""

    migrate_from = "0041_sharetoken"
    migrate_to = "0042_credential_model_and_data_migration"

    def test_credentials_migrated_to_credential_model(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        CowrieSession = self.old_state.apps.get_model(self.app_name, "CowrieSession")

        ioc = IOC.objects.create(name="1.2.3.4", type="ip")
        session = CowrieSession.objects.create(
            session_id=1,
            source=ioc,
            credentials=["root | password123", "admin | admin"],
        )

        new_state = self.apply_tested_migration()
        Credential = new_state.apps.get_model(self.app_name, "Credential")
        CowrieSession = new_state.apps.get_model(self.app_name, "CowrieSession")

        self.assertEqual(Credential.objects.count(), 2)
        self.assertTrue(Credential.objects.filter(username="root", password="password123").exists())
        self.assertTrue(Credential.objects.filter(username="admin", password="admin").exists())

        session = CowrieSession.objects.get(session_id=1)
        self.assertEqual(session.credentials.count(), 2)


@tag("migration")
class TestCredentialProtocolMigration(MigrationTestCase):
    """Tests migration adding protocol support to Credential uniqueness."""

    migrate_from = "0044_cowriefiletransfer"
    migrate_to = "0045_credential_protocol"

    def test_default_protocol_set_and_uniqueness_includes_protocol(self):
        credential_old = self.old_state.apps.get_model(self.app_name, "Credential")

        legacy = credential_old.objects.create(username="root", password="root")

        new_state = self.apply_tested_migration()
        Credential = new_state.apps.get_model(self.app_name, "Credential")

        migrated = Credential.objects.get(pk=legacy.pk)
        self.assertEqual(migrated.protocol, "")

        with self.assertRaises(IntegrityError):
            Credential.objects.create(username="root", password="root", protocol="")

        Credential.objects.create(username="root", password="root", protocol="ssh")
        Credential.objects.create(username="root", password="root", protocol="ftp")
        self.assertEqual(Credential.objects.filter(username="root", password="root").count(), 3)


@tag("migration")
class TestSensorLabelMigration(MigrationTestCase):
    """Tests the addition of the label field to the Sensor model."""

    migrate_from = "0045_credential_protocol"
    migrate_to = "0046_sensor_label"

    def test_existing_sensors_get_empty_label(self):
        Sensor = self.old_state.apps.get_model(self.app_name, "Sensor")
        Sensor.objects.create(address="10.0.0.1")

        new_state = self.apply_tested_migration()
        sensor_new = new_state.apps.get_model(self.app_name, "Sensor")
        migrated = sensor_new.objects.get(address="10.0.0.1")
        self.assertEqual(migrated.label, "")


@tag("migration")
class TestIocIdentityDeduplication(MigrationTestCase):
    """Tests IOC deduplication before enforcing the identity uniqueness constraint."""

    migrate_from = "0052_ioc_attacker_country_code_idx"
    migrate_to = "0053_deduplicate_ioc_identity_and_add_constraint"

    def test_keeps_ioc_with_highest_attack_count(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        kept_candidate = IOC.objects.create(name="1.2.3.4", type="ip", attack_count=9)
        IOC.objects.create(name="1.2.3.4", type="ip", attack_count=3)
        IOC.objects.create(name="1.2.3.4", type="ip", attack_count=1)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")

        remaining = list(ioc_new.objects.filter(name="1.2.3.4"))
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, kept_candidate.id)
        self.assertEqual(remaining[0].attack_count, 9)

    def test_keeps_latest_id_when_attack_count_ties(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        older = IOC.objects.create(name="dup.example", type="domain", attack_count=7)
        newer = IOC.objects.create(name="dup.example", type="domain", attack_count=7)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")

        remaining = list(ioc_new.objects.filter(name="dup.example"))
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, newer.id)
        self.assertNotEqual(remaining[0].id, older.id)

    def test_deduplicates_across_types_when_name_matches(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        kept = IOC.objects.create(name="shared-value", type="ip", attack_count=5)
        IOC.objects.create(name="shared-value", type="ip", attack_count=2)
        IOC.objects.create(name="shared-value", type="domain", attack_count=4)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")

        remaining = list(ioc_new.objects.filter(name="shared-value"))
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, kept.id)
        self.assertEqual(remaining[0].type, "ip")

    def test_unique_constraint_is_enforced_after_migration(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        IOC.objects.create(name="constraint-check", type="url", attack_count=4)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")

        with self.assertRaises(IntegrityError):
            ioc_new.objects.create(name="constraint-check", type="url", attack_count=1)

        with self.assertRaises(IntegrityError):
            ioc_new.objects.create(name="constraint-check", type="domain", attack_count=1)

    def test_keeps_distinct_names(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        first = IOC.objects.create(name="1.2.3.4", type="ip", attack_count=9)
        second = IOC.objects.create(name="example.com", type="domain", attack_count=3)

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")

        self.assertTrue(ioc_new.objects.filter(id=first.id).exists())
        self.assertTrue(ioc_new.objects.filter(id=second.id).exists())
        self.assertEqual(ioc_new.objects.count(), 2)


@tag("migration")
class TestTannerHttpAttackTypesMigration(MigrationTestCase):
    """Tests that the Tanner data migration only touches Tanner attack_type tags."""

    migrate_from = "0065_ioc_http_attack_types"
    migrate_to = "0066_migrate_tanner_attack_types"

    def test_other_sources_untouched(self):
        """Tags from other enrichment sources must survive the migration."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="1.2.3.7", type="ip")
        Tag.objects.create(ioc=ioc, key="malware", value="Mirai", source="threatfox")
        Tag.objects.create(ioc=ioc, key="ptr_record", value="scanner.example.com", source="rdns")
        Tag.objects.create(ioc=ioc, key="attack_type", value="sqli", source="tanner")

        new_state = self.apply_tested_migration()
        IOC = new_state.apps.get_model(self.app_name, "IOC")
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertEqual(Tag.objects.filter(source="threatfox").count(), 1)
        self.assertEqual(Tag.objects.filter(source="rdns").count(), 1)
        self.assertEqual(Tag.objects.filter(source="tanner", key="attack_type").count(), 0)
        self.assertEqual(IOC.objects.get(name="1.2.3.7").http_attack_types, ["sqli"])

    def test_long_value_truncated(self):
        """A stray value longer than the field's max_length must not abort the migration."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="1.2.3.8", type="ip")
        Tag.objects.create(ioc=ioc, key="attack_type", value="x" * 200, source="tanner")

        new_state = self.apply_tested_migration()
        IOC = new_state.apps.get_model(self.app_name, "IOC")

        self.assertEqual(IOC.objects.get(name="1.2.3.8").http_attack_types, ["x" * 64])


@tag("migration")
class TestTagIdentityDeduplication(MigrationTestCase):
    """Tests Tag deduplication before enforcing the identity uniqueness constraint."""

    migrate_from = "0063_eventstatus_started_at"
    migrate_to = "0064_deduplicate_tag_identity_and_add_constraint"

    def test_deduplicates_identical_tags_keeping_earliest(self):

        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="1.2.3.4", type="ip")
        earliest = Tag.objects.create(ioc=ioc, source="tanner", key="attack_type", value="sqli", added="2026-01-01T00:00:00Z")
        Tag.objects.create(ioc=ioc, source="tanner", key="attack_type", value="sqli", added="2026-01-02T00:00:00Z")
        Tag.objects.create(ioc=ioc, source="tanner", key="attack_type", value="sqli", added="2026-01-03T00:00:00Z")

        new_state = self.apply_tested_migration()
        tag_new = new_state.apps.get_model(self.app_name, "Tag")

        remaining = list(tag_new.objects.filter(ioc_id=ioc.id))
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, earliest.id)

    def test_keeps_lowest_id_when_added_ties(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="dup.example", type="domain")
        same_instant = "2026-01-01T00:00:00Z"
        older = Tag.objects.create(ioc=ioc, source="reverse_dns", key="hostname", value="a.example", added=same_instant)
        Tag.objects.create(ioc=ioc, source="reverse_dns", key="hostname", value="a.example", added=same_instant)

        new_state = self.apply_tested_migration()
        tag_new = new_state.apps.get_model(self.app_name, "Tag")

        remaining = list(tag_new.objects.filter(ioc_id=ioc.id))
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, older.id)

    def test_distinguishes_tags_by_every_identity_field(self):

        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc_a = IOC.objects.create(name="ioc-a", type="ip")
        ioc_b = IOC.objects.create(name="ioc-b", type="ip")
        same_key_value_diff_ioc = Tag.objects.create(ioc=ioc_a, source="threatfox", key="malware", value="mirai")
        diff_ioc = Tag.objects.create(ioc=ioc_b, source="threatfox", key="malware", value="mirai")
        diff_source = Tag.objects.create(ioc=ioc_a, source="abuseipdb", key="malware", value="mirai")
        diff_key = Tag.objects.create(ioc=ioc_a, source="threatfox", key="family", value="mirai")
        diff_value = Tag.objects.create(ioc=ioc_a, source="threatfox", key="malware", value="gafgyt")

        new_state = self.apply_tested_migration()
        tag_new = new_state.apps.get_model(self.app_name, "Tag")

        self.assertEqual(tag_new.objects.count(), 5)
        for kept in (same_key_value_diff_ioc, diff_ioc, diff_source, diff_key, diff_value):
            self.assertTrue(tag_new.objects.filter(id=kept.id).exists())

    def test_unique_constraint_is_enforced_after_migration(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="constraint-check", type="ip")
        Tag.objects.create(ioc=ioc, source="tanner", key="attack_type", value="rfi")

        new_state = self.apply_tested_migration()
        ioc_new = new_state.apps.get_model(self.app_name, "IOC")
        tag_new = new_state.apps.get_model(self.app_name, "Tag")
        ioc_new_ref = ioc_new.objects.get(id=ioc.id)

        with self.assertRaises(IntegrityError):
            tag_new.objects.create(ioc=ioc_new_ref, source="tanner", key="attack_type", value="rfi")


@tag("migration")
class TestMigrateCredentialReuseTags(MigrationTestCase):
    """Tests that credential_reuse tags become the IOC.high_credential_reuse flag."""

    migrate_from = "0068_ioc_high_credential_reuse"
    migrate_to = "0069_migrate_credential_reuse_tags"

    def test_credential_reuse_tag_becomes_flag(self):
        """IOCs with the credential_reuse tag get flagged, and the tag is deleted."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        flagged = IOC.objects.create(name="1.1.1.1", type="ip")
        IOC.objects.create(name="2.2.2.2", type="ip")
        Tag.objects.create(ioc=flagged, source="credential_reuse", key="behavior", value="high_credential_reuse")

        new_state = self.apply_tested_migration()
        IOC = new_state.apps.get_model(self.app_name, "IOC")
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertIs(IOC.objects.get(name="1.1.1.1").high_credential_reuse, True)
        self.assertIs(IOC.objects.get(name="2.2.2.2").high_credential_reuse, False)
        self.assertFalse(Tag.objects.filter(source="credential_reuse").exists())

    def test_other_tags_are_kept(self):
        """Tags from other sources are not touched by the migration."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="3.3.3.3", type="ip")
        Tag.objects.create(ioc=ioc, source="credential_reuse", key="behavior", value="high_credential_reuse")
        Tag.objects.create(ioc=ioc, source="threatfox", key="malware", value="mirai")

        new_state = self.apply_tested_migration()
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertEqual(Tag.objects.filter(source="threatfox", ioc__name="3.3.3.3").count(), 1)
        self.assertFalse(Tag.objects.filter(source="credential_reuse").exists())


@tag("migration")
class TestMigrateFireHolCategories(MigrationTestCase):
    """Tests that IOC.firehol_categories becomes blocklist tags."""

    migrate_from = "0070_alter_credential_password_alter_credential_username"
    migrate_to = "0071_migrate_firehol_categories_to_tags"

    def test_each_category_becomes_a_tag(self):
        """One IOC with two categories produces two tags."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        ioc = IOC.objects.create(name="1.1.1.1", type="ip", firehol_categories=["greensnow", "dshield"])

        new_state = self.apply_tested_migration()
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        tags = Tag.objects.filter(ioc_id=ioc.id, source="firehol")
        self.assertEqual(tags.count(), 2)
        self.assertEqual(sorted(tags.values_list("value", flat=True)), ["dshield", "greensnow"])
        for stored_tag in tags:
            self.assertEqual(stored_tag.key, "blocklist")

    def test_empty_categories_produce_no_tags(self):
        """An IOC with no categories is left alone."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        IOC.objects.create(name="2.2.2.2", type="ip", firehol_categories=[])

        new_state = self.apply_tested_migration()
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertFalse(Tag.objects.filter(source="firehol").exists())

    def test_added_comes_from_last_seen(self):
        """The tag timestamp is taken from the IOC's last_seen."""

        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        seen_at = datetime(2026, 3, 1, 12, 0, 0)
        ioc = IOC.objects.create(name="3.3.3.3", type="ip", last_seen=seen_at, firehol_categories=["greensnow"])

        new_state = self.apply_tested_migration()
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertEqual(Tag.objects.get(ioc_id=ioc.id, source="firehol").added, seen_at)


@tag("migration")
class TestFireHolCidrIndex(MigrationTestCase):
    """Tests that the CIDR lookup index is created with a usable predicate."""

    migrate_from = "0072_remove_ioc_firehol_categories"
    migrate_to = "0073_alter_firehollist_ip_address_and_more"

    def test_index_is_created(self):
        """A wrong predicate would leave the index covering no rows."""
        self.apply_tested_migration()

        with connection.cursor() as cursor:
            cursor.execute("SELECT indexdef FROM pg_indexes WHERE indexname = 'firehollist_cidr_gist'")
            rows = cursor.fetchall()

        self.assertEqual(len(rows), 1)
        definition = rows[0][0]
        self.assertIn("gist", definition)
        self.assertIn("inet_ops", definition)
        self.assertIn("masklen", definition)
        self.assertIn("<= 31", definition)


@tag("migration")
class TestFireHolCidrDataCleanup(MigrationTestCase):
    """Tests the cleanup that lets the ip_address column become cidr."""

    migrate_from = "0072_remove_ioc_firehol_categories"
    migrate_to = "0073_alter_firehollist_ip_address_and_more"

    def test_unstorable_values_are_dropped(self):
        """cidr refuses host bits, a netmask after the slash, and non-addresses."""
        FireHolList = self.old_state.apps.get_model(self.app_name, "FireHolList")

        FireHolList.objects.create(ip_address="1.2.3.4/24", source="hostbits")
        FireHolList.objects.create(ip_address="1.2.3.0/255.255.255.0", source="netmask")
        FireHolList.objects.create(ip_address="w00tw00t.at.ISC", source="junk")
        FireHolList.objects.create(ip_address="5.6.7.0/24", source="good")

        new_state = self.apply_tested_migration()
        firehol_new = new_state.apps.get_model(self.app_name, "FireHolList")

        self.assertFalse(firehol_new.objects.filter(source__in=["hostbits", "netmask", "junk"]).exists())
        self.assertEqual(str(firehol_new.objects.get(source="good").ip_address), "5.6.7.0/24")

    def test_duplicates_collapse_to_the_newest_row(self):
        """A bare address and its /32 form become one value, so one row has to go."""
        FireHolList = self.old_state.apps.get_model(self.app_name, "FireHolList")

        older = FireHolList.objects.create(ip_address="9.9.9.9", source="dshield")
        newer = FireHolList.objects.create(ip_address="9.9.9.9/32", source="dshield")
        FireHolList.objects.filter(pk=older.pk).update(added="2026-01-01T00:00:00Z")
        FireHolList.objects.filter(pk=newer.pk).update(added="2026-06-01T00:00:00Z")

        new_state = self.apply_tested_migration()
        firehol_new = new_state.apps.get_model(self.app_name, "FireHolList")

        remaining = list(firehol_new.objects.filter(source="dshield"))
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, newer.id)
        self.assertEqual(str(remaining[0].ip_address), "9.9.9.9/32")

    def test_unique_constraint_is_enforced_after_migration(self):
        """The constraint is what stops the duplicates coming back."""
        FireHolList = self.old_state.apps.get_model(self.app_name, "FireHolList")
        FireHolList.objects.create(ip_address="8.8.8.0/24", source="greensnow")

        new_state = self.apply_tested_migration()
        firehol_new = new_state.apps.get_model(self.app_name, "FireHolList")

        with self.assertRaises(IntegrityError):
            firehol_new.objects.create(ip_address="8.8.8.0/24", source="greensnow")


@tag("migration")
class TestRenameTorExitReputation(MigrationTestCase):
    """Tests that the old Tor exit node label is renamed to the one T-Pot uses."""

    migrate_from = "0073_alter_firehollist_ip_address_and_more"
    migrate_to = "0074_rename_tor_exit_reputation"

    def test_old_label_is_renamed(self):
        """IOCs and Tor exit nodes stored with the old label get the new one."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        TorExitNode = self.old_state.apps.get_model(self.app_name, "TorExitNode")

        IOC.objects.create(name="1.1.1.1", type="ip", ip_reputation="tor exit node")
        TorExitNode.objects.create(ip_address="1.1.1.1", reason="tor exit node")

        new_state = self.apply_tested_migration()
        IOC = new_state.apps.get_model(self.app_name, "IOC")
        TorExitNode = new_state.apps.get_model(self.app_name, "TorExitNode")

        self.assertEqual(IOC.objects.get(name="1.1.1.1").ip_reputation, "tor exit")
        self.assertEqual(TorExitNode.objects.get(ip_address="1.1.1.1").reason, "tor exit")

    def test_other_reputations_are_kept(self):
        """Other reputations are not touched by the migration."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")

        IOC.objects.create(name="2.2.2.2", type="ip", ip_reputation="mass scanner")
        IOC.objects.create(name="3.3.3.3", type="ip", ip_reputation="attack source")
        IOC.objects.create(name="4.4.4.4", type="ip", ip_reputation="")

        new_state = self.apply_tested_migration()
        IOC = new_state.apps.get_model(self.app_name, "IOC")

        self.assertEqual(
            dict(IOC.objects.values_list("name", "ip_reputation")),
            {"2.2.2.2": "mass scanner", "3.3.3.3": "attack source", "4.4.4.4": ""},
        )


@tag("migration")
class TestMoveSpamhausDropTags(MigrationTestCase):
    """Tests that Spamhaus DROP tags move from the FireHol source to their own."""

    migrate_from = "0074_rename_tor_exit_reputation"
    migrate_to = "0075_move_spamhaus_drop_tags"

    def test_spamhaus_tags_get_own_source(self):
        """A Spamhaus DROP tag written by the FireHol job gets source spamhaus_drop."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="1.1.1.1", type="ip")
        Tag.objects.create(ioc=ioc, key="blocklist", value="spamhaus_drop", source="firehol")

        new_state = self.apply_tested_migration()
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertEqual(
            list(Tag.objects.values_list("key", "value", "source")),
            [("blocklist", "spamhaus_drop", "spamhaus_drop")],
        )

    def test_other_tags_are_kept(self):
        """FireHol tags of other lists and tags of other sources are not touched."""
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        Tag = self.old_state.apps.get_model(self.app_name, "Tag")

        ioc = IOC.objects.create(name="2.2.2.2", type="ip")
        Tag.objects.create(ioc=ioc, key="blocklist", value="dshield", source="firehol")
        Tag.objects.create(ioc=ioc, key="malware", value="mirai", source="threatfox")

        new_state = self.apply_tested_migration()
        Tag = new_state.apps.get_model(self.app_name, "Tag")

        self.assertEqual(
            sorted(Tag.objects.values_list("value", "source")),
            [("dshield", "firehol"), ("mirai", "threatfox")],
        )


@tag("migration")
class TestLinkCowrieFileTransferToPayload(MigrationTestCase):
    migrate_from = "0077_extractionrun"
    migrate_to = "0079_finalize_payload_transfer_relationship"

    def test_existing_payload_is_normalized_and_linked(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        CowrieSession = self.old_state.apps.get_model(self.app_name, "CowrieSession")
        CowrieFileTransfer = self.old_state.apps.get_model(self.app_name, "CowrieFileTransfer")
        HoneypotPayload = self.old_state.apps.get_model(self.app_name, "HoneypotPayload")

        ioc = IOC.objects.create(name="198.51.100.10", type="ip")
        session = CowrieSession.objects.create(session_id=0x1234, source=ioc)
        payload = HoneypotPayload.objects.create(sha256="A" * 64)
        transfer = CowrieFileTransfer.objects.create(
            session=session,
            shasum="a" * 64,
            url="http://example.test/payload",
            outfile="/tmp/payload",
            timestamp=datetime(2026, 1, 1, 12, 0, 0),
        )

        new_state = self.apply_tested_migration()
        payload_model = new_state.apps.get_model(self.app_name, "HoneypotPayload")
        transfer_model = new_state.apps.get_model(self.app_name, "CowrieFileTransfer")

        migrated_payload = payload_model.objects.get(pk=payload.pk)
        migrated_transfer = transfer_model.objects.get(pk=transfer.pk)

        self.assertEqual(migrated_payload.sha256, "a" * 64)
        self.assertEqual(migrated_transfer.payload_id, migrated_payload.pk)
        self.assertTrue(migrated_payload.iocs.filter(pk=ioc.pk).exists())
        self.assertTrue(migrated_payload.source_honeypots.filter(name="Cowrie").exists())

    def test_missing_payload_is_created_from_transfer(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        CowrieSession = self.old_state.apps.get_model(self.app_name, "CowrieSession")
        CowrieFileTransfer = self.old_state.apps.get_model(self.app_name, "CowrieFileTransfer")

        ioc = IOC.objects.create(name="198.51.100.11", type="ip")
        session = CowrieSession.objects.create(session_id=0x2345, source=ioc)
        CowrieFileTransfer.objects.create(
            session=session,
            shasum="B" * 64,
            url="",
            outfile="",
            timestamp=datetime(2026, 1, 1, 12, 0, 0),
        )

        new_state = self.apply_tested_migration()
        payload_model = new_state.apps.get_model(self.app_name, "HoneypotPayload")
        transfer_model = new_state.apps.get_model(self.app_name, "CowrieFileTransfer")

        payload = payload_model.objects.get(sha256="b" * 64)
        transfer = transfer_model.objects.get(session_id=session.pk)

        self.assertEqual(transfer.payload_id, payload.pk)
        self.assertTrue(payload.iocs.filter(pk=ioc.pk).exists())
        self.assertTrue(payload.source_honeypots.filter(name="Cowrie").exists())

    def test_case_variant_duplicate_transfers_are_merged(self):
        IOC = self.old_state.apps.get_model(self.app_name, "IOC")
        CowrieSession = self.old_state.apps.get_model(self.app_name, "CowrieSession")
        CowrieFileTransfer = self.old_state.apps.get_model(self.app_name, "CowrieFileTransfer")

        ioc = IOC.objects.create(name="198.51.100.12", type="ip")
        session = CowrieSession.objects.create(session_id=0x3456, source=ioc)
        CowrieFileTransfer.objects.create(
            session=session,
            shasum="C" * 64,
            url="http://example.test/payload",
            outfile="",
            timestamp=datetime(2026, 1, 1, 12, 0, 0),
        )
        CowrieFileTransfer.objects.create(
            session=session,
            shasum="c" * 64,
            url="",
            outfile="/tmp/payload",
            timestamp=datetime(2026, 1, 1, 13, 0, 0),
        )

        new_state = self.apply_tested_migration()
        payload_model = new_state.apps.get_model(self.app_name, "HoneypotPayload")
        transfer_model = new_state.apps.get_model(self.app_name, "CowrieFileTransfer")

        payload = payload_model.objects.get(sha256="c" * 64)
        transfers = transfer_model.objects.filter(session_id=session.pk, payload_id=payload.pk)

        self.assertEqual(transfers.count(), 1)

        transfer = transfers.get()
        self.assertEqual(transfer.url, "http://example.test/payload")
        self.assertEqual(transfer.outfile, "/tmp/payload")
        self.assertEqual(transfer.timestamp, datetime(2026, 1, 1, 13, 0, 0))

    def test_sha256_format_and_unique_constraints_are_enforced(self):
        new_state = self.apply_tested_migration()
        payload_model = new_state.apps.get_model(self.app_name, "HoneypotPayload")

        payload_model.objects.create(sha256="a" * 64)

        for invalid_sha256 in ("B" * 64, "g" * 64, "a" * 63):
            with self.subTest(sha256=invalid_sha256), self.assertRaises(IntegrityError), transaction.atomic():
                payload_model.objects.create(sha256=invalid_sha256)

        with self.assertRaises(IntegrityError), transaction.atomic():
            payload_model.objects.create(sha256="a" * 64)

    def test_invalid_legacy_sha256_fails_with_the_row_id(self):
        HoneypotPayload = self.old_state.apps.get_model(self.app_name, "HoneypotPayload")
        payload = HoneypotPayload.objects.create(sha256=" " + "a" * 63)

        try:
            with self.assertRaisesRegex(RuntimeError, rf"HoneypotPayload {payload.pk} has an invalid SHA256"):
                self.apply_tested_migration()
        finally:
            HoneypotPayload.objects.filter(pk=payload.pk).delete()


@tag("migration")
class TestPayloadObservationMigration(MigrationTestCase):
    """Tests that each payload's locator and mtime move to an observation without a sensor."""

    migrate_from = "0075_move_spamhaus_drop_tags"
    migrate_to = "0076_payloadobservation"

    def test_locator_becomes_observation_without_sensor(self):
        HoneypotPayload = self.old_state.apps.get_model(self.app_name, "HoneypotPayload")
        HoneypotPayload.objects.create(sha256="a" * 64, locator="cowrie/downloads/aaa", mtime=1719000000.0)
        HoneypotPayload.objects.create(sha256="b" * 64, locator="dionaea/binaries/bbb", mtime=None)

        new_state = self.apply_tested_migration()
        HoneypotPayload = new_state.apps.get_model(self.app_name, "HoneypotPayload")
        PayloadObservation = new_state.apps.get_model(self.app_name, "PayloadObservation")

        observation = PayloadObservation.objects.get(payload__sha256="a" * 64)
        self.assertIsNone(observation.sensor)
        self.assertEqual(observation.locator, "cowrie/downloads/aaa")
        self.assertEqual(observation.mtime, 1719000000.0)
        observation = PayloadObservation.objects.get(payload__sha256="b" * 64)
        self.assertEqual(observation.locator, "dionaea/binaries/bbb")
        self.assertIsNone(observation.mtime)
        self.assertEqual(HoneypotPayload.objects.count(), 2)

    def test_hash_only_stub_gets_no_observation(self):
        HoneypotPayload = self.old_state.apps.get_model(self.app_name, "HoneypotPayload")
        HoneypotPayload.objects.create(sha256="c" * 64)

        new_state = self.apply_tested_migration()
        HoneypotPayload = new_state.apps.get_model(self.app_name, "HoneypotPayload")
        PayloadObservation = new_state.apps.get_model(self.app_name, "PayloadObservation")

        self.assertTrue(HoneypotPayload.objects.filter(sha256="c" * 64).exists())
        self.assertFalse(PayloadObservation.objects.exists())


@tag("migration")
class TestPayloadObservationMigrationReverse(MigrationTestCase):
    """Tests that rolling back puts a locator back on each payload, preferring the one without a sensor."""

    migrate_from = "0076_payloadobservation"
    migrate_to = "0075_move_spamhaus_drop_tags"

    def test_observations_become_locators(self):
        HoneypotPayload = self.old_state.apps.get_model(self.app_name, "HoneypotPayload")
        PayloadObservation = self.old_state.apps.get_model(self.app_name, "PayloadObservation")
        Sensor = self.old_state.apps.get_model(self.app_name, "Sensor")
        sensor = Sensor.objects.create(address="198.51.100.10")
        legacy = HoneypotPayload.objects.create(sha256="a" * 64)
        PayloadObservation.objects.create(payload=legacy, sensor=sensor, locator="cowrie/downloads/from-sensor", mtime=2.0)
        PayloadObservation.objects.create(payload=legacy, sensor=None, locator="cowrie/downloads/legacy", mtime=1.0)
        sensor_only = HoneypotPayload.objects.create(sha256="b" * 64)
        PayloadObservation.objects.create(payload=sensor_only, sensor=sensor, locator="dionaea/binaries/bbb", mtime=3.0)
        HoneypotPayload.objects.create(sha256="c" * 64)

        new_state = self.apply_tested_migration()
        HoneypotPayload = new_state.apps.get_model(self.app_name, "HoneypotPayload")

        legacy = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertEqual((legacy.locator, legacy.mtime), ("cowrie/downloads/legacy", 1.0))
        sensor_only = HoneypotPayload.objects.get(sha256="b" * 64)
        self.assertEqual((sensor_only.locator, sensor_only.mtime), ("dionaea/binaries/bbb", 3.0))
        stub = HoneypotPayload.objects.get(sha256="c" * 64)
        self.assertEqual((stub.locator, stub.mtime), ("", None))
