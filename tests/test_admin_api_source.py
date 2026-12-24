from django.contrib import messages
from django.contrib.admin.models import DELETION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.test import TestCase
from django.urls import reverse
from rest_framework.test import APIClient

from greedybear.models import APISource, EventStatus, Sensor
from tests import make_api_source, make_sensor, make_user
from tests.api.views.test_event import EVENTS_URL, valid_event


class APISourceAdminDeletionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser(username="source-admin")
        cls.owner = make_user(username="source-owner")
        cls.source = make_api_source(cls.owner)
        cls.sensor = make_sensor(cls.source, address="192.0.2.8")
        cls.batch = EventStatus.objects.create(api_source=cls.source, task_id="retained-batch")

    def setUp(self):
        self.client.force_login(self.admin)
        self.changelist_url = reverse("admin:greedybear_apisource_changelist")
        self.change_url = reverse("admin:greedybear_apisource_change", args=[self.source.pk])
        self.delete_url = reverse("admin:greedybear_apisource_delete", args=[self.source.pk])

    def bulk_delete(self, *sources):
        return self.client.post(
            self.changelist_url,
            {"action": "delete_selected", "_selected_action": [source.pk for source in sources], "post": "yes"},
        )

    def assert_delete_conflict(self, response, redirect_url):
        self.assertRedirects(response, redirect_url, fetch_redirect_response=False)
        notices = list(get_messages(response.wsgi_request))
        self.assertEqual([notice.level for notice in notices], [messages.ERROR])
        self.assertIn("same IP address", str(notices[0]))
        self.assertIn("Is active", str(notices[0]))
        self.assertFalse(LogEntry.objects.filter(action_flag=DELETION).exists())
        self.assertTrue(APISource.objects.filter(pk=self.source.pk).exists())
        self.sensor.refresh_from_db()
        self.batch.refresh_from_db()
        self.assertEqual(self.sensor.api_source_id, self.source.pk)
        self.assertEqual(self.batch.api_source_id, self.source.pk)

    def test_delete_source_with_distinct_sensor_address(self):
        Sensor.objects.create(address="192.0.2.9")
        self.assertEqual(self.client.get(self.delete_url).status_code, 200)

        response = self.client.post(self.delete_url, {"post": "yes"})

        self.assertRedirects(response, self.changelist_url)
        self.assertFalse(APISource.objects.filter(pk=self.source.pk).exists())
        self.sensor.refresh_from_db()
        self.batch.refresh_from_db()
        self.assertIsNone(self.sensor.api_source_id)
        self.assertIsNone(self.batch.api_source_id)
        self.assertEqual(LogEntry.objects.filter(action_flag=DELETION).count(), 1)

    def test_delete_source_with_shared_tpot_address(self):
        tpot = Sensor.objects.create(address=self.sensor.address)
        self.client.raise_request_exception = False

        response = self.client.post(self.delete_url, {"post": "yes"})

        self.assert_delete_conflict(response, self.change_url)
        tpot.refresh_from_db()
        self.assertIsNone(tpot.api_source_id)

    def test_bulk_delete_sources_with_distinct_sensor_addresses(self):
        other_source = make_api_source(make_user(username="other-owner"), name="Other source")
        other_sensor = make_sensor(other_source, address="192.0.2.9")
        confirmation = self.client.post(
            self.changelist_url,
            {"action": "delete_selected", "_selected_action": [self.source.pk, other_source.pk], "index": "0"},
        )
        self.assertEqual(confirmation.status_code, 200)
        self.assertTrue(APISource.objects.filter(pk=self.source.pk).exists())

        response = self.bulk_delete(self.source, other_source)

        self.assertRedirects(response, self.changelist_url)
        self.assertFalse(APISource.objects.filter(pk__in=[self.source.pk, other_source.pk]).exists())
        self.sensor.refresh_from_db()
        other_sensor.refresh_from_db()
        self.assertIsNone(self.sensor.api_source_id)
        self.assertIsNone(other_sensor.api_source_id)
        self.assertEqual(LogEntry.objects.filter(action_flag=DELETION).count(), 2)

    def test_bulk_delete_rolls_back_entire_selection_on_shared_address(self):
        other_source = make_api_source(make_user(username="other-owner"), name="Other source")
        other_sensor = make_sensor(other_source, address=self.sensor.address)
        distinct_source = make_api_source(make_user(username="distinct-owner"), name="Distinct source")
        distinct_sensor = make_sensor(distinct_source, address="192.0.2.9")
        self.client.raise_request_exception = False

        response = self.bulk_delete(self.source, other_source, distinct_source)

        self.assert_delete_conflict(response, self.changelist_url)
        self.assertEqual(APISource.objects.filter(pk__in=[other_source.pk, distinct_source.pk]).count(), 2)
        other_sensor.refresh_from_db()
        distinct_sensor.refresh_from_db()
        self.assertEqual(other_sensor.api_source_id, other_source.pk)
        self.assertEqual(distinct_sensor.api_source_id, distinct_source.pk)

    def test_deactivate_source_with_shared_address_preserves_history_and_rejects_new_events(self):
        Sensor.objects.create(address=self.sensor.address)

        response = self.client.post(self.change_url, {"user": self.owner.pk, "name": self.source.name})

        self.assertRedirects(response, self.changelist_url)
        self.source.refresh_from_db()
        self.sensor.refresh_from_db()
        self.batch.refresh_from_db()
        self.assertFalse(self.source.is_active)
        self.assertEqual(self.sensor.api_source_id, self.source.pk)
        self.assertEqual(self.batch.api_source_id, self.source.pk)
        client = APIClient()
        client.force_authenticate(user=self.owner)
        response = client.post(EVENTS_URL, {"events": [valid_event(self.sensor.pk)]}, format="json")
        self.assertEqual(response.status_code, 403)
        self.assertIn("locked", response.data["error"])


class APISourceAdminReactivationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser(username="reactivation-admin")
        cls.owner = make_user(username="reactivation-owner")
        cls.source = make_api_source(cls.owner)

    def setUp(self):
        self.client.force_login(self.admin)
        self.change_url = reverse(
            "admin:greedybear_apisource_change",
            args=[self.source.pk],
        )

    def update_source(self, active, count):
        self.source.is_active = active
        self.source.invalid_event_count = count
        self.source.save()

    def save_source(self, active, name=None):
        data = {
            "user": self.owner.pk,
            "name": name or self.source.name,
        }

        if active:
            data["is_active"] = "on"

        return self.client.post(self.change_url, data)

    def test_reactivation_resets_invalid_event_count(self):
        self.update_source(active=False, count=10)

        response = self.save_source(active=True)

        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertTrue(self.source.is_active)
        self.assertEqual(self.source.invalid_event_count, 0)

    def test_editing_active_source_preserves_invalid_event_count(self):
        self.update_source(active=True, count=5)

        response = self.save_source(active=True, name="Renamed source")

        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertTrue(self.source.is_active)
        self.assertEqual(self.source.name, "Renamed source")
        self.assertEqual(self.source.invalid_event_count, 5)

    def test_editing_inactive_source_preserves_invalid_event_count(self):
        self.update_source(active=False, count=10)

        response = self.save_source(active=False, name="Renamed source")

        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertFalse(self.source.is_active)
        self.assertEqual(self.source.name, "Renamed source")
        self.assertEqual(self.source.invalid_event_count, 10)

    def test_deactivation_preserves_invalid_event_count(self):
        self.update_source(active=True, count=5)

        response = self.save_source(active=False)

        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertFalse(self.source.is_active)
        self.assertEqual(self.source.invalid_event_count, 5)
