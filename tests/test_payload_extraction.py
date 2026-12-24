import hashlib
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import urlsplit

import requests
from django.db import DatabaseError
from django.test import override_settings
from django.utils import timezone

from greedybear.cronjobs.payload_extraction import PayloadExtractionJob, PayloadSource
from greedybear.cronjobs.repositories import ExtractionRunRepository, PayloadRepository
from greedybear.models import (
    CowrieFileTransfer,
    ExtractionJobName,
    ExtractionRun,
    ExtractionRunStatus,
    HoneypotPayload,
    PayloadObservation,
    Sensor,
)

from . import CustomTestCase, make_api_source, make_sensor

QUOTA_BYTES = int(0.001 * 1024**3)
QUARANTINE_STORAGE = HoneypotPayload._meta.get_field("payload_file").storage


def download_response(content: bytes, headers: dict | None = None) -> Mock:
    """Fake a streamed download response, sent in 2-byte chunks."""
    response = Mock()
    response.headers = {"Content-Length": str(len(content))} if headers is None else headers
    response.iter_content.return_value = iter([content[i : i + 2] for i in range(0, len(content), 2)])
    return response


class TestPayloadExtractionJob(CustomTestCase):
    """Tests for the PayloadExtractionJob cronjob."""

    def setUp(self):
        super().setUp()
        self.job = PayloadExtractionJob()
        # The server configured through the legacy TPOT_PAYLOAD_SERVER_URL setting.
        self.legacy_source = PayloadSource(url="http://payload-server:8000")

    def _locator(self, sha256):
        """Return the locator the legacy payload server reported for this hash."""
        return PayloadObservation.objects.get(payload__sha256=sha256, sensor=None).locator

    @override_settings(TPOT_PAYLOAD_SERVER_URL="")
    def test_skips_when_url_not_configured(self):
        """Job should be a no-op when TPOT_PAYLOAD_SERVER_URL is empty."""
        self.job.run()
        # No exception, no payloads created.
        self.assertEqual(HoneypotPayload.objects.count(), 0)

    def test_payload_source_key_ignores_trailing_slash(self):
        """The run history identifies a server by its URL, with or without a trailing slash."""
        self.assertEqual(PayloadSource(url="https://tpot-a:64445/").key, "https://tpot-a:64445")
        self.assertEqual(PayloadSource(url="https://tpot-a:64445").key, "https://tpot-a:64445")

    @override_settings(EXTRACTION_INTERVAL=10)
    def test_fetch_metadata_uses_aligned_time_window(self):
        """Without a previous run, the metadata lookup uses the last completed extraction interval."""
        client = MagicMock()
        client.get.return_value.json.return_value = []

        window = self.job._extraction_window(self.legacy_source, datetime(2026, 1, 1, 8, 12, 37))
        self.job._fetch_metadata(client, self.legacy_source, window)

        params = client.get.call_args.kwargs["params"]
        self.assertEqual(params["start_ts"], datetime(2026, 1, 1, 8, 0).timestamp())
        self.assertEqual(params["end_ts"], datetime(2026, 1, 1, 8, 10).timestamp())

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
    )
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_skips_when_no_payloads_returned(self, mock_http_class):
        """Job should exit cleanly when the server returns an empty list."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_response = Mock()
        mock_response.json.return_value = []
        mock_client.get.return_value = mock_response

        self.job.run()
        self.assertEqual(HoneypotPayload.objects.count(), 0)

        # Verify it hit the /recent endpoint with timestamps.
        call_args = mock_client.get.call_args
        self.assertIn("/api/v1/payloads/recent", call_args[0][0])
        self.assertIn("start_ts", call_args[1]["params"])
        self.assertIn("end_ts", call_args[1]["params"])

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_downloads_new_payload(self, mock_http_class, mock_usage):
        """Job should download and store a payload not yet in the database."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        # Payload metadata response
        payload_meta = {
            "sha256": "a" * 64,
            "md5": "b" * 32,
            "sha1": "c" * 40,
            "mime_type": "application/octet-stream",
            "locator": "cowrie/aaa",
            "mtime": 1719000000.0,
        }
        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [payload_meta]

        # Download response
        mock_download_resp = download_response(b"\x00" * 256)

        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0  # Under the limit.

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 1)
        obj = HoneypotPayload.objects.first()
        self.assertEqual(obj.sha256, "a" * 64)
        self.assertEqual(obj.md5, "b" * 32)
        self.assertEqual(obj.sha1, "c" * 40)
        self.assertEqual(obj.mime_type, "application/octet-stream")
        self.assertEqual(obj.size, 256)
        observation = PayloadObservation.objects.get(payload=obj)
        self.assertIsNone(observation.sensor)
        self.assertEqual(observation.locator, "cowrie/aaa")
        self.assertEqual(observation.mtime, 1719000000.0)

        # Verify download hit the /download/ endpoint.
        download_call = mock_client.get.call_args_list[1]
        self.assertIn("/api/v1/payloads/download/cowrie/aaa", download_call[0][0])

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_download_without_matching_session(self, mock_http_class, mock_usage):
        """Job should not link a downloaded payload to any session when no matching transfer exists."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [{"sha256": "a" * 64, "locator": "cowrie/aaa"}]
        mock_download_resp = download_response(b"\x00" * 256)
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        # No CowrieFileTransfer was ever created for this hash, so nothing should link.
        obj = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertEqual(obj.cowrie_sessions.count(), 0)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_download_links_cowrie_session(self, mock_http_class, mock_usage):
        """Job should link a downloaded payload to a Cowrie session that already transferred the same file."""
        # Same hash as the payload metadata below - simulates Cowrie's extraction already
        # having recorded this transfer before the payload download runs.
        CowrieFileTransfer.objects.create(
            session=self.cowrie_session,
            shasum="a" * 64,
            url="",
            outfile="",
            timestamp=timezone.now(),
        )

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [{"sha256": "a" * 64, "locator": "cowrie/aaa"}]
        mock_download_resp = download_response(b"\x00" * 256)
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        obj = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertIn(self.cowrie_session, obj.cowrie_sessions.all())
        self.assertIn(self.cowrie_session.source, obj.iocs.all())

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_deduplicates_existing_payloads(self, mock_http_class, mock_usage):
        """Job should skip payloads that already exist in the database."""
        # payload_file must be set for a HoneypotPayload to be considered "existing".
        HoneypotPayload.objects.create(sha256="a" * 64, payload_file="existing.vir")

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
        ]
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 0

        self.job.run()

        # Only the one we pre-created, nothing new downloaded.
        self.assertEqual(HoneypotPayload.objects.count(), 1)
        # get() was called only once (metadata request), no download request.
        self.assertEqual(mock_client.get.call_count, 1)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=0.001,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_stops_when_quarantine_limit_reached(self, mock_http_class, mock_usage):
        """Job should stop downloading when quarantine size limit is exceeded."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "d" * 64, "locator": "cowrie/ddd"},
        ]
        mock_client.get.return_value = mock_metadata_resp

        # Report disk usage above the limit (0.001 GB ~ 1,073,741 bytes).
        mock_usage.return_value = 2_000_000

        with patch.object(self.job.log, "error") as mock_error:
            self.job.run()

        mock_error.assert_called_once_with("Quarantine directory has reached the 0.001 GB limit. Stopping downloads.")
        # Only the metadata request was made, no download was attempted.
        self.assertEqual(mock_client.get.call_count, 1)
        # The payload is kept as metadata only so it is not lost with the window.
        obj = HoneypotPayload.objects.get(sha256="d" * 64)
        self.assertFalse(obj.payload_file)
        self.assertEqual(self._locator("d" * 64), "cowrie/ddd")

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=0.001,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_stores_metadata_for_whole_remaining_batch(self, mock_http_class, mock_usage):
        """Every payload left undownloaded when the quota trips should be recorded."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "d" * 64, "locator": "cowrie/ddd", "md5": "d" * 32, "sha1": "d" * 40, "mime_type": "application/x-executable", "mtime": 1234.5},
            {"sha256": "e" * 64, "locator": "cowrie/eee"},
            {"sha256": "f" * 64, "locator": "cowrie/fff"},
        ]
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 2_000_000

        self.job.run()

        # All three are recorded, none downloaded. payload_file expresses "no file"
        # as both "" and NULL today, so check falsiness rather than one of the two.
        self.assertEqual(HoneypotPayload.objects.count(), 3)
        self.assertTrue(all(not p.payload_file for p in HoneypotPayload.objects.all()))
        # Metadata from the listing is carried over to the stub.
        obj = HoneypotPayload.objects.get(sha256="d" * 64)
        self.assertEqual(obj.md5, "d" * 32)
        self.assertEqual(obj.sha1, "d" * 40)
        self.assertEqual(obj.mime_type, "application/x-executable")
        self.assertEqual(PayloadObservation.objects.get(payload=obj).mtime, 1234.5)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=0.001,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_downloads_until_quota_then_stores_metadata(self, mock_http_class, mock_usage):
        """Payloads downloaded before the quota trips keep their file, the rest do not."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
            {"sha256": "b" * 64, "locator": "cowrie/bbb"},
        ]
        mock_download_resp = download_response(b"\x00" * 128)
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]

        # Under the limit for the first payload, over it for the second.
        mock_usage.side_effect = [0, 2_000_000]

        self.job.run()

        downloaded = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertTrue(downloaded.payload_file)
        self.assertEqual(downloaded.size, 128)

        deferred = HoneypotPayload.objects.get(sha256="b" * 64)
        self.assertFalse(deferred.payload_file)
        self.assertEqual(self._locator("b" * 64), "cowrie/bbb")

    def _quarantine_files(self):
        return sorted(f.name for f in Path(self.quarantine_dir).iterdir())

    def _run_with_quota_left(self, mock_http_class, mock_usage, listing, downloads, remaining):
        self.quarantine_dir = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(QUARANTINE_STORAGE, "location", self.quarantine_dir))
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)
        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = listing
        mock_client.get.side_effect = [mock_metadata_resp, *downloads]
        mock_usage.return_value = QUOTA_BYTES - remaining
        self.job.run()
        return mock_client

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_listed_size_too_large_is_not_downloaded(self, mock_http_class, mock_usage):
        """A payload the listing says won't fit is kept as metadata without requesting the file."""
        mock_client = self._run_with_quota_left(mock_http_class, mock_usage, [{"sha256": "a" * 64, "locator": "cowrie/aaa", "size": 10}], [], remaining=4)

        self.assertEqual(mock_client.get.call_count, 1)
        obj = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertFalse(obj.payload_file)
        self.assertEqual(obj.size, 10)
        self.assertEqual(self._locator("a" * 64), "cowrie/aaa")

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_content_length_too_large_stops_before_reading(self, mock_http_class, mock_usage):
        """A Content-Length over the space left stops the download before the body is read."""
        response = download_response(b"\x00" * 10)
        self._run_with_quota_left(mock_http_class, mock_usage, [{"sha256": "a" * 64, "locator": "cowrie/aaa"}], [response], remaining=4)

        response.iter_content.assert_not_called()
        response.close.assert_called_once()
        self.assertFalse(HoneypotPayload.objects.get(sha256="a" * 64).payload_file)
        self.assertEqual(self._quarantine_files(), [])

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_download_without_content_length_stops_at_limit(self, mock_http_class, mock_usage):
        """Without a Content-Length the download is cut off once it goes past the space left."""
        response = download_response(b"\x00" * 10, headers={})
        self._run_with_quota_left(mock_http_class, mock_usage, [{"sha256": "a" * 64, "locator": "cowrie/aaa"}], [response], remaining=4)

        response.close.assert_called_once()
        self.assertFalse(HoneypotPayload.objects.get(sha256="a" * 64).payload_file)
        self.assertEqual(self._quarantine_files(), [])

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_download_with_wrong_content_length_stops_at_limit(self, mock_http_class, mock_usage):
        """A Content-Length smaller than the real body does not get past the limit."""
        response = download_response(b"\x00" * 10, headers={"Content-Length": "2"})
        self._run_with_quota_left(mock_http_class, mock_usage, [{"sha256": "a" * 64, "locator": "cowrie/aaa"}], [response], remaining=4)

        self.assertFalse(HoneypotPayload.objects.get(sha256="a" * 64).payload_file)
        self.assertEqual(self._quarantine_files(), [])

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_download_failing_midway_leaves_no_partial_file(self, mock_http_class, mock_usage):
        """A download that breaks off halfway is kept as metadata and its partial file is removed."""

        def broken_stream(chunk_size):
            yield b"\x00\x00"
            raise requests.exceptions.ChunkedEncodingError("connection broken")

        response = download_response(b"")
        response.iter_content.side_effect = broken_stream
        self._run_with_quota_left(mock_http_class, mock_usage, [{"sha256": "a" * 64, "locator": "cowrie/aaa"}], [response], remaining=4)

        obj = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertFalse(obj.payload_file)
        self.assertEqual(self._locator("a" * 64), "cowrie/aaa")
        self.assertEqual(self._quarantine_files(), [])

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_payload_filling_the_quota_exactly_is_downloaded(self, mock_http_class, mock_usage):
        """A payload exactly the size of the space left is still downloaded."""
        listing = [{"sha256": "a" * 64, "locator": "cowrie/aaa", "size": 4}]
        self._run_with_quota_left(mock_http_class, mock_usage, listing, [download_response(b"\x01\x02\x03\x04")], remaining=4)

        obj = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertTrue(obj.payload_file)
        self.assertEqual(obj.size, 4)
        self.assertEqual(self._quarantine_files(), [f"{'a' * 64}.vir"])
        with obj.payload_file.open("rb") as f:
            self.assertEqual(f.read(), b"\x01\x02\x03\x04")

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_smaller_payload_after_oversized_one_is_downloaded(self, mock_http_class, mock_usage):
        """An oversized payload does not stop the smaller ones after it."""
        listing = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
            {"sha256": "b" * 64, "locator": "cowrie/bbb"},
        ]
        downloads = [download_response(b"\x00" * 10), download_response(b"\xde\xad")]
        self._run_with_quota_left(mock_http_class, mock_usage, listing, downloads, remaining=4)

        self.assertFalse(HoneypotPayload.objects.get(sha256="a" * 64).payload_file)
        smaller = HoneypotPayload.objects.get(sha256="b" * 64)
        self.assertTrue(smaller.payload_file)
        self.assertEqual(smaller.size, 2)

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_failed_save_leaves_no_file_in_quarantine(self, mock_http_class, mock_usage):
        """If saving the file name fails, the payload file is not left behind in quarantine."""
        real_save = HoneypotPayload.save

        def save_failing_with_file(payload, *args, **kwargs):
            if payload.payload_file:
                raise DatabaseError("db down")
            return real_save(payload, *args, **kwargs)

        listing = [{"sha256": "a" * 64, "locator": "cowrie/aaa"}]
        with patch.object(HoneypotPayload, "save", save_failing_with_file):
            self._run_with_quota_left(mock_http_class, mock_usage, listing, [download_response(b"\xde\xad")], remaining=4)

        self.assertEqual(self._quarantine_files(), [])
        self.assertFalse(HoneypotPayload.objects.filter(sha256="a" * 64, size=2).exists())

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_failed_rename_rolls_back_and_keeps_metadata(self, mock_http_class, mock_usage):
        """If the file cannot be moved into place, the row is rolled back and the payload is kept as metadata."""
        listing = [{"sha256": "a" * 64, "locator": "cowrie/aaa"}]
        with patch.object(Path, "replace", side_effect=OSError("rename failed")):
            self._run_with_quota_left(mock_http_class, mock_usage, listing, [download_response(b"\xde\xad")], remaining=4)

        obj = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertFalse(obj.payload_file)
        self.assertIsNone(obj.size)
        self.assertEqual(self._locator("a" * 64), "cowrie/aaa")
        self.assertEqual(self._quarantine_files(), [])

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_storage_error_stores_rest_of_batch_as_metadata(self, mock_http_class, mock_usage):
        """A write error stops the downloads, and every remaining payload is kept as metadata."""
        listing = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
            {"sha256": "b" * 64, "locator": "cowrie/bbb"},
        ]
        with patch.object(PayloadExtractionJob, "_read_limited", side_effect=OSError(28, "No space left on device")):
            mock_client = self._run_with_quota_left(mock_http_class, mock_usage, listing, [download_response(b"\xde\xad")], remaining=4)

        # The metadata request and the first download, nothing after the error.
        self.assertEqual(mock_client.get.call_count, 2)
        for sha256, locator in (("a" * 64, "cowrie/aaa"), ("b" * 64, "cowrie/bbb")):
            self.assertFalse(HoneypotPayload.objects.get(sha256=sha256).payload_file)
            self.assertEqual(self._locator(sha256), locator)
        self.assertEqual(self._quarantine_files(), [])

    @override_settings(TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000", TPOT_PAYLOAD_SERVER_API_KEY="", MAX_QUARANTINE_SIZE_GB=0.001)
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_unreadable_quarantine_stores_batch_as_metadata(self, mock_http_class, mock_usage):
        """If the quarantine usage cannot be read, nothing is downloaded and the batch is kept as metadata."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)
        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [{"sha256": "a" * 64, "locator": "cowrie/aaa"}]
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.side_effect = PermissionError("permission denied")

        self.job.run()

        self.assertEqual(mock_client.get.call_count, 1)
        self.assertFalse(HoneypotPayload.objects.get(sha256="a" * 64).payload_file)
        self.assertEqual(self._locator("a" * 64), "cowrie/aaa")

    def test_quarantine_usage_skips_files_removed_while_counting(self):
        """A file that disappears between listing and stat is not counted and does not raise."""
        with TemporaryDirectory() as quarantine_dir:
            (Path(quarantine_dir) / "kept.vir").write_bytes(b"\x00" * 3)
            gone = Path(quarantine_dir) / "gone.part"
            with (
                override_settings(QUARANTINE_DIR=quarantine_dir),
                patch.object(Path, "iterdir", return_value=[gone, Path(quarantine_dir) / "kept.vir"]),
                patch.object(Path, "is_file", return_value=True),
            ):
                self.assertEqual(self.job._quarantine_usage_bytes(), 3)

    def test_metadata_only_skips_payload_without_locator(self):
        """A payload with no locator can never be fetched, so no row is written."""
        stored = self.job._store_metadata_only([{"sha256": "c" * 64, "locator": ""}], self.legacy_source)

        self.assertEqual(stored, 0)
        self.assertEqual(HoneypotPayload.objects.count(), 0)

    def test_metadata_only_links_cowrie_session(self):
        """A payload recorded without its file still gets its session and IOC links."""
        CowrieFileTransfer.objects.create(
            session=self.cowrie_session,
            shasum="c" * 64,
            url="",
            outfile="",
            timestamp=timezone.now(),
        )

        stored = self.job._store_metadata_only([{"sha256": "c" * 64, "locator": "cowrie/ccc"}], self.legacy_source)

        self.assertEqual(stored, 1)
        obj = HoneypotPayload.objects.get(sha256="c" * 64)
        self.assertFalse(obj.payload_file)
        self.assertIn(self.cowrie_session, obj.cowrie_sessions.all())
        self.assertIn(self.cowrie_session.source, obj.iocs.all())

    def test_metadata_only_links_existing_stub_to_session(self):
        """An existing hash-only stub picked up here is linked as well, not just new rows."""
        HoneypotPayload.objects.create(sha256="c" * 64)
        CowrieFileTransfer.objects.create(
            session=self.cowrie_session,
            shasum="c" * 64,
            url="",
            outfile="",
            timestamp=timezone.now(),
        )

        stored = self.job._store_metadata_only([{"sha256": "c" * 64, "locator": "cowrie/ccc"}], self.legacy_source)

        self.assertEqual(stored, 1)
        obj = HoneypotPayload.objects.get(sha256="c" * 64)
        self.assertIn(self.cowrie_session, obj.cowrie_sessions.all())
        self.assertIn(self.cowrie_session.source, obj.iocs.all())

    def test_metadata_only_is_idempotent(self):
        """Recording the same payload twice should not create a duplicate row."""
        payloads = [{"sha256": "c" * 64, "locator": "cowrie/ccc"}]

        self.assertEqual(self.job._store_metadata_only(payloads, self.legacy_source), 1)
        self.assertEqual(self.job._store_metadata_only(payloads, self.legacy_source), 1)
        self.assertEqual(HoneypotPayload.objects.filter(sha256="c" * 64).count(), 1)
        self.assertEqual(PayloadObservation.objects.filter(payload__sha256="c" * 64).count(), 1)

    def test_metadata_only_fills_locator_on_existing_stub(self):
        """A hash-only stub gets its locator filled in so it stays recoverable."""
        HoneypotPayload.objects.create(sha256="c" * 64)

        stored = self.job._store_metadata_only([{"sha256": "C" * 64, "locator": "cowrie/ccc"}], self.legacy_source)

        self.assertEqual(stored, 1)
        self.assertEqual(HoneypotPayload.objects.count(), 1)
        self.assertEqual(self._locator("c" * 64), "cowrie/ccc")

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_skips_payload_without_locator(self, mock_http_class, mock_usage):
        """Job should skip payloads that have no locator field."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "e" * 64, "locator": ""},
        ]
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 0

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 0)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="test-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_mixed_new_and_existing_payloads(self, mock_http_class, mock_usage):
        """Job should only download payloads not already in the database."""
        # payload_file must be set for a HoneypotPayload to be considered "existing".
        HoneypotPayload.objects.create(sha256="a" * 64, payload_file="existing.vir")

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},  # existing
            {"sha256": "f" * 64, "locator": "cowrie/fff", "md5": "1" * 32},  # new
        ]
        mock_download_resp = download_response(b"\xde\xad")

        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 2)
        new_obj = HoneypotPayload.objects.get(sha256="f" * 64)
        self.assertEqual(new_obj.size, 2)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="my-secret-key",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_sends_api_key_header(self, mock_http_class, mock_usage):
        """Job should send X-API-Key header when TPOT_PAYLOAD_SERVER_API_KEY is set."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = []
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 0

        self.job.run()

        call_args = mock_client.get.call_args
        self.assertEqual(call_args[1]["headers"]["X-API-Key"], "my-secret-key")

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_no_api_key_sends_empty_headers(self, mock_http_class, mock_usage):
        """Job should not send X-API-Key when the key is not configured."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = []
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 0

        self.job.run()

        call_args = mock_client.get.call_args
        self.assertNotIn("X-API-Key", call_args[1]["headers"])

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
    )
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_network_error_on_metadata_fetch_is_logged_as_failure(self, mock_http_class):
        """An unreachable server is a failure, not an empty listing, but it does not fail the run."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_client.get.side_effect = requests.ConnectionError("connection refused")

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self.job.run()

        self.assertIn("Payload extraction failed for all 1 payload server(s).", "\n".join(logs.output))

        self.assertEqual(HoneypotPayload.objects.count(), 0)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
    )
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_invalid_json_response_is_logged_as_failure(self, mock_http_class):
        """Malformed JSON from the only server is logged as a failure without failing the run."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_response = Mock()
        mock_response.json.side_effect = ValueError("No JSON object could be decoded")
        mock_client.get.return_value = mock_response

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self.job.run()

        self.assertIn("Payload extraction failed for all 1 payload server(s).", "\n".join(logs.output))

        self.assertEqual(HoneypotPayload.objects.count(), 0)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_handles_download_failure(self, mock_http_class, mock_usage):
        """Job should store a metadata-only row when a payload download fails."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
        ]

        # First call returns metadata, second call (download) raises error.
        mock_client.get.side_effect = [
            mock_metadata_resp,
            requests.ConnectionError("download failed"),
        ]
        mock_usage.return_value = 0

        self.job.run()

        # Download failed, so the payload is preserved as metadata-only with its locator.
        self.assertEqual(HoneypotPayload.objects.count(), 1)
        payload = HoneypotPayload.objects.get(sha256="a" * 64)
        self.assertFalse(payload.payload_file)
        self.assertEqual(self._locator("a" * 64), "cowrie/aaa")

    @override_settings(
        TPOT_PAYLOAD_SERVERS=[],
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_timeout_stops_downloads_and_stores_remaining_as_metadata_only(self, mock_http_class, mock_usage):
        """A Timeout stops further downloads from that source and saves the rest as metadata-only."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
            {"sha256": "b" * 64, "locator": "cowrie/bbb"},
            {"sha256": "c" * 64, "locator": "cowrie/ccc"},
        ]
        mock_client.get.side_effect = [
            mock_metadata_resp,
            requests.Timeout("download timed out"),
        ]
        mock_usage.return_value = 0

        with self.assertLogs(self.job.log, level="INFO") as logs:
            self.job.run()

        # Only 1 metadata fetch + 1 failed download attempt (remaining 2 are not downloaded).
        self.assertEqual(mock_client.get.call_count, 2)
        self.assertEqual(HoneypotPayload.objects.count(), 3)
        self.assertTrue(all(not p.payload_file for p in HoneypotPayload.objects.all()))
        self.assertTrue(any("0 downloaded, 0 skipped/failed, 3 stored as metadata only" in msg for msg in logs.output))

    @override_settings(
        TPOT_PAYLOAD_SERVERS=[],
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_http_4xx_stores_metadata_only_and_continues_batch(self, mock_http_class, mock_usage):
        """A 4xx download error stores that payload as metadata-only without stopping the batch."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "a" * 64, "locator": "cowrie/aaa"},
            {"sha256": "b" * 64, "locator": "cowrie/bbb"},
        ]
        mock_download_resp = download_response(b"payload-b")
        mock_client.get.side_effect = [
            mock_metadata_resp,
            requests.HTTPError("404 Client Error: Not Found"),
            mock_download_resp,
        ]
        mock_usage.return_value = 0

        with self.assertLogs(self.job.log, level="INFO") as logs:
            self.job.run()

        self.assertEqual(mock_client.get.call_count, 3)
        self.assertFalse(HoneypotPayload.objects.get(sha256="a" * 64).payload_file)
        self.assertTrue(HoneypotPayload.objects.get(sha256="b" * 64).payload_file)
        self.assertTrue(any("1 downloaded, 0 skipped/failed, 1 stored as metadata only" in msg for msg in logs.output))

    @override_settings(QUARANTINE_DIR="/tmp/test_quarantine_nonexistent_path")
    def test_quarantine_usage_returns_zero_for_missing_dir(self):
        """_quarantine_usage_bytes should return 0 if quarantine dir doesn't exist."""
        result = self.job._quarantine_usage_bytes()
        self.assertEqual(result, 0)

    # SHA256 case normalization (see issue #1556).
    # HoneypotPayload is unique on Lower("sha256"), so a hash that differs only
    # in case must be treated as a duplicate. Before the fix, the case-sensitive
    # lookup missed it, the insert went ahead and the unique constraint aborted
    # the whole run.

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_uppercase_hash_matches_existing_lowercase_row(self, mock_http_class, mock_usage):
        """An uppercase hash from the server must not re-insert a known payload."""
        HoneypotPayload.objects.create(sha256="a" * 64, payload_file="existing.vir")

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "A" * 64, "locator": "cowrie/aaa"},
        ]
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 0

        self.job.run()

        # Recognised as a duplicate: nothing inserted, no download attempted.
        self.assertEqual(HoneypotPayload.objects.count(), 1)
        self.assertEqual(mock_client.get.call_count, 1)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_lowercase_hash_matches_existing_uppercase_row(self, mock_http_class, mock_usage):
        """Rows stored in upper case before the fix must still be matched."""
        HoneypotPayload.objects.create(sha256="B" * 64, payload_file="existing.vir")

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "b" * 64, "locator": "cowrie/bbb"},
        ]
        mock_client.get.return_value = mock_metadata_resp
        mock_usage.return_value = 0

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 1)
        self.assertEqual(mock_client.get.call_count, 1)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_new_payload_is_stored_lower_cased(self, mock_http_class, mock_usage):
        """A new uppercase hash should be persisted in lower case."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "C" * 64, "locator": "cowrie/ccc"},
        ]
        mock_download_resp = download_response(b"\xde\xad")
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 1)
        payload = HoneypotPayload.objects.get()
        self.assertEqual(payload.sha256, "c" * 64)
        self.assertIn("c" * 64, payload.payload_file.name)

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_same_hash_in_different_cases_within_one_batch(self, mock_http_class, mock_usage):
        """Two entries differing only in case must collapse into a single insert."""
        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "d" * 64, "locator": "cowrie/ddd"},
            {"sha256": "D" * 64, "locator": "cowrie/DDD"},
        ]
        mock_download_resp = download_response(b"\xbe\xef")
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 1)
        self.assertEqual(HoneypotPayload.objects.get().sha256, "d" * 64)
        # One metadata request plus exactly one download.
        self.assertEqual(mock_client.get.call_count, 2)

    # Stub-aware deduplication (see issue #1530).
    # A HoneypotPayload row can exist without a file - a metadata-only stub
    # created from a raw event before the file itself was ever downloaded.
    # Such a row must not block the real download, and downloading it must
    # upgrade the existing row rather than fail on the unique sha256 constraint.

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_hash_only_stub_is_not_treated_as_duplicate(self, mock_http_class, mock_usage):
        """A stub row with no payload_file must still be downloaded, not skipped."""
        stub = HoneypotPayload.objects.create(sha256="e" * 64)
        stub.refresh_from_db()
        self.assertEqual(stub.payload_file.name, "")

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "e" * 64, "locator": "cowrie/eee"},
        ]
        mock_download_resp = download_response(b"\xca\xfe")
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        # Metadata fetch plus a real download attempt, not skipped as a duplicate.
        self.assertEqual(mock_client.get.call_count, 2)
        self.assertEqual(HoneypotPayload.objects.count(), 1)
        payload = HoneypotPayload.objects.get()
        self.assertNotEqual(payload.payload_file, "")

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_downloading_a_stub_upgrades_the_same_row(self, mock_http_class, mock_usage):
        """Downloading a known stub must update its row, not raise IntegrityError."""
        stub = HoneypotPayload.objects.create(sha256="f" * 64, md5="", mime_type="")

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "f" * 64, "locator": "cowrie/fff", "md5": "1" * 32, "mime_type": "application/x-elf"},
        ]
        mock_download_resp = download_response(b"\xfe\xed\xfa\xce")
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        # No IntegrityError, and the existing row was upgraded rather than duplicated.
        self.assertEqual(HoneypotPayload.objects.count(), 1)
        stub.refresh_from_db()
        self.assertEqual(stub.md5, "1" * 32)
        self.assertEqual(stub.mime_type, "application/x-elf")
        self.assertEqual(stub.size, len(b"\xfe\xed\xfa\xce"))
        self.assertNotEqual(stub.payload_file, "")

    @override_settings(
        TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000",
        TPOT_PAYLOAD_SERVER_API_KEY="",
        MAX_QUARANTINE_SIZE_GB=5,
    )
    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob._quarantine_usage_bytes")
    @patch("greedybear.cronjobs.payload_extraction.HttpClient")
    def test_upgrading_a_stub_keeps_fields_missing_from_the_response(self, mock_http_class, mock_usage):
        """A field already on the stub must survive an upgrade where the response omits it."""
        stub = HoneypotPayload.objects.create(sha256="h" * 64, md5="c" * 32)

        mock_client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)

        mock_metadata_resp = Mock()
        mock_metadata_resp.json.return_value = [
            {"sha256": "h" * 64, "locator": "cowrie/hhh"},  # no md5 this time
        ]
        mock_download_resp = download_response(b"\x01\x02\x03")
        mock_client.get.side_effect = [mock_metadata_resp, mock_download_resp]
        mock_usage.return_value = 0

        self.job.run()

        self.assertEqual(HoneypotPayload.objects.count(), 1)
        stub.refresh_from_db()
        # md5 wasn't in the response, so the existing value must be kept, not blanked.
        self.assertEqual(stub.md5, "c" * 32)
        # size/locator are always known from this download, so they still update.
        self.assertEqual(stub.size, len(b"\x01\x02\x03"))
        self.assertEqual(self._locator("h" * 64), "cowrie/hhh")


SENSOR_A = "198.51.100.10"
SENSOR_B = "198.51.100.20"
SERVER_A = "https://tpot-a.example:64445"
SERVER_B = "https://tpot-b.example:64445"
# Benign stand-ins for captured binaries.
ONLY_A = b"captured only by sensor A"
ONLY_B = b"captured only by sensor B"
SHARED = b"captured by both sensors"


def sha256_of(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class FakePayloadServer:
    """
    In-memory tpot-payload-server, answering the GET requests the job sends.

    It lists every file it holds on /recent, serves them on /download and
    rejects requests without its API key, like the real server does.
    """

    def __init__(self, api_key: str, files: dict[str, bytes]):
        self.api_key = api_key
        self.files = files
        # Raised by /recent instead of answering, to simulate an unreachable server.
        self.recent_error = None
        # Returned by /recent instead of the listing, to simulate a malformed response.
        self.recent_body = None
        # Raised by /download instead of serving the file, to simulate download errors.
        self.download_error = None
        self.recent_params = []
        self.downloads = []

    def listing(self) -> list[dict]:
        return [
            {
                "locator": locator,
                "mime_type": "text/plain",
                "md5": hashlib.md5(content).hexdigest(),
                "sha1": hashlib.sha1(content).hexdigest(),
                "sha256": sha256_of(content),
                "mtime": 1719000000.0,
                "size": len(content),
                "source_honeypot": locator.split("/")[0],
            }
            for locator, content in self.files.items()
        ]

    def get(self, path: str, headers: dict, params: dict | None = None) -> Mock:
        if self.api_key and headers.get("X-API-Key") != self.api_key:
            raise requests.HTTPError("403 Client Error: Forbidden")
        response = Mock()
        if path == "/api/v1/payloads/recent":
            self.recent_params.append(params)
            if self.recent_error is not None:
                raise self.recent_error
            response.json.return_value = self.listing() if self.recent_body is None else self.recent_body
            return response
        locator = path.removeprefix("/api/v1/payloads/download/")
        self.downloads.append(locator)
        if self.download_error is not None:
            raise self.download_error
        return download_response(self.files[locator])


class TestMultiSourcePayloadExtraction(CustomTestCase):
    """Tests for fetching payloads from several payload servers, one per T-Pot sensor (issue #1511)."""

    def setUp(self):
        super().setUp()
        self.server_a = FakePayloadServer("key-a", {"cowrie/downloads/only-a": ONLY_A, "cowrie/downloads/shared": SHARED})
        self.server_b = FakePayloadServer("key-b", {"cowrie/downloads/only-b": ONLY_B, "dionaea/binaries/shared": SHARED})
        self.servers = {SERVER_A: self.server_a, SERVER_B: self.server_b}

        http_patcher = patch("greedybear.cronjobs.payload_extraction.HttpClient")
        mock_http_class = http_patcher.start()
        self.addCleanup(http_patcher.stop)
        self.client = MagicMock()
        mock_http_class.return_value.__enter__ = Mock(return_value=self.client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)
        self.client.get.side_effect = self._route

        usage_patcher = patch.object(PayloadExtractionJob, "_quarantine_usage_bytes", return_value=0)
        self.mock_usage = usage_patcher.start()
        self.addCleanup(usage_patcher.stop)

    def _route(self, url, headers=None, params=None, **kwargs):
        parts = urlsplit(url)
        server = self.servers.get(f"{parts.scheme}://{parts.netloc}")
        if server is None:
            raise requests.ConnectionError(f"no route to {url}")
        return server.get(parts.path, headers or {}, params)

    def _config(self, *servers: str) -> list[dict]:
        entries = {
            SERVER_A: {"url": SERVER_A, "api_key": "key-a", "sensor": SENSOR_A},
            SERVER_B: {"url": SERVER_B, "api_key": "key-b", "sensor": SENSOR_B},
        }
        return [entries[server] for server in servers or (SERVER_A, SERVER_B)]

    def _run(self, config: list | None = None, legacy_url: str = "") -> None:
        with override_settings(
            TPOT_PAYLOAD_SERVERS=self._config() if config is None else config,
            TPOT_PAYLOAD_SERVER_URL=legacy_url,
            TPOT_PAYLOAD_SERVER_API_KEY="",
            MAX_QUARANTINE_SIZE_GB=5,
        ):
            PayloadExtractionJob().run()

    def _sensors(self, content: bytes) -> list[str | None]:
        """Addresses of the sensors that observed this content, sorted."""
        return sorted(
            PayloadObservation.objects.filter(payload__sha256=sha256_of(content)).values_list("sensor__address", flat=True),
            key=str,
        )

    def _locator(self, content: bytes, sensor_address: str) -> str:
        return PayloadObservation.objects.get(payload__sha256=sha256_of(content), sensor__address=sensor_address).locator

    def _assert_fleet_extracted(self):
        """Both sensors' payloads are stored once, each with the sensors that reported it."""
        self.assertEqual(HoneypotPayload.objects.count(), 3)
        self.assertEqual(PayloadObservation.objects.count(), 4)
        self.assertEqual(self._sensors(ONLY_A), [SENSOR_A])
        self.assertEqual(self._sensors(ONLY_B), [SENSOR_B])
        self.assertEqual(self._sensors(SHARED), [SENSOR_A, SENSOR_B])
        self.assertTrue(all(payload.payload_file for payload in HoneypotPayload.objects.all()))

    def test_two_sources_both_succeed(self):
        self._run()

        self._assert_fleet_extracted()
        # The shared binary is stored once and downloaded only from the first server.
        self.assertEqual(HoneypotPayload.objects.filter(sha256=sha256_of(SHARED)).count(), 1)
        self.assertCountEqual(self.server_a.downloads, ["cowrie/downloads/only-a", "cowrie/downloads/shared"])
        self.assertEqual(self.server_b.downloads, ["cowrie/downloads/only-b"])
        shared = HoneypotPayload.objects.get(sha256=sha256_of(SHARED))
        self.assertEqual(shared.size, len(SHARED))
        self.assertEqual(shared.md5, hashlib.md5(SHARED).hexdigest())

    def test_unique_payloads_are_attributed_to_their_own_sensor(self):
        self._run()

        only_a = HoneypotPayload.objects.get(sha256=sha256_of(ONLY_A))
        only_b = HoneypotPayload.objects.get(sha256=sha256_of(ONLY_B))
        self.assertEqual([s.address for s in only_a.sensors.all()], [SENSOR_A])
        self.assertEqual([s.address for s in only_b.sensors.all()], [SENSOR_B])

    def test_shared_payload_keeps_each_sensors_locator(self):
        self._run()

        self.assertEqual(self._locator(SHARED, SENSOR_A), "cowrie/downloads/shared")
        self.assertEqual(self._locator(SHARED, SENSOR_B), "dionaea/binaries/shared")

    def test_source_order_does_not_matter(self):
        self._run(self._config(SERVER_B, SERVER_A))

        self._assert_fleet_extracted()
        self.assertEqual(self._locator(SHARED, SENSOR_A), "cowrie/downloads/shared")
        self.assertEqual(self._locator(SHARED, SENSOR_B), "dionaea/binaries/shared")
        # Now the shared binary is downloaded from B, which comes first, and only from it.
        self.assertCountEqual(self.server_b.downloads, ["cowrie/downloads/only-b", "dionaea/binaries/shared"])
        self.assertEqual(self.server_a.downloads, ["cowrie/downloads/only-a"])

    def test_repeated_runs_are_idempotent(self):
        for _ in range(3):
            self._run()

        self._assert_fleet_extracted()
        # Nothing is downloaded again after the first run.
        self.assertEqual(len(self.server_a.downloads) + len(self.server_b.downloads), 3)

    def test_each_source_uses_its_own_api_key(self):
        self._run()

        for call in self.client.get.call_args_list:
            url, headers = call.args[0], call.kwargs["headers"]
            expected_key = "key-a" if urlsplit(url).hostname == urlsplit(SERVER_A).hostname else "key-b"
            self.assertEqual(headers, {"X-API-Key": expected_key})

    def test_wrong_api_key_for_one_source_does_not_affect_the_other(self):
        # B's key was rotated on the server but not in GreedyBear yet.
        self.server_b.api_key = "rotated-key"

        self._run()

        self.assertEqual(self._sensors(ONLY_A), [SENSOR_A])
        self.assertEqual(self._sensors(SHARED), [SENSOR_A])
        self.assertFalse(HoneypotPayload.objects.filter(sha256=sha256_of(ONLY_B)).exists())

        # Once the key matches again, B's payloads come in as usual.
        self.server_b.api_key = "key-b"
        self._run()
        self._assert_fleet_extracted()

    def test_source_b_unavailable_then_recovers(self):
        self.server_b.recent_error = requests.ConnectionError("connection refused")

        self._run()

        self.assertEqual(HoneypotPayload.objects.count(), 2)
        self.assertEqual(self._sensors(ONLY_A), [SENSOR_A])
        self.assertEqual(self._sensors(SHARED), [SENSOR_A])

        self.server_b.recent_error = None
        self._run()

        self._assert_fleet_extracted()
        # The shared binary was already downloaded from A, so B only adds its observation.
        self.assertEqual(self.server_b.downloads, ["cowrie/downloads/only-b"])

    def test_source_a_unavailable_does_not_stop_source_b(self):
        self.server_a.recent_error = requests.Timeout("read timed out")

        self._run()

        self.assertEqual(HoneypotPayload.objects.count(), 2)
        self.assertEqual(self._sensors(ONLY_B), [SENSOR_B])
        self.assertEqual(self._sensors(SHARED), [SENSOR_B])
        self.assertFalse(HoneypotPayload.objects.filter(sha256=sha256_of(ONLY_A)).exists())

    def test_unreachable_host_does_not_stop_the_other_source(self):
        config = [{"url": "https://unreachable.example:64445", "api_key": "key-x", "sensor": "198.51.100.99"}, *self._config(SERVER_B)]

        self._run(config)

        self.assertEqual(self._sensors(ONLY_B), [SENSOR_B])
        self.assertEqual(self._sensors(SHARED), [SENSOR_B])

    def test_malformed_response_from_one_source_does_not_affect_the_other(self):
        self.server_a.recent_body = {"detail": "Internal Server Error"}

        self._run()

        self.assertFalse(HoneypotPayload.objects.filter(sha256=sha256_of(ONLY_A)).exists())
        self.assertEqual(self._sensors(ONLY_B), [SENSOR_B])
        self.assertEqual(self._sensors(SHARED), [SENSOR_B])

    def test_garbage_entries_from_one_source_do_not_affect_the_other(self):
        self.server_a.recent_body = [42, "x", None]

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self._run()

        # The broken server is reported in the error log, the run itself does not fail.
        self.assertIn(f"Payload extraction from {SERVER_A} (sensor {SENSOR_A}) failed", "\n".join(logs.output))
        self.assertFalse(HoneypotPayload.objects.filter(sha256=sha256_of(ONLY_A)).exists())
        self.assertEqual(self._sensors(ONLY_B), [SENSOR_B])
        self.assertEqual(self._sensors(SHARED), [SENSOR_B])

    def test_invalid_json_from_one_source_does_not_affect_the_other(self):
        self.servers[SERVER_A] = Mock(get=Mock(return_value=Mock(json=Mock(side_effect=ValueError("Expecting value")))))

        self._run()

        self.assertEqual(self._sensors(ONLY_B), [SENSOR_B])
        self.assertEqual(self._sensors(SHARED), [SENSOR_B])

    def test_entries_without_sha256_are_skipped(self):
        self.server_b.recent_body = [{"locator": "cowrie/downloads/z"}, *self.server_b.listing()]

        self._run()

        self._assert_fleet_extracted()

    def test_unexpected_error_in_one_source_does_not_stop_the_next(self):
        record_observations = PayloadRepository.record_observations

        def fail_for_sensor_b(repo, observations):
            if any(observation.sensor.address == SENSOR_B for observation in observations):
                raise RuntimeError("unexpected failure")
            return record_observations(repo, observations)

        with (
            patch.object(PayloadRepository, "record_observations", autospec=True, side_effect=fail_for_sensor_b),
            self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs,
        ):
            # B comes first and fails, A must still be processed.
            self._run(self._config(SERVER_B, SERVER_A))

        self.assertEqual(self._sensors(ONLY_A), [SENSOR_A])
        self.assertEqual(self._sensors(SHARED), [SENSOR_A])
        output = "\n".join(logs.output)
        self.assertIn(f"Payload extraction from {SERVER_B} (sensor {SENSOR_B}) failed for", output)
        self.assertIn("skipping it", output)

    def _assert_all_failed_logged(self, logs, count: int):
        self.assertIn(f"Payload extraction failed for all {count} payload server(s).", "\n".join(logs.output))

    def test_every_source_failing_is_logged(self):
        self.server_a.recent_body = [42]
        self.server_b.recent_body = [None]

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self._run()

        self._assert_all_failed_logged(logs, 2)
        self.assertEqual(HoneypotPayload.objects.count(), 0)

    def test_legacy_source_failing_is_logged(self):
        self.server_a.recent_body = [42]

        with (
            override_settings(TPOT_PAYLOAD_SERVERS=[], TPOT_PAYLOAD_SERVER_URL=SERVER_A, TPOT_PAYLOAD_SERVER_API_KEY="key-a", MAX_QUARANTINE_SIZE_GB=5),
            self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs,
        ):
            PayloadExtractionJob().run()

        self._assert_all_failed_logged(logs, 1)

    def test_every_source_unreachable_is_logged(self):
        self.server_a.recent_error = requests.ConnectionError("connection refused")
        self.server_b.recent_error = requests.Timeout("read timed out")

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self._run()

        self._assert_all_failed_logged(logs, 2)
        self.assertEqual(HoneypotPayload.objects.count(), 0)

    def test_every_source_rejecting_the_api_key_is_logged(self):
        self.server_a.api_key = "rotated-key-a"
        self.server_b.api_key = "rotated-key-b"

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self._run()

        self._assert_all_failed_logged(logs, 2)

    def test_every_source_failing_does_not_fail_the_job(self):
        # extract_all runs the job through execute(), which re-raises any error and
        # would make Django Q retry the whole extraction.
        self.server_a.recent_error = requests.ConnectionError("connection refused")
        self.server_b.recent_error = requests.Timeout("read timed out")

        with override_settings(TPOT_PAYLOAD_SERVERS=self._config(), TPOT_PAYLOAD_SERVER_URL="", MAX_QUARANTINE_SIZE_GB=5):
            job = PayloadExtractionJob()
            job.execute()

        self.assertTrue(job.success)

    def test_sources_without_new_payloads_are_not_a_failure(self):
        # An empty listing means nothing new was captured, which is not a failure.
        self.server_a.files = {}
        self.server_b.files = {}

        with self.assertNoLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR"):
            self._run()

        self.assertEqual(HoneypotPayload.objects.count(), 0)

    def test_one_unreachable_source_and_one_without_new_payloads_are_not_all_failed(self):
        self.server_a.recent_error = requests.ConnectionError("connection refused")
        self.server_b.files = {}

        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="ERROR") as logs:
            self._run()

        output = "\n".join(logs.output)
        self.assertIn(f"Payload extraction from {SERVER_A} (sensor {SENSOR_A}) failed", output)
        self.assertNotIn("failed for all", output)

    def test_hash_case_differs_between_sources(self):
        self.server_a.recent_body = [{**entry, "sha256": entry["sha256"].upper()} for entry in self.server_a.listing()]

        self._run()

        self._assert_fleet_extracted()
        self.assertEqual(HoneypotPayload.objects.filter(sha256=sha256_of(SHARED)).count(), 1)
        self.assertEqual(self.server_b.downloads, ["cowrie/downloads/only-b"])

    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_quota_reached_records_every_sensors_observation(self, mock_datetime):
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 5)
        self.mock_usage.return_value = 10 * 1024**3

        self._run()

        self.assertEqual(HoneypotPayload.objects.count(), 3)
        self.assertFalse(any(payload.payload_file for payload in HoneypotPayload.objects.all()))
        self.assertEqual(self.server_a.downloads + self.server_b.downloads, [])
        self.assertEqual(self._sensors(SHARED), [SENSOR_A, SENSOR_B])
        self.assertEqual(self._locator(SHARED, SENSOR_B), "dionaea/binaries/shared")

        # Once there is space again, every metadata-only row is upgraded in place
        # when the files show up again. The interval of the first run is done,
        # so this happens in the next one (the fake servers list every file in
        # every interval).
        self.mock_usage.return_value = 0
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 15)
        self._run()

        self._assert_fleet_extracted()
        self.assertEqual(len(self.server_a.downloads) + len(self.server_b.downloads), 3)

    def test_hash_only_stub_is_upgraded_and_observed(self):
        stub, _ = PayloadRepository().get_or_create_stub(sha256_of(SHARED))
        stub.iocs.add(self.ioc)

        self._run()

        self._assert_fleet_extracted()
        shared = HoneypotPayload.objects.get(sha256=sha256_of(SHARED))
        self.assertEqual(shared.pk, stub.pk)
        self.assertIn(self.ioc, shared.iocs.all())

    def test_shared_payload_is_linked_to_cowrie_session_and_ioc(self):
        CowrieFileTransfer.objects.create(session=self.cowrie_session, shasum=sha256_of(SHARED), url="", outfile="", timestamp=timezone.now())

        self._run()

        shared = HoneypotPayload.objects.get(sha256=sha256_of(SHARED))
        self.assertEqual(list(shared.cowrie_sessions.all()), [self.cowrie_session])
        self.assertEqual(list(shared.iocs.all()), [self.cowrie_session.source])
        self.assertEqual(HoneypotPayload.objects.get(sha256=sha256_of(ONLY_A)).cowrie_sessions.count(), 0)

    @override_settings(EXTRACTION_INTERVAL=10)
    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_all_sources_are_queried_for_the_same_window(self, mock_datetime):
        # Should the clock be read again for the second server, it would already
        # be in the next interval and ask for a different window.
        mock_datetime.now.side_effect = [datetime(2026, 1, 1, 8, 9, 59), datetime(2026, 1, 1, 8, 10, 1)]

        self._run()

        expected = {"start_ts": datetime(2026, 1, 1, 7, 50).timestamp(), "end_ts": datetime(2026, 1, 1, 8, 0).timestamp()}
        self.assertEqual(self.server_a.recent_params, [expected])
        self.assertEqual(self.server_b.recent_params, [expected])

    def _payload_runs(self, server: str) -> list[ExtractionRun]:
        return list(ExtractionRun.objects.filter(job_name=ExtractionJobName.PAYLOAD_EXTRACTION, source=server).order_by("id"))

    def _watermark(self, server: str) -> datetime | None:
        return ExtractionRunRepository().get_watermark(ExtractionJobName.PAYLOAD_EXTRACTION, server)

    @staticmethod
    def _windows(params: list[dict]) -> list[tuple[datetime, datetime]]:
        return [(datetime.fromtimestamp(p["start_ts"]), datetime.fromtimestamp(p["end_ts"])) for p in params]

    @override_settings(EXTRACTION_INTERVAL=10)
    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_every_source_keeps_its_own_watermark(self, mock_datetime):
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 5)
        self.server_b.recent_error = requests.ConnectionError("connection refused")

        self._run()

        # A moved on, B stayed where it was, so the next run fetches B's interval again.
        self.assertEqual(self._watermark(SERVER_A), datetime(2026, 1, 1, 8, 0))
        self.assertEqual(self._watermark(SERVER_B), datetime(2026, 1, 1, 7, 50))
        self.assertEqual(self._payload_runs(SERVER_A)[-1].status, ExtractionRunStatus.SUCCESS)
        run_b = self._payload_runs(SERVER_B)[-1]
        self.assertEqual(run_b.status, ExtractionRunStatus.FAILED_RETRYABLE)
        self.assertIn("connection refused", run_b.last_error)

    @override_settings(EXTRACTION_INTERVAL=10)
    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_unreachable_source_catches_up_after_it_recovers(self, mock_datetime):
        self.server_b.recent_error = requests.ConnectionError("connection refused")
        for now in (datetime(2026, 1, 1, 8, 5), datetime(2026, 1, 1, 8, 15)):
            mock_datetime.now.return_value = now
            self._run()

        self.server_b.recent_error = None
        self.server_a.recent_params.clear()
        self.server_b.recent_params.clear()
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 25)
        self._run()

        # B fetches every interval it missed, A only the new one.
        self.assertEqual(
            self._windows(self.server_b.recent_params),
            [
                (datetime(2026, 1, 1, 7, 50), datetime(2026, 1, 1, 8, 0)),
                (datetime(2026, 1, 1, 8, 0), datetime(2026, 1, 1, 8, 10)),
                (datetime(2026, 1, 1, 8, 10), datetime(2026, 1, 1, 8, 20)),
            ],
        )
        self.assertEqual(self._windows(self.server_a.recent_params), [(datetime(2026, 1, 1, 8, 10), datetime(2026, 1, 1, 8, 20))])
        self.assertEqual(self._watermark(SERVER_B), datetime(2026, 1, 1, 8, 20))
        self._assert_fleet_extracted()

    @override_settings(EXTRACTION_INTERVAL=10)
    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_malformed_response_is_skipped_and_not_fetched_again(self, mock_datetime):
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 5)
        self.server_a.recent_body = {"detail": "Internal Server Error"}

        self._run()

        run_a = self._payload_runs(SERVER_A)[-1]
        self.assertEqual(run_a.status, ExtractionRunStatus.FAILED_PERMANENT)
        self.assertIn("not a list", run_a.last_error)
        self.assertEqual(self._watermark(SERVER_A), datetime(2026, 1, 1, 8, 0))

        self.server_a.recent_body = None
        self.server_a.recent_params.clear()
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 15)
        self._run()

        self.assertEqual(self._windows(self.server_a.recent_params), [(datetime(2026, 1, 1, 8, 0), datetime(2026, 1, 1, 8, 10))])

    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_runs_count_the_payloads_stored_from_each_source(self, mock_datetime):
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 5)

        self._run()

        # The shared binary is stored from A, which comes first, so B only adds its own one.
        self.assertEqual(self._payload_runs(SERVER_A)[-1].ioc_count, 2)
        self.assertEqual(self._payload_runs(SERVER_B)[-1].ioc_count, 1)

    @patch("greedybear.cronjobs.payload_extraction.datetime")
    def test_download_timeout_on_source_a_keeps_observation_and_source_b_upgrades_shared(self, mock_datetime):
        mock_datetime.now.return_value = datetime(2026, 1, 1, 8, 5)
        self.server_a.download_error = requests.Timeout("timed out")

        self._run()

        # Sensor A stopped downloading after the first timeout, but recorded both payloads as metadata-only.
        self.assertEqual(len(self.server_a.downloads), 1)
        self.assertEqual(self._payload_runs(SERVER_A)[-1].ioc_count, 2)
        # Sensor B downloaded both its own payload and the shared payload (upgrading A's stub).
        self.assertEqual(self._payload_runs(SERVER_B)[-1].ioc_count, 2)
        self.assertEqual(HoneypotPayload.objects.count(), 3)
        self.assertFalse(HoneypotPayload.objects.get(sha256=sha256_of(ONLY_A)).payload_file)
        self.assertEqual(self._sensors(ONLY_A), [SENSOR_A])
        self.assertEqual(self._locator(ONLY_A, SENSOR_A), "cowrie/downloads/only-a")
        self.assertTrue(HoneypotPayload.objects.get(sha256=sha256_of(SHARED)).payload_file)
        self.assertEqual(self._sensors(SHARED), [SENSOR_A, SENSOR_B])

    def test_existing_sensor_is_reused(self):
        sensor = Sensor.objects.create(address=SENSOR_A, label="tpot-a")

        self._run()

        self.assertEqual(Sensor.objects.filter(address=SENSOR_A).count(), 1)
        shared = HoneypotPayload.objects.get(sha256=sha256_of(SHARED))
        self.assertIn(sensor, shared.sensors.all())

    def test_payloads_are_never_linked_to_an_event_collector_sensor(self):
        # An Event Collector user registered a sensor with the same address as T-Pot A.
        user_sensor = make_sensor(make_api_source(self.regular_user), address=SENSOR_A, label="user-sensor")

        self._run()

        observation = PayloadObservation.objects.get(payload__sha256=sha256_of(ONLY_A))
        self.assertIsNone(observation.sensor.api_source)
        self.assertNotEqual(observation.sensor.pk, user_sensor.pk)
        self.assertFalse(user_sensor.payload_observations.exists())

    def test_api_key_is_optional(self):
        self.server_a.api_key = ""

        self._run([{"url": SERVER_A, "sensor": SENSOR_A}])

        self.assertEqual(self._sensors(ONLY_A), [SENSOR_A])
        self.assertEqual(self.client.get.call_args_list[0].kwargs["headers"], {})

    def test_new_setting_takes_precedence_over_legacy_setting(self):
        with self.assertLogs("greedybear.cronjobs.base.PayloadExtractionJob", level="WARNING") as logs:
            self._run(legacy_url="https://legacy.example:64445")

        self._assert_fleet_extracted()
        called_hosts = {urlsplit(call.args[0]).hostname for call in self.client.get.call_args_list}
        self.assertNotIn("legacy.example", called_hosts)
        self.assertIn("ignoring TPOT_PAYLOAD_SERVER_URL", "\n".join(logs.output))

    def test_legacy_setting_records_observations_without_sensor(self):
        with override_settings(TPOT_PAYLOAD_SERVERS=[], TPOT_PAYLOAD_SERVER_URL=SERVER_A, TPOT_PAYLOAD_SERVER_API_KEY="key-a", MAX_QUARANTINE_SIZE_GB=5):
            PayloadExtractionJob().run()

        self.assertEqual(HoneypotPayload.objects.count(), 2)
        self.assertEqual(self._sensors(ONLY_A), [None])
        self.assertEqual(self._sensors(SHARED), [None])
        self.assertEqual(HoneypotPayload.objects.get(sha256=sha256_of(SHARED)).sensors.count(), 0)

    def test_api_keys_are_never_logged(self):
        self.server_a.recent_error = requests.ConnectionError("connection refused")
        self.server_b.api_key = "rotated-key"

        with self.assertLogs(level="DEBUG") as logs:
            self._run()

        output = "\n".join(logs.output)
        self.assertIn("tpot-a.example:64445", output)
        self.assertIn("tpot-b.example:64445", output)
        for secret in ("key-a", "key-b"):
            self.assertNotIn(secret, output)

    def test_payload_source_never_shows_its_api_key(self):
        source = PayloadSource(url=SERVER_A, api_key="key-a", sensor=Sensor(address=SENSOR_A))

        self.assertEqual(str(source), f"{SERVER_A} (sensor {SENSOR_A})")
        self.assertNotIn("key-a", repr(source))
        self.assertEqual(str(PayloadSource(url="http://payload-server:8000")), "http://payload-server:8000")


class TestExtractAllPayloadIntegration(CustomTestCase):
    """Test that extract_all calls extract_honeypot_payloads."""

    @patch("greedybear.tasks.extract_honeypot_payloads")
    @patch("greedybear.cronjobs.extract.ExtractionJob")
    def test_extract_all_calls_payload_extraction(self, mock_job, mock_payload_extract):
        """extract_all should always call extract_honeypot_payloads."""
        mock_job.return_value.pipeline.day_completed = False

        from greedybear.tasks import extract_all

        extract_all()

        mock_job.return_value.execute.assert_called_once()
        mock_payload_extract.assert_called_once()

    @patch("greedybear.tasks.train_and_update")
    @patch("greedybear.tasks.extract_honeypot_payloads")
    @patch("greedybear.cronjobs.extract.ExtractionJob")
    def test_extract_all_calls_both_when_day_completed(self, mock_job, mock_payload, mock_train):
        """When the extraction completes a day, extract_all should call both train_and_update and extract_honeypot_payloads."""
        mock_job.return_value.pipeline.day_completed = True

        from greedybear.tasks import extract_all

        extract_all()

        mock_job.return_value.execute.assert_called_once()
        mock_train.assert_called_once()
        mock_payload.assert_called_once()


@override_settings(
    TPOT_PAYLOAD_SERVERS=[],
    TPOT_PAYLOAD_SERVER_URL="http://payload-server:8000/",
    TPOT_PAYLOAD_SERVER_API_KEY="",
    EXTRACTION_INTERVAL=10,
    INITIAL_EXTRACTION_TIMESPAN=60 * 24 * 3,
)
@patch("greedybear.cronjobs.payload_extraction.datetime")
@patch("greedybear.cronjobs.payload_extraction.HttpClient")
class TestPayloadExtractionWatermark(CustomTestCase):
    """Tests for how PayloadExtractionJob tracks the progress of a payload server across runs."""

    NOW = datetime(2026, 1, 1, 8, 12, 37)
    # The run history identifies the server by its URL, without the trailing slash.
    SOURCE = "http://payload-server:8000"

    def setUp(self):
        super().setUp()
        self.mock_client = MagicMock()

    def _run(self, mock_http_class, mock_datetime, responses):
        mock_datetime.now.return_value = self.NOW
        mock_http_class.return_value.__enter__ = Mock(return_value=self.mock_client)
        mock_http_class.return_value.__exit__ = Mock(return_value=False)
        self.mock_client.get.reset_mock()
        self.mock_client.get.side_effect = responses
        PayloadExtractionJob().run()

    def _metadata_response(self, payloads=None):
        response = Mock()
        response.json.return_value = payloads if payloads is not None else []
        return response

    def _requested_windows(self):
        return [
            (datetime.fromtimestamp(c.kwargs["params"]["start_ts"]), datetime.fromtimestamp(c.kwargs["params"]["end_ts"]))
            for c in self.mock_client.get.call_args_list
            if c.args[0].endswith("/api/v1/payloads/recent")
        ]

    def _set_watermark(self, watermark, source=SOURCE):
        ExtractionRun.objects.create(
            job_name=ExtractionJobName.PAYLOAD_EXTRACTION,
            source=source,
            window_start=watermark,
            window_end=watermark,
            status=ExtractionRunStatus.SUCCESS,
        )

    def _watermark(self):
        return ExtractionRunRepository().get_watermark(ExtractionJobName.PAYLOAD_EXTRACTION, self.SOURCE)

    def _last_run(self):
        return ExtractionRun.objects.filter(job_name=ExtractionJobName.PAYLOAD_EXTRACTION).latest("id")

    def test_first_run_fetches_last_interval(self, mock_http_class, mock_datetime):
        """Without a previous run, only the last completed interval is fetched, as before."""
        self._run(mock_http_class, mock_datetime, [self._metadata_response()])

        self.assertEqual(self._requested_windows(), [(datetime(2026, 1, 1, 8, 0), datetime(2026, 1, 1, 8, 10))])
        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 8, 10))
        self.assertEqual(self._last_run().source, self.SOURCE)

    def test_catches_up_from_watermark_one_interval_at_a_time(self, mock_http_class, mock_datetime):
        self._set_watermark(datetime(2026, 1, 1, 7, 40))

        self._run(mock_http_class, mock_datetime, [self._metadata_response()] * 3)

        self.assertEqual(
            self._requested_windows(),
            [
                (datetime(2026, 1, 1, 7, 40), datetime(2026, 1, 1, 7, 50)),
                (datetime(2026, 1, 1, 7, 50), datetime(2026, 1, 1, 8, 0)),
                (datetime(2026, 1, 1, 8, 0), datetime(2026, 1, 1, 8, 10)),
            ],
        )
        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 8, 10))
        self.assertEqual(self._last_run().status, ExtractionRunStatus.SUCCESS)

    def test_catch_up_is_capped(self, mock_http_class, mock_datetime):
        self._set_watermark(datetime(2025, 11, 1, 0, 0))

        self._run(mock_http_class, mock_datetime, [self._metadata_response()] * (6 * 24 * 3))

        self.assertEqual(self._requested_windows()[0][0], datetime(2025, 12, 29, 8, 10))
        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 8, 10))

    def test_server_outage_keeps_processed_intervals_and_retries_the_rest(self, mock_http_class, mock_datetime):
        self._set_watermark(datetime(2026, 1, 1, 7, 40))

        self._run(mock_http_class, mock_datetime, [self._metadata_response(), requests.ConnectionError("connection refused")])

        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 7, 50))
        self.assertEqual(self._last_run().status, ExtractionRunStatus.FAILED_RETRYABLE)

        self._run(mock_http_class, mock_datetime, [self._metadata_response()] * 2)

        self.assertEqual(
            self._requested_windows(),
            [
                (datetime(2026, 1, 1, 7, 50), datetime(2026, 1, 1, 8, 0)),
                (datetime(2026, 1, 1, 8, 0), datetime(2026, 1, 1, 8, 10)),
            ],
        )
        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 8, 10))

    def test_http_error_is_retried(self, mock_http_class, mock_datetime):
        """An error status from the server (raised by HttpClient), like a rejected API key, is retried like an outage."""
        self._run(mock_http_class, mock_datetime, [requests.HTTPError("403 Client Error: Forbidden")])

        self.assertEqual(self._last_run().status, ExtractionRunStatus.FAILED_RETRYABLE)
        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 8, 0))

    def test_response_that_is_not_a_list_is_skipped(self, mock_http_class, mock_datetime):
        self._set_watermark(datetime(2026, 1, 1, 7, 50))

        self._run(mock_http_class, mock_datetime, [self._metadata_response({"error": "unexpected"}), self._metadata_response()])

        self.assertEqual(self._watermark(), datetime(2026, 1, 1, 8, 10))
        run = self._last_run()
        self.assertEqual(run.status, ExtractionRunStatus.FAILED_PERMANENT)
        self.assertIn("not a list", run.last_error)

    def test_up_to_date_watermark_does_nothing(self, mock_http_class, mock_datetime):
        self._set_watermark(datetime(2026, 1, 1, 8, 10))

        self._run(mock_http_class, mock_datetime, [])

        self.mock_client.get.assert_not_called()
        self.assertEqual(ExtractionRun.objects.count(), 1)

    def test_watermark_of_another_server_is_not_used(self, mock_http_class, mock_datetime):
        self._set_watermark(datetime(2026, 1, 1, 8, 10), source="https://tpot-b:64445")

        self._run(mock_http_class, mock_datetime, [self._metadata_response()])

        self.assertEqual(self._requested_windows(), [(datetime(2026, 1, 1, 8, 0), datetime(2026, 1, 1, 8, 10))])


class TestExtractHoneypotPayloadsTask(CustomTestCase):
    """Test the extract_honeypot_payloads task wrapper."""

    @patch("greedybear.cronjobs.payload_extraction.PayloadExtractionJob.execute")
    def test_task_calls_execute(self, mock_execute):
        from greedybear.tasks import extract_honeypot_payloads

        extract_honeypot_payloads()
        mock_execute.assert_called_once()
