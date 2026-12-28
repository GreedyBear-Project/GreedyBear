# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.

import os
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from tempfile import mkstemp
from typing import BinaryIO

import requests
from django.conf import settings
from django.db import transaction

from greedybear.cronjobs.base import Cronjob
from greedybear.cronjobs.exceptions import PayloadServerError, RecoverableError
from greedybear.cronjobs.http_client import HttpClient
from greedybear.cronjobs.repositories import ExtractionRunRepository, PayloadRepository, SensorRepository
from greedybear.models import ExtractionJobName, ExtractionRunStatus, HoneypotPayload, PayloadObservation, Sensor
from greedybear.utils import get_catch_up_window, split_time_window


class _DownloadStatus(Enum):
    """Outcome of attempting to download and store a single payload."""

    DOWNLOADED = "downloaded"
    SKIPPED = "skipped"
    FAILED = "failed"
    SOURCE_UNREACHABLE = "source_unreachable"
    TOO_LARGE = "too_large"
    STORAGE_ERROR = "storage_error"


@dataclass(frozen=True)
class PayloadSource:
    """
    A tpot-payload-server to fetch payloads from, and the sensor it runs on.

    The sensor is None for the legacy single-server configuration
    (TPOT_PAYLOAD_SERVER_URL), which does not say which sensor the server
    belongs to.
    """

    url: str
    api_key: str = field(default="", repr=False)
    sensor: Sensor | None = None

    def __str__(self) -> str:
        return f"{self.url} (sensor {self.sensor.address})" if self.sensor else self.url

    @property
    def key(self) -> str:
        """Identifies the server in the run history, so that every server keeps its own watermark."""
        return self.url.rstrip("/")


class PayloadExtractionJob(Cronjob):
    """
    Fetch new payloads from one or more tpot-payload-servers, deduplicate them
    by SHA256 hash, and save them to the quarantine directory.

    For every configured payload server, this job:
    1. Queries the payload server's ``/api/v1/payloads/recent`` endpoint for
       metadata of files modified since the last run for this server, one
       extraction interval at a time.
    2. Records an observation for every listed payload, which keeps the
       server's sensor and locator. A binary reported by several sensors is
       stored once but observed by each of them.
    3. Skips the download of any payload whose SHA256 already has a downloaded file.
    4. Checks quarantine disk usage against MAX_QUARANTINE_SIZE_GB before downloading.
    5. Downloads new payload files via ``/api/v1/payloads/download/{locator}``
       and saves them via QuarantineStorage.
    6. Records metadata-only rows for any payload left undownloaded when the
       quota is reached, a payload doesn't fit or a download fails, so it is
       not lost with the extraction window.
    7. Links every payload it records, downloaded or not, to the Cowrie sessions
       and attacker IOCs that already transferred a file with the same SHA256.

    Payload servers are processed independently, and every server keeps its
    own watermark in the run history (ExtractionRun). A server that cannot be
    reached keeps its watermark, so the next run fetches the same interval
    again, while the others move on. An interval that fails for any other
    reason, like a malformed response, is recorded and skipped. Every failure
    is logged as an error, and so is every server failing, but the run never
    fails because of a payload server.
    """

    # Timeout for the metadata listing request (seconds).
    METADATA_TIMEOUT = 30
    # Timeout for individual file download requests (seconds).
    DOWNLOAD_TIMEOUT = 120
    DOWNLOAD_CHUNK_SIZE = 64 * 1024

    def __init__(self, payload_repo: PayloadRepository | None = None, run_repo: ExtractionRunRepository | None = None):
        super().__init__()
        self.payload_repo = payload_repo if payload_repo is not None else PayloadRepository()
        self.run_repo = run_repo if run_repo is not None else ExtractionRunRepository()

    def run(self) -> None:
        sources = self._get_sources()
        if not sources:
            self.log.info("No payload server configured, skipping payload extraction.")
            return

        # Read once, so the window of every server ends at the same interval
        # boundary, even if the run crosses one while working through them.
        now = datetime.now()

        failed = 0
        with HttpClient(default_timeout=self.METADATA_TIMEOUT) as client:
            for source in sources:
                # Every write is committed as it happens, so a failure here never
                # rolls back what was stored from this or any earlier server.
                try:
                    if not self._extract_from_source(client, source, now):
                        failed += 1
                except Exception:
                    self.log.exception(f"Payload extraction from {source} failed, continuing with the remaining payload servers.")
                    failed += 1
        # Payload collection is optional, so even when every server failed this is
        # only logged: raising would fail extract_all, and Django Q would retry the
        # whole extraction over and over while the servers stay down.
        if failed == len(sources):
            self.log.error(f"Payload extraction failed for all {failed} payload server(s).")

    def _get_sources(self) -> list[PayloadSource]:
        """
        Build the list of payload servers to fetch from.

        TPOT_PAYLOAD_SERVERS takes precedence. Without it, the legacy
        TPOT_PAYLOAD_SERVER_URL / TPOT_PAYLOAD_SERVER_API_KEY settings are used
        as a single server without a sensor.

        Returns:
            list[PayloadSource]: The payload servers, empty if none is configured.
        """
        if not settings.TPOT_PAYLOAD_SERVERS:
            if not settings.TPOT_PAYLOAD_SERVER_URL:
                return []
            return [PayloadSource(url=settings.TPOT_PAYLOAD_SERVER_URL, api_key=settings.TPOT_PAYLOAD_SERVER_API_KEY)]

        if settings.TPOT_PAYLOAD_SERVER_URL:
            self.log.warning("TPOT_PAYLOAD_SERVERS is set, ignoring TPOT_PAYLOAD_SERVER_URL.")

        sensor_repo = SensorRepository()
        sources = []
        for server in settings.TPOT_PAYLOAD_SERVERS:
            # The address is checked to be an IP address at startup, so a sensor is always found.
            sensor = sensor_repo.get_or_create_sensor(server["sensor"])
            sources.append(PayloadSource(url=server["url"], api_key=server.get("api_key", ""), sensor=sensor))
        return sources

    def _extraction_window(self, source: PayloadSource, now: datetime) -> tuple[datetime, datetime]:
        """
        Calculate the time window for this run of a payload server.

        The window continues from where the last run for this server stopped, but
        reaches back at most INITIAL_EXTRACTION_TIMESPAN minutes. Without a previous
        run it covers the last extraction interval only, as before runs were recorded.

        Args:
            source: Payload server to fetch from.
            now: Current point in time.

        Returns:
            The start and end of the time window. The window is empty if start >= end.
        """
        watermark = self.run_repo.get_watermark(ExtractionJobName.PAYLOAD_EXTRACTION, source.key)
        max_lookback = settings.INITIAL_EXTRACTION_TIMESPAN if watermark is not None else settings.EXTRACTION_INTERVAL
        return get_catch_up_window(
            reference_time=now,
            watermark=watermark,
            max_lookback_minutes=max_lookback,
            extraction_interval=settings.EXTRACTION_INTERVAL,
        )

    def _extract_from_source(self, client: HttpClient, source: PayloadSource, now: datetime) -> bool:
        """
        Extract the payloads of one payload server, from its watermark up to now.

        The window is processed one extraction interval at a time, and the
        watermark moves past every interval that is done. If the server cannot
        be reached, the run stops there and the next run fetches that interval
        again. An interval that fails for any other reason is recorded and skipped.

        Args:
            client: HttpClient instance.
            source: Payload server to fetch from.
            now: Current point in time.

        Returns:
            bool: True if every interval was extracted, False if the server could
                not be reached or an interval was skipped.
        """
        window_start, window_end = self._extraction_window(source, now)
        if window_start >= window_end:
            self.log.info(f"Nothing to extract from {source}, payloads up to {window_start} were already extracted.")
            return True

        run = self.run_repo.start_run(ExtractionJobName.PAYLOAD_EXTRACTION, window_start, source.key)
        for chunk_start, chunk_end in split_time_window(window_start, window_end, settings.EXTRACTION_INTERVAL):
            try:
                stored = self._extract_window(client, source, (chunk_start, chunk_end))
            except RecoverableError as exc:
                self.log.exception(f"Payload extraction from {source} failed for {chunk_start} - {chunk_end}, the next run will retry it.")
                self.run_repo.finish(run, error=str(exc), retryable=True)
                return False
            except Exception as exc:
                self.log.exception(f"Payload extraction from {source} failed for {chunk_start} - {chunk_end}, skipping it.")
                self.run_repo.skip(run, chunk_end, str(exc))
                continue
            self.run_repo.advance(run, chunk_end, stored)
        self.run_repo.finish(run)
        return run.status == ExtractionRunStatus.SUCCESS

    def _extract_window(self, client: HttpClient, source: PayloadSource, window: tuple[datetime, datetime]) -> int:
        """
        Fetch, record and download the payloads one payload server listed in the window.

        Args:
            client: HttpClient instance.
            source: Payload server to fetch from.
            window: Start and end of the extraction window.

        Returns:
            int: Number of new payloads stored, downloaded or as metadata only.

        Raises:
            PayloadServerError: If the server cannot be reached or rejects the request.
        """
        max_size_bytes = int(settings.MAX_QUARANTINE_SIZE_GB * (1024**3))

        # Step 1: Fetch payload metadata from the server.
        payloads = self._fetch_metadata(client, source, window)
        if not payloads:
            self.log.info(f"No payloads returned from {source}.")
            return 0

        # Step 2: Separate payloads whose file is already stored, possibly
        # downloaded from another server, from new ones by SHA256. A row without
        # a file, like a hash-only stub, counts as new so its file is still downloaded.
        payloads = self._deduplicate(payloads)
        downloaded_payloads = self.payload_repo.get_downloaded_payloads({p["sha256"].lower() for p in payloads})
        new_payloads = [p for p in payloads if p["sha256"].lower() not in downloaded_payloads]

        # Step 3: Already stored payloads are not downloaded again, only
        # recorded as also observed on this server.
        self.payload_repo.record_observations(
            [
                self._observation(downloaded_payloads[p["sha256"].lower()], source, p)
                for p in payloads
                if p["sha256"].lower() in downloaded_payloads and p.get("locator")
            ]
        )

        if not new_payloads:
            self.log.info(f"All payloads from {source} already exist in the database.")
            return 0

        self.log.info(f"Found {len(new_payloads)} new payload(s) to download from {source}.")

        # Step 4: Download and store each new payload.
        downloaded = 0
        skipped_count = 0
        deferred_count = 0
        for index, payload_meta in enumerate(new_payloads):
            # Check disk usage before each download.
            try:
                remaining_bytes = max_size_bytes - self._quarantine_usage_bytes()
            except OSError:
                self.log.exception("Could not read the quarantine directory. Storing remaining payload(s) as metadata only.")
                deferred_count += self._store_metadata_only(new_payloads[index:], source)
                break
            if remaining_bytes <= 0:
                self.log.error(f"Quarantine directory has reached the {settings.MAX_QUARANTINE_SIZE_GB} GB limit. Stopping downloads.")
                # Record what we did not get to. Every payload shows up in exactly
                # one /recent window, so dropping the rest of the batch here would
                # lose these files permanently.
                deferred_count += self._store_metadata_only(new_payloads[index:], source)
                break

            status = self._download_and_store(client, source, payload_meta, remaining_bytes)
            if status is _DownloadStatus.DOWNLOADED:
                downloaded += 1
            elif status is _DownloadStatus.SOURCE_UNREACHABLE:
                self.log.warning(f"Source {source} unreachable during download. Storing remaining payload(s) as metadata only.")
                deferred_count += self._store_metadata_only(new_payloads[index:], source)
                break
            elif status is _DownloadStatus.STORAGE_ERROR:
                self.log.error("Could not write to the quarantine directory. Storing remaining payload(s) as metadata only.")
                deferred_count += self._store_metadata_only(new_payloads[index:], source)
                break
            elif status in (_DownloadStatus.FAILED, _DownloadStatus.TOO_LARGE):
                deferred_count += self._store_metadata_only([payload_meta], source)
            else:
                skipped_count += 1

        self.log.info(
            f"Payload extraction from {source} complete: {downloaded} downloaded, {skipped_count} skipped/failed, "
            f"{deferred_count} stored as metadata only, {len(payloads) - len(new_payloads)} already stored."
        )
        return downloaded + deferred_count

    def _build_auth_headers(self, source: PayloadSource) -> dict:
        """
        Build the authentication headers for a payload server.

        Args:
            source: Payload server the request goes to.

        Returns:
            dict: Headers dict with the API key, or empty dict if not configured.
        """
        if source.api_key:
            return {"X-API-Key": source.api_key}
        return {}

    def _fetch_metadata(self, client: HttpClient, source: PayloadSource, window: tuple[datetime, datetime]) -> list[dict]:
        """
        Fetch the list of recently modified payloads from a tpot-payload-server.

        Queries the ``/api/v1/payloads/recent`` endpoint for the given time window.

        Args:
            client: HttpClient instance.
            source: Payload server to fetch from.
            window: Start and end of the extraction window.

        Returns:
            list[dict]: List of payload metadata dicts, empty if the server has no new payloads.

        Raises:
            PayloadServerError: If the server cannot be reached or rejects the request.
            ValueError: If the response is not JSON.
            TypeError: If the response is not a JSON list.
        """
        window_start, window_end = window
        url = f"{source.url.rstrip('/')}/api/v1/payloads/recent"
        params = {"start_ts": window_start.timestamp(), "end_ts": window_end.timestamp()}
        headers = self._build_auth_headers(source)

        try:
            response = client.get(url, params=params, headers=headers, verify=False)
        except requests.RequestException as exc:
            raise PayloadServerError(f"failed to fetch payload metadata from {source}: {exc}") from exc
        data = response.json()
        if not isinstance(data, list):
            raise TypeError(f"Payload metadata response from {source} is not a list.")
        return data

    def _deduplicate(self, payloads: list[dict]) -> list[dict]:
        """
        Remove duplicates within the response itself.

        Args:
            payloads: List of payload metadata dicts.

        Returns:
            list[dict]: The first payload for each SHA256, without the ones lacking a SHA256.
        """
        # Keep only the first occurrence of each sha256 to avoid IntegrityError.
        # Hashes are compared normalized, so entries differing only in case
        # collapse into one instead of colliding on the constraint.
        seen = set()
        unique = []
        for p in payloads:
            raw_sha = p.get("sha256")
            sha = raw_sha.lower() if raw_sha else None
            if sha and sha not in seen:
                seen.add(sha)
                unique.append(p)
        return unique

    def _quarantine_usage_bytes(self) -> int:
        """
        Return the total size of files in the quarantine directory in bytes.
        """
        quarantine_path = Path(settings.QUARANTINE_DIR)
        if not quarantine_path.is_dir():
            return 0
        total = 0
        for f in quarantine_path.iterdir():
            # Another run may remove its .part file while we are counting.
            with suppress(FileNotFoundError):
                if f.is_file():
                    total += f.stat().st_size
        return total

    def _observation(self, payload_obj: HoneypotPayload, source: PayloadSource, payload_meta: dict) -> PayloadObservation:
        """
        Build the observation of a payload on a payload server, holding the server's sensor and locator.
        """
        return PayloadObservation(payload=payload_obj, sensor=source.sensor, locator=payload_meta["locator"], mtime=payload_meta.get("mtime"))

    def _store_metadata_only(self, payloads: list[dict], source: PayloadSource) -> int:
        """
        Persist metadata-only rows for payloads that were not downloaded.

        Called when the quarantine quota is exhausted mid-batch or when a
        download fails. The row leaves ``payload_file`` empty to mark the
        payload as not yet downloaded, and its observation keeps the locator,
        which is the only handle the file can be fetched with later.

        Each row is linked to the Cowrie sessions and attacker IOCs that already
        transferred the same file, exactly as a downloaded payload would be. The
        hash is what the join runs on, so a row without a file still carries the
        attribution; the file only fills in later.

        Args:
            payloads: List of payload metadata dicts that were not downloaded.
            source: Payload server that listed the payloads.

        Returns:
            int: Number of payloads recorded.
        """
        stored = 0
        for payload_meta in payloads:
            # Lower-cased like in _deduplicate, so every writer agrees on the case.
            sha256 = payload_meta["sha256"].lower()
            locator = payload_meta.get("locator", "")

            if not locator:
                # Without a locator the file can never be fetched, so a row would
                # only shadow the hash without offering a way to recover it.
                self.log.warning(f"Payload {sha256[:12]}… has no locator, skipping.")
                continue

            payload = HoneypotPayload(
                sha256=sha256,
                md5=payload_meta.get("md5", ""),
                sha1=payload_meta.get("sha1", ""),
                mime_type=payload_meta.get("mime_type", ""),
                size=payload_meta.get("size"),
            )
            payload_obj, _ = self.payload_repo.upsert_metadata_only_payload(payload)
            self.payload_repo.record_observations([self._observation(payload_obj, source, payload_meta)])

            linked = self.payload_repo.link_sessions_to_payload(payload_obj)
            if linked:
                self.log.info(f"Linked payload {sha256[:12]}… to {linked} cowrie session(s).")
            stored += 1

        if stored:
            self.log.info(f"Stored metadata for {stored} payload(s) from {source} that were not downloaded.")
        return stored

    def _read_limited(self, response: requests.Response, buffer: BinaryIO, max_bytes: int) -> int | None:
        """Write the response into buffer and return its size, or None if it's bigger than max_bytes."""
        content_length = response.headers.get("Content-Length", "")
        if content_length.isdigit() and int(content_length) > max_bytes:
            return None

        size = 0
        for chunk in response.iter_content(chunk_size=self.DOWNLOAD_CHUNK_SIZE):
            size += len(chunk)
            if size > max_bytes:
                return None
            buffer.write(chunk)
        return size

    def _stream_to_file(self, client: HttpClient, source: PayloadSource, sha256: str, locator: str, file: BinaryIO, max_bytes: int) -> int | _DownloadStatus:
        """Download a payload into file and return its size, or the status if it could not be downloaded."""
        download_url = f"{source.url.rstrip('/')}/api/v1/payloads/download/{locator}"
        headers = self._build_auth_headers(source)
        try:
            response = client.get(download_url, timeout=self.DOWNLOAD_TIMEOUT, headers=headers, verify=False, stream=True)
            try:
                size = self._read_limited(response, file, max_bytes)
            finally:
                response.close()
        except (requests.ConnectionError, requests.Timeout):
            self.log.exception(f"Failed to download payload {sha256[:12]}… from {source}")
            return _DownloadStatus.SOURCE_UNREACHABLE
        except requests.RequestException:
            self.log.exception(f"Failed to download payload {sha256[:12]}… from {source}")
            return _DownloadStatus.FAILED

        if size is None:
            self.log.warning(f"Payload {sha256[:12]}… does not fit in the {max_bytes} bytes left in quarantine, download stopped.")
            return _DownloadStatus.TOO_LARGE
        return size

    def _download_and_store(self, client: HttpClient, source: PayloadSource, payload_meta: dict, max_bytes: int) -> _DownloadStatus:
        """
        Download a single payload file, create its database record (or upgrade
        an existing hash-only stub with the real file), record the payload
        server's observation of it, and link it to any Cowrie sessions that
        already transferred the same file.

        Args:
            client: HttpClient instance.
            source: Payload server to download from.
            payload_meta: Dict with at least 'sha256' and 'locator' keys.
            max_bytes: Space left in the quarantine.

        Returns:
            _DownloadStatus: Outcome of the download attempt.
        """
        # Lower-cased like in _deduplicate, so the stored row and the quarantine
        # filename always use the same case as every other writer.
        sha256 = payload_meta["sha256"].lower()
        locator = payload_meta.get("locator", "")

        if not locator:
            self.log.warning(f"Payload {sha256[:12]}… has no locator, skipping.")
            return _DownloadStatus.SKIPPED

        listed_size = payload_meta.get("size")
        if isinstance(listed_size, int) and listed_size > max_bytes:
            self.log.warning(f"Payload {sha256[:12]}… ({listed_size} bytes) does not fit in the {max_bytes} bytes left in quarantine, not downloading it.")
            return _DownloadStatus.TOO_LARGE

        # The partial file stays inside the quarantine dir, live malware should never sit anywhere else.
        storage = HoneypotPayload._meta.get_field("payload_file").storage  # ty: ignore[unresolved-attribute]
        try:
            Path(storage.location).mkdir(parents=True, exist_ok=True)
            fd, name = mkstemp(dir=storage.location, suffix=".part")
        except OSError:
            self.log.exception(f"Could not create a file in quarantine for payload {sha256[:12]}…")
            return _DownloadStatus.STORAGE_ERROR
        partial_path = Path(name)
        try:
            with os.fdopen(fd, "wb") as partial:
                result = self._stream_to_file(client, source, sha256, locator, partial, max_bytes)
            if isinstance(result, _DownloadStatus):
                return result
            size = result

            filename = f"{sha256}.vir"
            if storage.file_permissions_mode is not None:
                partial_path.chmod(storage.file_permissions_mode)

            # Create the database record, or upgrade an existing hash-only stub with
            # the real file and fresh metadata.
            payload = HoneypotPayload(
                sha256=sha256,
                md5=payload_meta.get("md5", ""),
                sha1=payload_meta.get("sha1", ""),
                mime_type=payload_meta.get("mime_type", ""),
                size=size,
            )
            with transaction.atomic():
                payload_obj, created = self.payload_repo.upsert_downloaded_payload(payload)
                payload_obj.payload_file.name = filename
                payload_obj.save()
                # Renamed last, so a failed save never leaves a file behind and a failed rename rolls the row back.
                partial_path.replace(storage.path(filename))
        except OSError:
            self.log.exception(f"Could not store payload {sha256[:12]}… in quarantine")
            return _DownloadStatus.STORAGE_ERROR
        finally:
            with suppress(OSError):
                partial_path.unlink(missing_ok=True)

        if created:
            self.log.info(f"Stored new payload {sha256[:12]}… ({size} bytes) from {source}.")
        else:
            self.log.info(f"Upgraded hash-only stub {sha256[:12]}… with the file downloaded from {source} ({size} bytes).")

        self.payload_repo.record_observations([self._observation(payload_obj, source, payload_meta)])

        linked = self.payload_repo.link_sessions_to_payload(payload_obj)
        if linked:
            self.log.info(f"Linked payload {sha256[:12]}… to {linked} cowrie session(s).")
        return _DownloadStatus.DOWNLOADED
