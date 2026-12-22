# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
import re
from collections import defaultdict
from datetime import datetime

from greedybear.consts import PAYLOAD_REQUEST, SCANNER
from greedybear.cronjobs.extraction.hit import Hit, InvalidHitError
from greedybear.cronjobs.extraction.strategies import BaseExtractionStrategy
from greedybear.cronjobs.extraction.utils import (
    iocs_from_hits,
    normalize_credential_field,
)
from greedybear.cronjobs.repositories import (
    CowrieSessionRepository,
    IocRepository,
    PayloadRepository,
    SensorRepository,
)
from greedybear.models import IOC, CommandSequence, CowrieSession
from greedybear.regex import REGEX_URL_PROTOCOL
from greedybear.utils import clamp_to_field, get_ioc_type, hash_command_sequence, parse_url_hostname


def normalize_command(message: str) -> str:
    """
    Normalize command string by removing CMD prefix and null characters.

    Args:
        message: Raw command message string

    Returns:
        Normalized command string, truncated to the width of the column it is
        stored in.
    """
    return clamp_to_field(CommandSequence, "commands", message.removeprefix("CMD: ").replace("\x00", "[NUL]"))


class CowrieExtractionStrategy(BaseExtractionStrategy):
    """
    Extraction strategy for Cowrie SSH/Telnet honeypot.

    Extracts scanner IPs, payload URLs from login attempts and file
    downloads, and session data including credentials and command
    sequences. Links related IOCs (scanners to download URLs), links file
    transfers to any already-downloaded HoneypotPayload, and deduplicates
    command sequences by hash.
    """

    def __init__(
        self,
        honeypot: str,
        ioc_repo: IocRepository,
        sensor_repo: SensorRepository,
        session_repo: CowrieSessionRepository | None = None,
        payload_repo: PayloadRepository | None = None,
    ):
        super().__init__(honeypot, ioc_repo, sensor_repo)
        self.session_repo = session_repo or CowrieSessionRepository()
        self.payload_repo = payload_repo or PayloadRepository()
        self.payloads_in_message = 0
        self.added_url_downloads = 0

    def extract_from_hits(self, hits: list[Hit]) -> None:
        """
        Main extraction entry point. Processes hits and extracts scanners,
        payloads, downloads, and sessions.

        Args:
            hits: List of Elasticsearch hit documents
        """
        self._get_scanners(hits)
        self._extract_possible_payload_in_messages(hits)
        self._get_url_downloads(hits)
        self.flush_threatfox()
        self.log.info(
            f"added {len(self.ioc_records)} scanners, {self.payloads_in_message} payloads found in messages, "
            f"{self.added_url_downloads} download URLs, skipped {self.skipped}"
        )

    def _get_scanners(self, hits: list[Hit]) -> None:
        """Extract scanner IPs and sessions."""
        hits_by_ip = defaultdict(list)
        for hit in hits:
            # stripped, so the key matches the IOC name iocs_from_hits derives
            # from the same field with require_str
            hits_by_ip[hit.require_str("src_ip")].append(hit)

        for ioc in iocs_from_hits(hits):
            with self.skip_on_error(f"IoC {ioc.name}"):
                self.log.info(f"found IP {ioc.name} by honeypot cowrie")
                ioc_record = self.ioc_processor.add_ioc(ioc, attack_type=SCANNER, honeypot_name="Cowrie")
                if ioc_record:
                    self._get_sessions(ioc_record, hits_by_ip.get(ioc.name, []))
                    self.ioc_records.append(ioc_record)
                    # queued last: a rollback inside this block cannot take back a submission
                    self.queue_threatfox(ioc_record, ioc.related_urls)

    def _extract_possible_payload_in_messages(self, hits: list[Hit]) -> None:
        """
        Extract URLs hidden in attack payloads (login messages, file uploads).
        Processes all hits once for efficiency (O(M) instead of O(N*M)).

        Args:
            hits: List of hits to search for payloads
        """
        for hit in hits:
            if hit.get("eventid", "") not in [
                "cowrie.login.failed",
                "cowrie.session.file_upload",
            ]:
                continue

            with self.skip_on_error(f"payload in message from {hit.get('src_ip')}"):
                match_url = re.search(REGEX_URL_PROTOCOL, hit.get("message", ""))
                if not match_url:
                    continue

                # stripped, so _add_fks finds the scanner under the name
                # iocs_from_hits saved it under
                scanner_ip = hit.require_str("src_ip")
                payload_url = match_url.group()
                payload_hostname = parse_url_hostname(payload_url)

                if not payload_hostname:
                    # rejected before the insert, so it still counts as a dropped record
                    self.skipped += 1
                    self.log.warning(f"Failed to parse hostname from URL: {payload_url}")
                    continue

                self.log.info(f"found hidden URL {payload_url} in payload from attacker {scanner_ip}")
                self.log.info(f"extracted hostname {payload_hostname} from {payload_url}")

                hit_time = hit.require_time("@timestamp")
                ioc = IOC(
                    name=payload_hostname,
                    type=get_ioc_type(payload_hostname),
                    first_seen=hit_time,
                    last_seen=hit_time,
                    related_urls=self.related_urls_for(payload_url),
                )
                sensor = hit.get("_sensor")
                if sensor:
                    ioc._sensors_to_add = [sensor]
                self.ioc_processor.add_ioc(ioc, attack_type=PAYLOAD_REQUEST, honeypot_name="Cowrie")
                self._add_fks(scanner_ip, payload_hostname)
                self.payloads_in_message += 1

    def _get_url_downloads(self, hits: list[Hit]) -> None:
        """
        Extract file download attempts and associate scanners with download URLs.

        Args:
            hits: List of hits to search for download events
        """
        for hit in hits:
            if "url" not in hit:
                continue
            if hit.get("eventid", "") != "cowrie.session.file_download":
                continue

            with self.skip_on_error(f"download from {hit.get('src_ip')}"):
                scanner_ip = hit.require_str("src_ip")
                # get_str, not str(hit["url"]): a present but null url would
                # otherwise become the string "None" and look like a real URL
                download_url = hit.get_str("url")
                shasum = hit.get("shasum")
                sha_suffix = f" (SHA256: {shasum})" if shasum else ""
                self.log.info(f"found IP {scanner_ip} downloading from {download_url}{sha_suffix}")

                # Extract and track download URL
                if download_url:
                    hostname = parse_url_hostname(download_url)
                    if not hostname:
                        # rejected before the insert, so it still counts as a dropped record
                        self.skipped += 1
                        self.log.warning(f"Failed to parse hostname from download URL: {download_url}")
                        continue

                    hit_time = hit.require_time("@timestamp")
                    ioc = IOC(
                        name=hostname,
                        type=get_ioc_type(hostname),
                        first_seen=hit_time,
                        last_seen=hit_time,
                        related_urls=self.related_urls_for(download_url),
                    )
                    sensor = hit.get("_sensor")
                    if sensor:
                        ioc._sensors_to_add = [sensor]
                    ioc_record = self.ioc_processor.add_ioc(ioc, attack_type=PAYLOAD_REQUEST, honeypot_name="Cowrie")
                    self._add_fks(scanner_ip, hostname)
                    if ioc_record:
                        self.added_url_downloads += 1
                        # queued last: a rollback inside this block cannot take back a submission
                        self.queue_threatfox(ioc_record, ioc.related_urls)

    def _get_sessions(self, ioc: IOC, hits: list[Hit]) -> None:
        """
        Extract and save session data for a given scanner IOC.

        Args:
            ioc: Scanner IOC object
            hits: List of hits to process
        """
        self.log.info(f"adding cowrie sessions from {ioc.name}")
        hits_per_session = defaultdict(list)

        for hit in hits:
            # grouped outside the per session guard, so a hit that cannot be
            # placed in a session is dropped on its own here. Reading it
            # directly would raise out of the caller's guard instead and roll
            # back the whole IoC, losing every other session for this IP.
            try:
                session_id = hit.require_str("session")
            except InvalidHitError as exc:
                self.skipped += 1
                self.log.debug(f"skipping hit from {ioc.name}: {exc}")
                continue
            hits_per_session[session_id].append(hit)

        for sid, session_hits in hits_per_session.items():
            with self.skip_on_error(f"session {sid} from {ioc.name}"):
                session_record = self.session_repo.get_or_create_session(session_id=sid, source=ioc)

                # a hit with no usable timestamp sorts first rather than raising
                # here, since the event itself may still carry a credential or a
                # file transfer
                for hit in sorted(session_hits, key=lambda hit: hit.get_time("timestamp") or datetime.min):
                    self._process_session_hit(session_record, hit, ioc)

                if session_record.commands is not None:
                    self._deduplicate_command_sequence(session_record)
                    self.session_repo.save_command_sequence(session_record.commands)
                    self.log.info(f"saved new command execute from {ioc.name} with hash {session_record.commands.commands_hash}")

fix/ipv6-classification-and-enrichment
            self.session_repo.save_session(session_record)
 develop

        # Persist the IOC once after all sessions for this source have been processed.
        # Previously this was called inside the loop, causing redundant saves when
        # multiple sessions share the same source IP.
        self.ioc_repo.save(ioc)

        self.log.info(f"{len(hits_per_session)} sessions added")

    def _process_session_hit(self, session_record: CowrieSession, hit: Hit, ioc: IOC) -> None:
        """
        Process a single hit and update the session record.

        Args:
            session_record: CowrieSession instance to update
            hit: Hit to process
            ioc: Associated IOC for logging
        """
        eventid = hit.get_str("eventid")

        match eventid:
            case "cowrie.session.connect":
                session_record.start_time = hit.require_time("timestamp")

            case "cowrie.login.failed" | "cowrie.login.success":
                session_record.login_attempt = True
                username = normalize_credential_field(hit.get("username"))
                password = normalize_credential_field(hit.get("password"))
                # still a login attempt, but nothing to store if both are empty
                if username or password:
                    self.session_repo.add_credential(session_record, username, password)

            case "cowrie.command.input":
                self.log.info(f"found a command execution from {ioc.name}")
                session_record.command_execution = True
                command_time = hit.require_time("timestamp")

                commands = session_record.commands
                if commands is None:
                    commands = CommandSequence()
                    commands.first_seen = command_time
                    session_record.commands = commands
                elif commands.pk is not None:
                    # Session continues from a previous extraction run.
                    # Its stored sequence may be shared with other sessions,
                    # so extend a copy instead of modifying the row.
                    commands = CommandSequence(
                        commands=list(commands.commands),
                        first_seen=commands.first_seen,
                        last_seen=commands.last_seen,
                    )
                    session_record.commands = commands

                command = normalize_command(hit.get_str("message"))
                commands.last_seen = command_time
                commands.commands.append(command)

            case "cowrie.session.closed":
                session_record.duration = hit.get_float("duration")

            case "cowrie.session.file_download" | "cowrie.session.file_upload":
                shasum = hit.get_str("shasum")
                if shasum:
                    url = hit.get_str("url")
                    outfile = hit.get_str("outfile")
                    timestamp = hit.require_time("timestamp")
                    self.log.info(f"found file with shasum {shasum[:8]}... from {ioc.name}")

                    self.session_repo.get_or_create_file_transfer(
                        session=session_record,
                        shasum=shasum,
                        url=url,
                        outfile=outfile,
                        timestamp=timestamp,
                    )

                    if self.payload_repo.link_payload_to_session(session_record, shasum):
                        self.log.info(f"linked existing payload {shasum[:8]}... to session {session_record.session_id:x}")

        session_record.interaction_count += 1

    def _deduplicate_command_sequence(self, session: CowrieSession) -> bool:
        """
        Deduplicate command sequences by hashing and merging with existing sequences.

        Args:
            session: CowrieSession instance containing command sequence data

        Returns:
            True if merged with existing sequence, False if new sequence
        """
        session_commands = session.commands
        if session_commands is None:
            return False

        commands_hash = hash_command_sequence(session_commands.commands)

        cmd_seq = self.session_repo.get_command_sequence_by_hash(commands_hash=commands_hash)
        if cmd_seq is None:
            session_commands.commands_hash = commands_hash
            return False

        cmd_seq.last_seen = max(cmd_seq.last_seen, session_commands.last_seen)
        cmd_seq.first_seen = min(cmd_seq.first_seen, session_commands.first_seen)

        session.commands = cmd_seq
        return True
