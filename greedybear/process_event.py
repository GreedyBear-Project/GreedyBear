import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import cast

from django.conf import settings
from django.db import transaction
from django.db.models import CharField, Q
from django.utils import timezone

from greedybear.cache import invalidate_ioc_cache
from greedybear.cronjobs.extraction.hit import Hit, InvalidHitError
from greedybear.cronjobs.extraction.ioc_processor import IocProcessor
from greedybear.cronjobs.extraction.utils import iocs_from_hits
from greedybear.cronjobs.repositories import IocRepository, PayloadRepository, SensorRepository
from greedybear.cronjobs.scoring.scoring_jobs import UpdateScores
from greedybear.models import IOC, CommandSequence, Credential, EventStatus, EventStatusType, Honeypot, RawEvent
from greedybear.utils import fits_field, get_attack_type, hash_command_sequence, is_valid_url

logger = logging.getLogger(__name__)

# Honeypot every external IOC falls back to when its sensor reports no software.
DEFAULT_EXTERNAL_HONEYPOT = "External"

# SensorCreateSerializer caps honeypot_software at this length, but sensors
# registered before that cap could hold more than Honeypot.name accepts, so
# values are truncated rather than failing the batch with a DataError.
HONEYPOT_NAME_MAX_LENGTH = cast("CharField", Honeypot._meta.get_field("name")).max_length


def _normalize_raw_event_to_hit(raw: RawEvent) -> Hit:
    """
    Convert a RawEvent into the Hit format expected by iocs_from_hits.

    Raises:
        InvalidHitError: If the event has no source address.
    """
    hit: dict = {
        "src_ip": raw.src_ip,
        # loaded via a selected_realted
        "_sensor": raw.sensor,
    }

    if raw.timestamp:
        hit["@timestamp"] = raw.timestamp.isoformat()
    if raw.dest_port:
        hit["dest_port"] = raw.dest_port
    if raw.username:
        hit["username"] = raw.username
    if raw.password:
        hit["password"] = raw.password

    if raw.username or raw.password:
        hit["_credential"] = {
            "username": raw.username,
            "password": raw.password,
            "protocol": raw.protocol,
        }

    if raw.related_url and is_valid_url(raw.related_url):
        hit["_related_url"] = raw.related_url
    if raw.command:
        hit["_command"] = raw.command
    if raw.protocol:
        hit["_protocol"] = raw.protocol
    if raw.cve_id:
        hit["_cve_id"] = raw.cve_id
    if raw.payload_hash:
        hit["_payload_hash"] = raw.payload_hash

    return Hit.from_event(hit)


def _process_credentials(saved_ioc: IOC, ip_hits: list[Hit]) -> None:
    """
    Linking all credentials data to ioc
    """
    for hit in ip_hits:
        cred = hit.get("_credential")
        if not cred:
            continue

        # Credential has a unique constraint on (username, password, protocol).
        # get_or_create is atomic and race-condition safe , no duplicate rows
        #  even if two batches submit the same credential simultaneously.
        credential, _ = Credential.objects.get_or_create(
            username=cred["username"],
            password=cred["password"],
            protocol=cred["protocol"],
        )

        # Credential.sources is M2M to IOC. One credential can appear across
        # many attacker IPs; one IOC can have many credentials. add() is
        # idempotent,calling it twice doesn't create duplicate M2M rows.
        credential.sources.add(saved_ioc)
        logger.debug(f"linked credential '{credential}' → IOC {saved_ioc.name}")


def _process_related_urls(saved_ioc: IOC, ip_hits: list[Hit]) -> None:
    """
    Extracts, filters, and appends unique related URLs from raw hits to an IOC instance.

    Validates that URLs have non-empty paths, deduplicates against existing records
    to maintain idempotency, and persists changes back to the database.
    """
    new_urls = set()
    for hit in ip_hits:
        url = hit.get("_related_url")
        if not url or not is_valid_url(url):
            continue
        # an over long URL is truncated rather than rejected by the column, so drop it here
        if not fits_field(IOC, "related_urls", url):
            logger.warning(f"dropping over long related URL for IOC {saved_ioc.name}: {len(url)} characters")
            continue
        new_urls.add(url)
    if not new_urls:
        return
    # IOC.related_urls is a db ArrayField. We deduplicate against
    # existing values so re-processing the same batch is safe/idempotent.
    # using sets makes this O(n) instead of O(n²).
    existing = set(saved_ioc.related_urls or [])
    to_add = new_urls - existing
    if to_add:
        saved_ioc.related_urls = sorted(existing | to_add)
        saved_ioc.save(update_fields=["related_urls"])
        logger.debug(f"added {len(to_add)} related_url(s) → IOC {saved_ioc.name}")


def _process_commands(ip_hits: list[Hit]) -> None:
    """
    Deduplicates and registers order-preserving sequences of executed commands from raw hits.

    Generates a unique SHA-256 hash representing the complete sequence to handle
    idempotent generation of CommandSequence records.
    """
    # commands have semantic meaning in order ("cd /tmp; wget ...").
    # A set would lose that. We deduplicate repeated identical lines
    # while keeping the first occurrence in sequence.
    seen: set[str] = set()
    unique_commands: list[str] = []
    observed_times: list[datetime] = []
    for hit in ip_hits:
        cmd = hit.get("_command")
        if not cmd:
            continue

        cmd = cmd.strip()

        if cmd:
            observed_at = hit.get_time("@timestamp")
            if observed_at is not None:
                observed_times.append(observed_at)

        if cmd and cmd not in seen:
            seen.add(cmd)
            unique_commands.append(cmd)

    if not unique_commands:
        return

    first_seen_at = min(observed_times) if observed_times else timezone.now()
    last_seen_at = max(observed_times) if observed_times else first_seen_at

    # CommandSequence.commands_hash is a unique constraint. The hash
    # is the deduplication key, same commands = same hash = same row.
    commands_hash = hash_command_sequence(unique_commands)
    cmd_seq, created = CommandSequence.objects.get_or_create(
        commands_hash=commands_hash,
        defaults={
            "commands": unique_commands,
            "first_seen": first_seen_at,
            "last_seen": last_seen_at,
        },
    )
    if not created:
        CommandSequence.objects.filter(
            pk=cmd_seq.pk,
            last_seen__lt=last_seen_at,
        ).update(last_seen=last_seen_at)
    # the link goes through CowrieSession, which needs a valid hex
    # session_id. RawEvent.session_id is free text (may be empty or
    # non-hex). our discussion https://github.com/GreedyBear-Project/GreedyBear/discussions/1348
    # marked session_id → None for now. The ClusterCommandSequences cronjob picks up all sequences in DB
    # automatically,  no action needed from us.
    if created:
        logger.debug(f"created CommandSequence hash={commands_hash[:12]}…")


def _process_array_field(saved_ioc: IOC, ip_hits: list[Hit], hit_key: str, field_name: str) -> None:
    """
    Aggregates unique string values from raw hits into an IOC ArrayField.

    Args:
        saved_ioc: the IOC instance to update.
        ip_hits: normalized hit dicts for this IOC's events.
        hit_key: key in each hit dict holding the raw value, e.g. "_protocol".
        field_name: name of the ArrayField on IOC to update, e.g. "protocols".
    """
    new_values = {hit[hit_key] for hit in ip_hits if hit.get(hit_key)}
    if not new_values:
        return

    existing = set(getattr(saved_ioc, field_name) or [])
    to_add = new_values - existing
    if not to_add:
        return

    setattr(saved_ioc, field_name, sorted(existing | to_add))
    saved_ioc.save(update_fields=[field_name])
    logger.debug(f"added {len(to_add)} {field_name[:-1]}(s) → IOC {saved_ioc.name}")


def _process_payload_hashes(payload_repo: PayloadRepository, saved_ioc: IOC, ip_hits: list[Hit]) -> None:
    """
    Links observed payload hashes to HoneypotPayload rows.

    A hash observed here may later be enriched with an actual file by
    PayloadExtractionJob. We only create a hash-only stub row if one doesn't
    already exist. New stubs are linked to already-recorded Cowrie sessions
    and their attacker IOCs.
    """
    hashes = {hit["_payload_hash"].lower() for hit in ip_hits if hit.get("_payload_hash")}
    if not hashes:
        return
    for sha256_hash in hashes:
        payload, created = payload_repo.get_or_create_stub(sha256_hash)
        payload.iocs.add(saved_ioc)
        if created:
            logger.debug(f"created hash-only payload {sha256_hash[:12]}…")
            linked = payload_repo.link_sessions_to_payload(payload)
            if linked:
                logger.debug(f"linked payload {sha256_hash[:12]}… to {linked} cowrie session(s).")
        logger.debug(f"linked payload {sha256_hash[:12]}… → IOC {saved_ioc.name}")


def _sensor_honeypot_names(ip_hits: list[Hit]) -> list[str]:
    """
    Collect the honeypot names advertised by the sensors that reported these hits.

    A single IOC can be seen by several sensors running different honeypots, so all
    distinct names are returned. A sensor that reports no honeypot_software falls
    back to the generic external honeypot, so every IOC ends up attributable.
    """
    names = set()
    for hit in ip_hits:
        software = getattr(hit.get("_sensor"), "honeypot_software", "") or ""
        names.add(software.strip()[:HONEYPOT_NAME_MAX_LENGTH] or DEFAULT_EXTERNAL_HONEYPOT)
    return sorted(names)


def _link_sensor_honeypots(ioc_repo: IocRepository, saved_ioc: IOC, ip_hits: list[Hit]) -> None:
    """
    Associate an externally reported IOC with the honeypots its sensors run.

    Every feed filters on `honeypots__active=True`, so an IOC with no honeypot is
    invisible downstream no matter how it was ingested. External sensors have no
    Honeypot row of their own, so one is created on first sight of a honeypot_software,
    mirroring how the T-Pot extraction path registers honeypots it has not seen.
    """
    for name in _sensor_honeypot_names(ip_hits) or [DEFAULT_EXTERNAL_HONEYPOT]:
        ioc_repo.ensure_honeypot(name)
        ioc_repo.add_honeypot_to_ioc(name, saved_ioc)
        logger.debug(f"linked honeypot '{name}' → IOC {saved_ioc.name}")


def _claim_batch(task_id: str) -> bool:
    """
    Atomically move a batch to PROCESSING, returning False if it can't be claimed.

    A PROCESSING batch older than the Django-Q timeout belongs to a worker that was
    killed mid-run (timeout, OOM, restart). Its transaction was rolled back, so the
    redelivered task takes it over instead of skipping it forever. The same goes for
    a PROCESSING batch without started_at, which no worker has claimed since the field
    was introduced.
    """
    now = datetime.now()
    stale_before = now - timedelta(seconds=settings.Q_CLUSTER["timeout"])
    stale = Q(started_at__lt=stale_before) | Q(started_at__isnull=True)
    claimable = Q(status__in=[EventStatusType.PENDING, EventStatusType.FAILED]) | (Q(status=EventStatusType.PROCESSING) & stale)
    return bool(
        EventStatus.objects.filter(claimable, task_id=task_id).update(
            status=EventStatusType.PROCESSING,
            started_at=now,
            ioc_count=0,
            last_error="",
        )
    )


def process_incoming_event(source_id: int, task_id: str) -> None:
    """
    Asynchronously processes a tracked batch of RawEvents into refined IOCs.

    To minimize message broker serialization overhead and avoid queue bloating,
    this background worker accepts only lookup identifiers (source_id and task_id)
    and fetches fresh records directly from the database.

    Args:
        source_id (int): The primary key ID of the associated APISource.
        task_id (str): The unique hex tracking UUID string of the target EventStatus batch.

    Raises:
        Exceptions are caught internally; failure tracebacks are safely written to
        EventStatus.last_error to preserve background state tracking.
    """
    try:
        batch = EventStatus.objects.get(task_id=task_id)
    except EventStatus.DoesNotExist:
        logger.exception(f"[batch={task_id}] EventStatus not found — aborting")
        return

    if not _claim_batch(task_id):
        logger.warning(f"[task={task_id}] Batch already {batch.status} — skipping to avoid race condition")
        return

    batch.refresh_from_db()
    logger.info(f"[batch={task_id}] Started (source_id={source_id})")

    processed_iocs = []

    try:
        # Preserve chronological command order; pk makes equal timestamps deterministic.
        raw_events = list(RawEvent.objects.filter(batch=batch, processed=False).select_related("sensor").order_by("timestamp", "pk"))

        if not raw_events:
            logger.warning(f"[task_id={task_id}] No unprocessed RawEvents — completing")
            batch.status = EventStatusType.COMPLETED
            batch.processed_at = timezone.now()
            batch.save(update_fields=["status", "ioc_count", "processed_at"])
            return

        logger.debug(f"[task={task_id}] {len(raw_events)} RawEvents fetched")

        # normaizing hit dicts
        hits = []
        for raw in raw_events:
            try:
                hits.append(_normalize_raw_event_to_hit(raw))
            except InvalidHitError as exc:
                # one unusable event costs itself, not the batch
                logger.warning(f"[task={task_id}] skipping event {raw.pk}: {exc}")

        if not hits:
            error_msg = f"All {len(raw_events)} RawEvents invalid after normalization"
            logger.error(f"[task={task_id}] {error_msg}")
            batch.status = EventStatusType.FAILED
            batch.last_error = error_msg
            return

        logger.debug(f"[task={task_id}] {len(hits)} valid hits")

        # sensors may sit in a LAN and be attacked from it, so keep non-global sources
        ioc_objects = iocs_from_hits(hits, allow_non_global=True)

        if not ioc_objects:
            error_msg = "iocs_from_hits returned 0 IOCs, all source IPs may be malformed"
            logger.error(f"[task={task_id}] {error_msg}")
            batch.status = EventStatusType.FAILED
            batch.last_error = error_msg
            return

        logger.debug(f"[task_id={task_id}] {len(ioc_objects)} unique IOCs")

        # grouping hits by src_ip for post-processing lookup
        hits_by_ip: dict[str, list[Hit]] = defaultdict(list)
        for hit in hits:
            hits_by_ip[hit["src_ip"]].append(hit)

        # post processing
        ioc_repo = IocRepository()
        sensor_repo = SensorRepository()
        payload_repo = PayloadRepository()
        processor = IocProcessor(ioc_repo, sensor_repo)

        with transaction.atomic():
            filtered = 0
            for ioc in ioc_objects:
                ip_hits = hits_by_ip.get(ioc.name, [])
                attack_type = get_attack_type(ip_hits)
                saved_ioc = processor.add_ioc(
                    ioc,
                    attack_type,
                    # honeypots are derived from the reporting sensors below
                    honeypot_name=None,
                )

                if saved_ioc is None:
                    logger.debug(f"[task={task_id}] {ioc.name} filtered by processor")
                    filtered += 1
                    continue

                _link_sensor_honeypots(ioc_repo, saved_ioc, ip_hits)
                _process_credentials(saved_ioc, ip_hits)
                _process_related_urls(saved_ioc, ip_hits)
                _process_commands(ip_hits)
                _process_array_field(saved_ioc, ip_hits, hit_key="_protocol", field_name="protocols")
                _process_array_field(saved_ioc, ip_hits, hit_key="_cve_id", field_name="cves")
                _process_payload_hashes(payload_repo, saved_ioc, ip_hits)

                processed_iocs.append(saved_ioc)

            if filtered:
                logger.debug(f"[task={task_id}] {filtered} IOC(s) filtered out")

            logger.debug(f"[task={task_id}] {len(processed_iocs)} IOC persisted")

            # score
            if processed_iocs:
                try:
                    # A failed scoring is not worth losing the batch's IOCs for: the savepoint
                    # only undoes the score updates, and the next full scoring run fixes them.
                    with transaction.atomic():
                        UpdateScores().score_only(processed_iocs)
                    logger.info(f"[task={task_id}] Scoring complete")
                except Exception:
                    logger.exception(f"[task={task_id}] Scoring failed, keeping the batch's IOCs")

            RawEvent.objects.filter(batch=batch, processed=False).update(processed=True)

            batch.status = EventStatusType.COMPLETED
            batch.ioc_count = len(processed_iocs)
            invalidate_ioc_cache()

    except Exception as exc:
        logger.exception(f"[task={task_id}] Failed")
        batch.status = EventStatusType.FAILED
        batch.last_error = str(exc)[:1000]

    finally:
        batch.processed_at = timezone.now()
        batch.save(update_fields=["status", "ioc_count", "last_error", "processed_at"])
        logger.info(f"[task={task_id}] Done — status={batch.status}, iocs={batch.ioc_count}")
