# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
from django.contrib.postgres import fields as pg_fields
from django.contrib.postgres.indexes import GistIndex
from django.db import models
from django.db.models.functions import Lower, Now
from netfields import CidrAddressField, NetManager

from greedybear.consts import IP_REPUTATION_TAG_KEY, SHARE_TOKEN_SALT
from greedybear.enums import IpReputation
from greedybear.settings import AUTH_USER_MODEL
from greedybear.storage import QuarantineStorage


class ViewType(models.TextChoices):
    FEEDS_VIEW = "feeds"
    ENRICHMENT_VIEW = "enrichment"
    COMMAND_SEQUENCE_VIEW = "command sequence"
    COWRIE_SESSION_VIEW = "cowrie session"


class IocType(models.TextChoices):
    IP = "ip"
    DOMAIN = "domain"


class SourceType(models.TextChoices):
    TPOT = "tpot", "T-Pot Internal"
    EXTERNAL = "external", "External API"


class EventStatusType(models.TextChoices):
    PENDING = "pending", "Pending"
    PROCESSING = "processing", "Processing"
    COMPLETED = "completed", "Completed"
    FAILED = "failed", "Failed"


class ExtractionJobName(models.TextChoices):
    EXTRACTION = "extraction", "Extraction"
    PAYLOAD_EXTRACTION = "payload_extraction", "Payload extraction"


class ExtractionRunStatus(models.TextChoices):
    RUNNING = "running", "Running"
    SUCCESS = "success", "Success"
    FAILED_RETRYABLE = "failed_retryable", "Failed (retryable)"
    FAILED_PERMANENT = "failed_permanent", "Failed (permanent)"


class APISource(models.Model):
    user = models.OneToOneField(AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="api_source")
    name = models.CharField(max_length=128, unique=True)
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)
    invalid_event_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    last_activity = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.name} {'Active' if self.is_active else 'Locked'}"


class AutonomousSystem(models.Model):
    asn = models.IntegerField(primary_key=True)
    name = models.CharField(max_length=256, blank=True)

    def __str__(self):
        return f"{self.name} ({self.asn})" if self.name else str(self.asn)


class Sensor(models.Model):
    address = models.GenericIPAddressField()
    country = models.CharField(
        max_length=64,
        blank=True,
        default="",
    )
    country_code = models.CharField(
        max_length=2,
        blank=True,
        default="",
    )

    label = models.CharField(
        max_length=128,
        blank=True,
        default="",
        help_text="Optional human-readable label to identify this sensor (e.g. 'home-pi', 'cloud-aws-eu').",
    )
    honeypot_type = models.CharField(max_length=100, blank=True, default="")
    honeypot_software = models.CharField(max_length=100, blank=True, default="")
    honeypot_description = models.TextField(blank=True, default="")
    group_label = models.CharField(max_length=128, blank=True, default="")

    autonomous_system = models.ForeignKey(AutonomousSystem, on_delete=models.SET_NULL, related_name="sensors", null=True, blank=True)

    api_source = models.ForeignKey(APISource, on_delete=models.SET_NULL, related_name="sensors", null=True, blank=True)

    source_type = models.CharField(
        max_length=16,
        choices=SourceType.choices,
        default=SourceType.TPOT,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # this preserves the original tpot-ingestion uniqueness behavior while
    # adding per-user API isolation cleanly.
    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["api_source", "address"],
                condition=models.Q(api_source__isnull=False),
                name="unique_sensor_per_api_source",
            ),
            models.UniqueConstraint(
                fields=["address"],
                condition=models.Q(api_source__isnull=True),
                name="unique_internal_sensor_address",
            ),
        ]

    def __str__(self):
        return f"{self.address} ({self.label})" if self.label else self.address


class Honeypot(models.Model):
    name = models.CharField(max_length=15)
    active = models.BooleanField(default=True)

    class Meta:
        constraints = [models.UniqueConstraint(Lower("name"), name="unique_honeypot_name_ci")]

    def __str__(self):
        return self.name


class FireHolList(models.Model):
    ip_address = CidrAddressField()
    added = models.DateTimeField(db_default=Now())
    source = models.CharField(max_length=64, blank=True, default="")

    objects = NetManager()

    class Meta:
        indexes = [
            models.Index(fields=["ip_address"]),
            GistIndex(
                fields=["ip_address"],
                opclasses=["inet_ops"],
                condition=models.Q(ip_address__prefixlen__lte=31),
                name="firehollist_cidr_gist",
            ),
        ]
        constraints = [
            models.UniqueConstraint(fields=["ip_address", "source"], name="unique_firehollist_identity"),
        ]

    def __str__(self):
        return f"{self.ip_address} ({self.source or 'unknown'})"


class IOC(models.Model):
    name = models.CharField(max_length=256, unique=True)
    type = models.CharField(max_length=32, choices=IocType.choices)
    first_seen = models.DateTimeField(db_default=Now())
    last_seen = models.DateTimeField(db_default=Now())
    days_seen = pg_fields.ArrayField(models.DateField(), blank=True, default=list)
    number_of_days_seen = models.IntegerField(default=1)
    attack_count = models.IntegerField(default=1)
    interaction_count = models.IntegerField(default=1)
    attacker_country = models.CharField(
        max_length=64,
        blank=True,
        default="",
    )
    attacker_country_code = models.CharField(
        max_length=2,
        blank=True,
        default="",
    )
    autonomous_system = models.ForeignKey(
        AutonomousSystem,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="iocs",
    )
    # FEEDS - list of honeypots from general list, from which the IOC was detected
    honeypots = models.ManyToManyField(Honeypot, blank=True)
    # SENSORS - list of T-Pot sensors that detected this IOC
    sensors = models.ManyToManyField(Sensor, blank=True)
    scanner = models.BooleanField(default=False)
    payload_request = models.BooleanField(default=False)
    related_ioc = models.ManyToManyField("self", blank=True, symmetrical=True)
    related_urls = pg_fields.ArrayField(models.CharField(max_length=900, blank=True), blank=True, default=list)
    http_attack_types = pg_fields.ArrayField(models.CharField(max_length=64, blank=True), blank=True, default=list)
    high_credential_reuse = models.BooleanField(default=False)
    destination_ports = pg_fields.ArrayField(models.IntegerField(), default=list)
    protocols = pg_fields.ArrayField(models.CharField(max_length=50), default=list)
    cves = pg_fields.ArrayField(models.CharField(max_length=50), default=list)
    login_attempts = models.IntegerField(default=0)
    # SCORES
    recurrence_probability = models.FloatField(null=True, default=0)
    expected_interactions = models.FloatField(null=True, default=0)
    # helper attributes, not DB fields
    _sensors_to_add: list[Sensor]
    _reputation_tags_to_add: dict[str, str]
    _seen_honeypots: list[str]

    class Meta:
        indexes = [
            models.Index(fields=["last_seen"]),
            models.Index(fields=["attacker_country_code"]),
        ]

    def __str__(self):
        return self.name


class CommandSequence(models.Model):
    first_seen = models.DateTimeField(db_default=Now())
    last_seen = models.DateTimeField(db_default=Now())
    commands = pg_fields.ArrayField(
        models.CharField(max_length=1024, blank=True),
        default=list,
    )
    commands_hash = models.CharField(max_length=64, unique=True, blank=True, null=True)
    cluster = models.IntegerField(blank=True, null=True)

    def __str__(self):
        cmd_string = "; ".join(self.commands)
        return cmd_string[:29] + "..." if len(cmd_string) > 32 else cmd_string


class Credential(models.Model):
    username = models.CharField(max_length=256, blank=True)
    password = models.CharField(max_length=256, blank=True)
    protocol = models.CharField(max_length=50, blank=True, default="")
    sources = models.ManyToManyField(
        "IOC",
        blank=True,
        related_name="credentials",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["username", "password", "protocol"],
                name="unique_credential",
            )
        ]
        indexes = [
            models.Index(fields=["username"]),
            models.Index(fields=["password"]),
        ]

    def __str__(self):
        protocol_part = f" | {self.protocol}" if self.protocol else ""
        return f"{self.username} | {self.password}{protocol_part}"


class CowrieSession(models.Model):
    session_id = models.BigIntegerField(primary_key=True)
    start_time = models.DateTimeField(blank=True, null=True)
    duration = models.FloatField(blank=True, null=True)
    login_attempt = models.BooleanField(default=False)
    credentials = models.ManyToManyField(Credential, blank=True)
    command_execution = models.BooleanField(default=False)
    interaction_count = models.IntegerField(default=0)
    source = models.ForeignKey(IOC, on_delete=models.CASCADE)
    commands = models.ForeignKey(CommandSequence, on_delete=models.SET_NULL, blank=True, null=True)

    class Meta:
        indexes = [
            models.Index(fields=["source"]),
        ]

    def __str__(self):
        if self.session_id is None:
            return "New Session (unsaved)"
        return f"Session {self.session_id:x} from {self.source.name}"


class CowrieFileTransfer(models.Model):
    session = models.ForeignKey(CowrieSession, on_delete=models.CASCADE, related_name="file_transfers")
    shasum = models.CharField(max_length=64)
    url = models.CharField(max_length=900, blank=True)
    outfile = models.CharField(max_length=256, blank=True)
    timestamp = models.DateTimeField(blank=False)

    class Meta:
        indexes = [
            models.Index(fields=["shasum"]),
        ]
        constraints = [models.UniqueConstraint(fields=["shasum", "session"], name="unique_download_per_session")]

    def __str__(self):
        return f"{self.shasum[:8]} from session {self.session_id}"  # ty: ignore[unresolved-attribute]


class Statistics(models.Model):
    source = models.CharField(max_length=64)
    view = models.CharField(
        max_length=32,
        choices=ViewType.choices,
        default=ViewType.FEEDS_VIEW.value,
    )
    request_date = models.DateTimeField(db_default=Now())

    def __str__(self):
        return f"{self.source} - {self.view} ({self.request_date.strftime('%Y-%m-%d %H:%M')})"


class MassScanner(models.Model):
    ip_address = models.GenericIPAddressField()
    added = models.DateTimeField(db_default=Now())
    reason = models.CharField(max_length=64, blank=True, default="")

    class Meta:
        indexes = [
            models.Index(fields=["ip_address"]),
        ]

    def __str__(self):
        return f"{self.ip_address}{f' ({self.reason})' if self.reason else ''}"


class TorExitNode(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    added = models.DateTimeField(db_default=Now())
    reason = models.CharField(max_length=64, blank=True, default=IpReputation.TOR_EXIT_NODE)

    class Meta:
        indexes = [
            models.Index(fields=["ip_address"]),
        ]

    def __str__(self):
        return f"{self.ip_address} ({IpReputation.TOR_EXIT_NODE})"


class WhatsMyIPDomain(models.Model):
    domain = models.CharField(max_length=256)
    added = models.DateTimeField(db_default=Now())

    class Meta:
        indexes = [
            models.Index(fields=["domain"]),
        ]

    def __str__(self):
        return self.domain


class Tag(models.Model):
    """Tags for IOCs from enrichment sources like ThreatFox and AbuseIPDB."""

    ioc = models.ForeignKey(IOC, on_delete=models.CASCADE, related_name="tags")
    key = models.CharField(max_length=128, db_index=True)
    value = models.CharField(max_length=256)
    source = models.CharField(max_length=64)  # e.g., "threatfox", "abuseipdb"
    added = models.DateTimeField(db_default=Now())

    class Meta:
        indexes = [
            models.Index(fields=["source", "ioc"]),
        ]
        constraints = [
            models.UniqueConstraint(fields=["ioc", "source", "key", "value"], name="unique_tag_identity"),
            # One reputation tag per IOC and source. Partial, so FireHol can keep
            # several "blocklist" tags from one source on the same IOC.
            models.UniqueConstraint(
                fields=["ioc", "source", "key"],
                condition=models.Q(key=IP_REPUTATION_TAG_KEY),
                name="unique_ip_reputation_per_source",
            ),
        ]

    def __str__(self):
        return f"{self.ioc.name} - {self.key}: {self.value} ({self.source})"


class ShareToken(models.Model):
    """
    Tracks shared feed tokens issued via the ``/api/feeds/share`` endpoint.

    The raw token is never persisted; only its SHA-256 hash is stored so that
    a leaked database cannot be used to reconstruct valid tokens.
    A ``revoked`` flag allows tokens to be invalidated without deleting the record,
    making it easy to build an admin view for token management in the future.
    Only the user who created the token can revoke it.
    """

    user = models.ForeignKey(
        "certego_saas_user.User",
        on_delete=models.CASCADE,
        related_name="share_tokens",
    )
    token_hash = models.CharField(
        max_length=64,
        unique=True,
        db_index=True,
        help_text="SHA-256 hex digest of the raw signed token.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    revoked = models.BooleanField(default=False)
    revoked_at = models.DateTimeField(null=True, blank=True)
    reason = models.CharField(max_length=256, blank=True, default="")

    def __str__(self):
        status = "revoked" if self.revoked else "active"
        return f"ShareToken({self.token_hash[:12]}… [{status}])"

    @staticmethod
    def salt_for_user(user_id: int) -> str:
        """Derive a signing salt scoped to the user who creates a share token."""
        return f"{SHARE_TOKEN_SALT}:{user_id}"

    @property
    def signing_salt(self) -> str:
        """Salt this token was signed with, derived from its owner's ID."""
        return self.salt_for_user(self.user_id)  # ty: ignore[unresolved-attribute]


class AttackerActivityBucket(models.Model):
    attacker_ip = models.GenericIPAddressField()
    feed_type = models.CharField(max_length=32)
    bucket_start = models.DateTimeField()
    interaction_count = models.IntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["attacker_ip", "feed_type", "bucket_start"], name="unique_attacker_activity_bucket"),
        ]
        indexes = [
            models.Index(fields=["bucket_start"]),
            models.Index(fields=["feed_type", "bucket_start"]),
            models.Index(fields=["attacker_ip", "bucket_start"]),
        ]

    def __str__(self):
        return f"{self.attacker_ip} [{self.feed_type}] @ {self.bucket_start} ({self.interaction_count})"


class EventStatus(models.Model):
    """Tracks the processing status of a single batch of incoming events."""

    api_source = models.ForeignKey(
        "APISource",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="event_statuses",
    )
    task_id = models.CharField(max_length=255, unique=True)
    status = models.CharField(
        max_length=20,
        choices=EventStatusType.choices,
        default=EventStatusType.PENDING,
    )
    ioc_count = models.PositiveIntegerField(default=0)
    last_error = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    processed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status"]),
            models.Index(fields=["api_source", "status"]),
        ]

    def __str__(self):
        return f"Batch {self.pk} — {self.status} (task: {self.task_id})"


class ExtractionRun(models.Model):
    """
    One run of a windowed extraction job.

    window_end only ever moves past chunks that were fully processed (or failed
    permanently and were skipped), so the latest window_end of a job and source
    is its watermark: the point the next run resumes from. For payload extraction,
    ioc_count holds the number of payloads stored.
    """

    job_name = models.CharField(max_length=32, choices=ExtractionJobName.choices)
    # What the job reads from, for a job with several sources that each keep their
    # own watermark, like the URL of a payload server. Empty for a single source.
    source = models.CharField(max_length=512, blank=True, default="")
    window_start = models.DateTimeField()
    window_end = models.DateTimeField()
    status = models.CharField(
        max_length=20,
        choices=ExtractionRunStatus.choices,
        default=ExtractionRunStatus.RUNNING,
    )
    ioc_count = models.PositiveIntegerField(default=0)
    last_error = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["job_name", "source", "window_end"]),
        ]

    def __str__(self):
        source = f" {self.source}" if self.source else ""
        return f"{self.job_name}{source} {self.window_start} - {self.window_end} ({self.status})"


class RawEvent(models.Model):
    """
    Raw storage for all incoming events from external sensors.

    All fields from the Event Collector API spec are persisted here immediately
    on ingestion. An async Django-Q task does post-processing later and maps
    fields to the existing models (IOC, Credential, CommandSequence, etc.).
    """

    sensor = models.ForeignKey(
        "Sensor",
        on_delete=models.CASCADE,
        related_name="raw_events",
    )
    batch = models.ForeignKey(
        "EventStatus",
        on_delete=models.SET_NULL,
        related_name="raw_events",
        null=True,
        blank=True,
    )

    # required fields
    src_ip = models.GenericIPAddressField()
    event_type = models.CharField(max_length=100)
    timestamp = models.DateTimeField()

    # optional fields
    session_id = models.CharField(max_length=100, blank=True, default="")
    token_id = models.CharField(max_length=100, blank=True, default="")
    src_port = models.IntegerField(null=True, blank=True)
    dest_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=50, blank=True, default="")
    service_name = models.CharField(max_length=100, blank=True, default="")
    username = models.CharField(max_length=255, blank=True, default="")
    password = models.CharField(max_length=255, blank=True, default="")
    related_url = models.URLField(max_length=900, blank=True, default="")
    payload_hash = models.CharField(max_length=64, blank=True, default="")
    command = models.TextField(blank=True, default="")
    cve_id = models.CharField(max_length=50, blank=True, default="")

    # fallback field
    data = models.JSONField(default=dict, blank=True)

    # internal
    created_at = models.DateTimeField(auto_now_add=True)
    processed = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["src_ip"]),
            models.Index(fields=["timestamp"]),
            models.Index(fields=["processed"]),
        ]

    def __str__(self):
        return f"{self.event_type} from {self.src_ip} @ {self.timestamp}"


class HoneypotPayload(models.Model):
    """
    Model for the payload that would be received by the Tpot Payload server to quarantine it in the Quarantine directory.
    """

    payload_file = models.FileField(storage=QuarantineStorage(), blank=True, null=True)
    md5 = models.CharField(max_length=32, blank=True, default="")
    sha1 = models.CharField(max_length=40, blank=True, default="")
    sha256 = models.CharField(max_length=64)
    mime_type = models.CharField(max_length=255, blank=True, default="")
    size = models.PositiveIntegerField(null=True, blank=True)
    source_honeypots = models.ManyToManyField("Honeypot", blank=True)
    sensors = models.ManyToManyField("Sensor", through="PayloadObservation", blank=True, related_name="payloads")
    iocs = models.ManyToManyField("IOC", blank=True, related_name="payloads")
    cowrie_sessions = models.ManyToManyField("CowrieSession", blank=True, related_name="payloads")
    is_uploaded_mb = models.BooleanField(
        default=False,
        db_index=True,
        help_text="True once the payload has been successfully reported to MalwareBazaar (or confirmed as a duplicate there).",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                Lower("sha256"),
                name="unique_honeypotpayload_sha256_lower",
            )
        ]

    def __str__(self):
        return f"Payload {self.sha256}"


class PayloadObservation(models.Model):
    """
    A sighting of a HoneypotPayload on one tpot-payload-server.

    The same binary can be captured by several T-Pot sensors. It is stored once
    as a HoneypotPayload, while each sensor that reported it gets its own
    observation holding where the file lives on that sensor's payload server.
    The sensor is empty for the legacy single-server configuration, which does
    not say which sensor the server belongs to.
    """

    payload = models.ForeignKey(HoneypotPayload, on_delete=models.CASCADE, related_name="observations")
    sensor = models.ForeignKey(Sensor, on_delete=models.CASCADE, related_name="payload_observations", null=True, blank=True)
    locator = models.CharField(
        max_length=1024,
        help_text="Path of the file on the sensor's payload server, used to download it from there.",
    )
    mtime = models.FloatField(blank=True, null=True, help_text="Modification time of the file on the sensor, as a Unix timestamp.")

    class Meta:
        constraints = [
            # An empty sensor counts as a value too, so the legacy server also gets one observation per payload.
            models.UniqueConstraint(fields=["payload", "sensor"], nulls_distinct=False, name="unique_payload_observation_per_sensor"),
        ]

    def __str__(self):
        return f"{self.payload} on {self.sensor or 'unknown sensor'}"


class DashboardConfig(models.Model):
    """
    Stores a single global JSON blob representing the dashboard layout shared
    across all users. Only one row should ever exist (singleton pattern).

    Superusers write it via the PUT /api/dashboard-config/ endpoint.
    Any user, including anonymous visitors, can read it via GET /api/dashboard-config/.
    """

    layout = models.JSONField(
        help_text="Serialised dashboard layout: {widgetConfigs: [...], layouts: {...}}",
    )
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="dashboard_configs",
        help_text="The superuser who last saved this configuration.",
    )

    class Meta:
        verbose_name = "Dashboard Configuration"
        verbose_name_plural = "Dashboard Configurations"

    def __str__(self):
        return f"DashboardConfig (updated {self.updated_at})"
