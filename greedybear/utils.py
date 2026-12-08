# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
import re
from collections.abc import Iterator, Mapping, Sequence
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, ip_address
from typing import Any
from urllib.parse import urlparse

from django.conf import settings
from django.db.models import Model

from greedybear.consts import DOMAIN, IP, MAX_HOSTNAME_LENGTH, PAYLOAD_REQUEST, SCANNER


def is_ip_address(string: str) -> bool:
    """
    Validate if a string is a valid IP address (IPv4 or IPv6).

    Uses the ipaddress module to perform validation. This function properly
    handles both IPv4 addresses and IPv6 addresses.

    Args:
        string: The string to validate as an IP address

    Returns:
        bool: True if the string is a valid IP address, False otherwise
    """
    try:
        ip_address(string)
    except ValueError:
        return False
    return True


def normalize_ip(ip_str: str) -> str:
    """
    Normalizes an IP address string.
    IPv4 addresses are returned unchanged, IPv4-mapped IPv6 addresses are
    converted back to IPv4 and other IPv6 addresses are returned in
    lower-case compressed format while invalid input is stripped.
    """
    ip_str = ip_str.strip()
    try:
        ip = ip_address(ip_str)
    except ValueError:
        return ip_str

    if ip.version == 6 and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)

    return ip.compressed


def is_non_global_ip(value) -> bool:
    """
    Return True when an IP should be treated as non-global/unroutable.

    Args:
        value: IPv4Address or IPv6Address from ipaddress module.

    Returns:
        bool: True for loopback/private/multicast/link-local/reserved addresses.
    """
    return value.is_loopback or value.is_private or value.is_multicast or value.is_link_local or value.is_reserved


def is_valid_domain(string: str) -> bool:
    """
    Validate if a string is a safe domain name for use in STIX patterns.

    Rejects empty values and values containing characters that could be used
    for STIX pattern injection (quotes, backslashes, newlines).

    Args:
        string: The string to validate as a domain name

    Returns:
        bool: True if the string is a safe domain value, False otherwise
    """
    if not string:
        return False
    return not any(c in string for c in ("'", '"', "\\", "\n", "\r"))


def is_sha256hash(string: str) -> bool:
    """
    Validate if a string is a valid SHA-256 hash.

    A SHA-256 hash is a string of exactly 64 hexadecimal characters
    (0-9, a-f, A-F). This function checks if the input string matches
    this pattern using a regular expression.

    Args:
        string: The string to validate as a SHA-256 hash

    Returns:
        bool: True if the string is a valid SHA-256 hash, False otherwise
    """
    return bool(re.fullmatch(r"^[A-Fa-f0-9]{64}$", string))


def normalize_sha256(value: object) -> str:
    """Return a lowercase SHA256 or reject an invalid value."""
    if not isinstance(value, str):
        raise TypeError(f"SHA256 must be a string, got: {value!r}")

    normalized = value.strip().lower()
    if not is_sha256hash(normalized):
        raise ValueError(f"Invalid SHA256: {value!r}")
    return normalized


def parse_timestamp(timestamp: str) -> datetime:
    """
    Parse an ISO-format timestamp string into a naive datetime.
    Strips timezone info because the project uses USE_TZ=False.

    Args:
        timestamp: ISO-format timestamp string.

    Returns:
        Naive datetime object.
    """
    return datetime.fromisoformat(timestamp).replace(tzinfo=None)


def is_valid_cidr(candidate: str) -> tuple[bool, str | None]:
    """
    Validate if a string is a CIDR notation the cidr column can store.

    A value with host bits set, like 1.2.3.5/24, is rejected: the column
    stores networks, not hosts inside them.

    Args:
        candidate: String to validate as CIDR.

    Returns:
        Tuple of (is_valid, cleaned_cidr). If valid, cleaned_cidr is the
        stripped value; otherwise, it is None.
    """
    candidate = candidate.strip()
    try:
        IPv4Network(candidate, strict=True)
    except ValueError:
        return False, None

    # Python accepts a netmask after the slash, like 1.2.3.0/255.255.255.0.
    # The cidr column only accepts a prefix length, so that form is rejected
    # here too. strict=True above covers the other mismatch, host bits.
    if "/" in candidate and not candidate.split("/", 1)[1].isdigit():
        return False, None

    return True, candidate


def is_valid_ipv4(candidate: str) -> tuple[bool, str | None]:
    """
    Validate if a string is a valid IPv4 address.

    Args:
        candidate: String to validate as IPv4 address.

    Returns:
        Tuple of (is_valid, cleaned_ip). If valid, cleaned_ip is the stripped
        IP address; otherwise, it is None.
    """
    try:
        IPv4Address(candidate.strip())
        return True, candidate.strip()
    except ValueError:
        return False, None


def get_ioc_type(ioc: str) -> str:
    """
    Determine the type of an IOC based on its format.

    Args:
        ioc: IOC name string (IP address or domain).

    Returns:
        IP if the value is a valid IP address (IPv4 or IPv6), DOMAIN otherwise.
    """
    return IP if is_ip_address(ioc.strip()) else DOMAIN


def get_attack_type(ip_hits: Sequence[Mapping]) -> str:
    """
    Determines the attack type based on the raw hits for a specific IP.

    An IOC that has triggered at least one hit containing a valid
    payload download URL is classified as a PAYLOAD_REQUEST attacker.
    Everything else is classified as a SCANNER.
    """
    for hit in ip_hits:
        url = hit.get("_related_url")
        # Ensure the hit has a URL and that it passes our path validation rules
        if url and is_valid_url(url):
            return PAYLOAD_REQUEST

    return SCANNER


def parse_url_hostname(url: str) -> str | None:
    """
    Extract hostname from URL safely.

    Args:
        url: URL string to parse

    Returns:
        Hostname if parsing succeeds and the hostname is a valid length,
        None otherwise
    """
    try:
        parsed = urlparse(url)
    except (ValueError, AttributeError):
        return None
    else:
        hostname = parsed.hostname
        if not hostname or len(hostname) > MAX_HOSTNAME_LENGTH:
            return None
        return hostname


def is_valid_url(url: str) -> bool:
    allowed_schemes = {"http", "https"}
    try:
        parsed = urlparse(url)

        if parsed.scheme not in allowed_schemes:
            return False

        if not parsed.netloc:
            return False

        if parsed.netloc.strip() == "":
            return False

        return bool(parsed.path and parsed.path.strip("/") != "")

    except Exception:
        return False


def hash_command_sequence(commands: Sequence[str]) -> str:
    """
    Compute the deduplication key of a command sequence.

    Every ingestion path must hash commands through this function, otherwise
    the same sequence gets a different CommandSequence.commands_hash and is
    stored twice.

    Args:
        commands: Commands in execution order.

    Returns:
        SHA-256 hex digest of the commands joined by newlines.
    """
    return sha256("\n".join(commands).encode()).hexdigest()


def field_max_length(model: type[Model], field_name: str) -> int | None:
    """
    Read max_length off a model field.

    Reading it from the field means the limit cannot drift from the schema.
    An ArrayField takes its limit from the inner field, because that is what
    each element is stored in; the outer max_length would be the number of
    elements.

    Args:
        model: Model owning the field.
        field_name: Name of the field on the model.

    Returns:
        The field's max_length, or None if it does not declare one.
    """
    field = model._meta.get_field(field_name)
    base_field = getattr(field, "base_field", None)
    return getattr(base_field if base_field is not None else field, "max_length", None)


def clamp_to_field(model: type[Model], field_name: str, value: str) -> str:
    """
    Truncate a string to the width of the column it is headed for.

    Args:
        model: Model owning the field.
        field_name: Name of the field on the model.
        value: String to truncate.

    Returns:
        The value cut to the field's max_length, or unchanged if the field
        does not declare one.
    """
    max_length = field_max_length(model, field_name)
    return value if max_length is None else value[:max_length]


def fits_field(model: type[Model], field_name: str, value: str) -> bool:
    """
    Whether a string fits the column it is headed for.

    Postgres truncates rather than raising when Django casts a value
    explicitly, so an over long value is lost silently. Checking first
    lets the caller reject it instead.

    Args:
        model: Model owning the field.
        field_name: Name of the field on the model.
        value: String to measure.

    Returns:
        True if the value fits, or if the field declares no max_length.
    """
    max_length = field_max_length(model, field_name)
    return max_length is None or len(value) <= max_length


def get_nested_value(d: Any, *keys: str) -> Any | None:
    """
    Traverse a nested dictionary along a path of keys without raising.
    Failed traversals yield None instead of an error.

    Args:
        d: Mapping to traverse. Anything else yields None rather than raising,
            which is why this is not narrowed to Mapping.
        *keys: Key path to follow, e.g. "connection", "protocol".

    Returns:
        Value at the end of the key path, or None if the path is empty,
        a key is missing, or an intermediate value is not a dict.
    """
    if not keys:
        return None
    current = d
    for key in keys:
        # Mapping rather than dict, so a wrapped hit traverses like a plain one
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def get_time_window(
    reference_time: datetime,
    lookback_minutes: int,
    extraction_interval: int = settings.EXTRACTION_INTERVAL,
) -> tuple[datetime, datetime]:
    """
    Calculate a time window ending at the last extraction interval boundary.

    Args:
        reference_time: Reference point in time.
        lookback_minutes: Minutes to look back.
        extraction_interval: Minutes between two subsequent extraction runs.

    Returns:
        The start and end of the time window.

    Raises:
        ValueError: If lookback_minutes is less than extraction_interval.
        ValueError: If extraction_interval is not a positive divisor of 60.
    """
    if extraction_interval <= 0 or 60 % extraction_interval > 0:
        raise ValueError("Argument extraction_interval must be a positive divisor of 60.")

    if lookback_minutes < extraction_interval:
        raise ValueError(f"Argument lookback_minutes size must be at least {extraction_interval} minutes.")

    rounded_minute = (reference_time.minute // extraction_interval) * extraction_interval
    window_end = reference_time.replace(minute=rounded_minute, second=0, microsecond=0)
    window_start = window_end - timedelta(minutes=lookback_minutes)
    return (window_start, window_end)


def get_catch_up_window(
    reference_time: datetime,
    watermark: datetime | None,
    max_lookback_minutes: int,
    extraction_interval: int = settings.EXTRACTION_INTERVAL,
) -> tuple[datetime, datetime]:
    """
    Calculate a time window that continues from a watermark and ends at the
    last extraction interval boundary.

    The window never reaches further back than max_lookback_minutes, so data
    older than that is skipped. Without a watermark, the window spans the full
    max_lookback_minutes. If the watermark is not older than the window end,
    the returned window is empty (start >= end).

    Args:
        reference_time: Reference point in time.
        watermark: Point up to which data was already processed, if any.
        max_lookback_minutes: Maximum number of minutes to look back.
        extraction_interval: Minutes between two subsequent extraction runs.

    Returns:
        The start and end of the time window.
    """
    window_start, window_end = get_time_window(reference_time, max_lookback_minutes, extraction_interval)
    if watermark is not None and watermark > window_start:
        window_start = watermark
    return (window_start, window_end)


def split_time_window(window_start: datetime, window_end: datetime, chunk_minutes: int) -> Iterator[tuple[datetime, datetime]]:
    """
    Split a time window into consecutive chunks.

    Args:
        window_start: Start of the time window.
        window_end: End of the time window.
        chunk_minutes: Maximum length of a chunk in minutes.

    Yields:
        The start and end of each chunk. The last chunk may be shorter.
    """
    chunk_start = window_start
    while chunk_start < window_end:
        chunk_end = min(chunk_start + timedelta(minutes=chunk_minutes), window_end)
        yield (chunk_start, chunk_end)
        chunk_start = chunk_end
