# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
import time

SCANNER = "scanner"
PAYLOAD_REQUEST = "payload_request"

GET = "GET"
POST = "POST"

DOMAIN = "domain"
IP = "ip"

# maximum length of a fully qualified domain name
MAX_HOSTNAME_LENGTH = 253

FIELDS_TO_EXTRACT = [
    "@timestamp",
    "alert",
    "app_proto",
    "body",
    "connection",
    "cve",
    "dest_port",
    "duration",
    "eventid",
    "geoip",
    "geoip_ext",
    "ip_rep",
    "message",
    "outfile",
    "password",
    "path",
    "post_data",
    "proto",
    "protocol",
    "session",
    "shasum",
    "src_ip",
    "t-pot_ip_ext",
    "timestamp",
    "type",
    "url",
    "username",
]

CVE_FIELD_MAP = {
    "cowrie": ("cve",),
    "suricata": ("alert", "cve_id"),
}

PROTOCOL_FIELD_MAP = {
    "cowrie": ("protocol",),
    "dionaea": ("connection", "protocol"),
    "fatt": ("protocol",),
    "heralding": ("proto",),
    "h0neytr4p": ("protocol",),
    "suricata": ("app_proto",),
}

# Hits are not searchable in Elasticsearch right away: they pass through Logstash
# first, and T-Pot refreshes its indices every 5 seconds. The extraction window
# ends this many seconds before the interval boundary, so late hits are still
# extracted by the next run instead of being skipped.
EXTRACTION_DELAY_SECONDS = 30


# Mass scanner service domains for reverse DNS filtering.
# If a PTR record ends with one of these, the IP is classified as a mass scanner.
MASS_SCANNER_DOMAINS = frozenset(
    {
        "shodan.io",
        "censys.io",
        "onyphe.net",
        "binaryedge.io",
        "shadowserver.org",
        "internet-census.org",
        "stretchoid.com",
        "internet-measurement.com",
        "recyber.net",
    }
)

# Tag key for IP reputation tags (mass scanner,tor exit,..)
IP_REPUTATION_TAG_KEY = "ip_reputation"

# we used this const to implement news feature
RSS_FEED_URL = "https://greedybear-project.github.io/feed.xml"
CACHE_KEY_GREEDYBEAR_NEWS = "greedybear_news"
CACHE_TIMEOUT_SECONDS = 60 * 60

# API response cache (see greedybear/cache.py and api/mixins.py).
API_CACHE_ALIAS = "api"
API_CACHE_TIMEOUT_SECONDS = 60 * 60
IOC_DATA_VERSION_KEY = "ioc_data_version"
TRENDING_FEEDS_DATA_VERSION_KEY = "trending_feeds_version"

# tracking application start time
START_TIME = time.time()

# shared feeds
SHARE_TOKEN_SALT = "greedybear-feeds"
SHARE_TOKEN_MAX_AGE = 86400 * 30  # 30 days

# Event injection API
APISOURCE_LOCKED_THRESHOLD = 10

# Fields a hit cannot be processed without, checked when the Hit is built.
# Elasticsearch hits need a source and a honeypot to be attributed at all.
# Events from the collector API carry their honeypot on the sensor instead,
# so only the source is required there.
REQUIRED_ELASTIC_FIELDS = ("src_ip", "type")
REQUIRED_EVENT_FIELDS = ("src_ip",)
