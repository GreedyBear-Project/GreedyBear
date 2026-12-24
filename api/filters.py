from datetime import date, timedelta

import django_filters
from django.db.models import Count, Exists, OuterRef, Q, QuerySet
from django.utils import timezone

from greedybear.consts import IP_REPUTATION_TAG_KEY
from greedybear.models import IOC, HoneypotPayload, Tag


def has_ip_reputation(reputations: list[str]) -> Q:
    """
    Build a condition that is true for IOCs with any of the given reputations.

    Uses a subquery instead of a join on tags: the IOC matches if one
    single tag row has both the ip_reputation key and one of the values,
    and the result has no duplicate rows. An empty entry stands for
    IOCs without any reputation tag.

    Args:
        reputations: Reputation values to look for (e.g., "mass scanner", or "" for none).

    Returns:
        Condition to use in filter() or exclude().
    """
    reputation_tags = Tag.objects.filter(ioc=OuterRef("pk"), key=IP_REPUTATION_TAG_KEY)
    condition = Q(Exists(reputation_tags.filter(value__in=reputations)))
    if "" in reputations:
        condition |= Q(~Exists(reputation_tags))
    return condition


class FeedsFilterSet(django_filters.FilterSet):
    asn = django_filters.NumberFilter(field_name="autonomous_system__asn")
    min_score = django_filters.NumberFilter(field_name="recurrence_probability", lookup_expr="gte")
    min_expected_interactions = django_filters.NumberFilter(field_name="expected_interactions", lookup_expr="gte")
    start_date = django_filters.DateFilter(field_name="last_seen", lookup_expr="gte")
    end_date = django_filters.DateFilter(method="filter_end_date")

    attack_type = django_filters.CharFilter(method="filter_attack_type")
    ioc_type = django_filters.CharFilter(method="filter_ioc_type")
    port = django_filters.NumberFilter(method="filter_port")
    country_code = django_filters.CharFilter(method="filter_country_code")
    min_days_seen = django_filters.NumberFilter(method="filter_min_days_seen")
    max_age = django_filters.NumberFilter(method="filter_max_age")
    include_reputation = django_filters.Filter(method="filter_include_reputation")
    min_credential_count = django_filters.NumberFilter(method="filter_min_credential_count")
    max_credential_count = django_filters.NumberFilter(method="filter_max_credential_count")
    cve = django_filters.Filter(method="filter_cve")
    protocol = django_filters.Filter(method="filter_protocol")

    class Meta:
        model = IOC
        fields = []

    def filter_queryset(self, queryset: QuerySet) -> QuerySet:
        """Match the supplied key and value on the same tag without limiting the tags included in the feed."""
        queryset = super().filter_queryset(queryset)
        tag_filters = {}
        if key := self.data.get("tag_key"):
            tag_filters["key__iexact"] = key
        if value := self.data.get("tag_value"):
            tag_filters["value__icontains"] = value
        if not tag_filters:
            return queryset

        matching_tags = Tag.objects.filter(ioc_id=OuterRef("pk"), **tag_filters)
        return queryset.filter(Exists(matching_tags))

    def filter_attack_type(self, queryset: QuerySet, name: str, value: str) -> QuerySet:
        if value and value != "all":
            return queryset.filter(**{value: True})
        return queryset

    def filter_ioc_type(self, queryset: QuerySet, name: str, value: str) -> QuerySet:
        if value and value != "all":
            return queryset.filter(type=value)
        return queryset

    def filter_port(self, queryset: QuerySet, name: str, value: int) -> QuerySet:
        return queryset.filter(destination_ports__contains=[int(value)])

    def filter_cve(self, queryset: QuerySet, name: str, value: list[str]) -> QuerySet:
        if value:
            return queryset.filter(cves__overlap=value)
        return queryset

    def filter_protocol(self, queryset: QuerySet, name: str, value: list[str]) -> QuerySet:
        if value:
            return queryset.filter(protocols__overlap=value)
        return queryset

    def filter_country_code(self, queryset: QuerySet, name: str, value: str) -> QuerySet:
        return queryset.filter(attacker_country_code=value.upper())

    def filter_min_days_seen(self, queryset: QuerySet, name: str, value: int) -> QuerySet:
        if value and value > 1:
            return queryset.filter(number_of_days_seen__gte=value)
        return queryset

    def filter_include_reputation(self, queryset: QuerySet, name: str, value: list[str]) -> QuerySet:
        if value:
            return queryset.filter(has_ip_reputation(value))
        return queryset

    def filter_min_credential_count(self, queryset: QuerySet, name: str, value: int) -> QuerySet:
        return self._filter_by_credential_count(queryset, "gte", value)

    def filter_max_credential_count(self, queryset: QuerySet, name: str, value: int) -> QuerySet:
        return self._filter_by_credential_count(queryset, "lte", value)

    def _filter_by_credential_count(self, queryset: QuerySet, lookup: str, value: int) -> QuerySet:
        qualifying = IOC.objects.annotate(cc=Count("credentials", distinct=True)).filter(**{f"cc__{lookup}": value}).values("id")
        return queryset.filter(id__in=qualifying)

    def filter_end_date(self, queryset: QuerySet, name: str, value: date) -> QuerySet:
        # there is no day after date.max, and nothing can be seen later than it anyway
        if value == date.max:
            return queryset
        return queryset.filter(last_seen__lt=value + timedelta(days=1))

    def filter_max_age(self, queryset: QuerySet, name: str, value: int) -> QuerySet:
        # drop max_age id an explicit date range replaces is set
        if self.data.get("start_date") or self.data.get("end_date"):
            return queryset
        cutoff = timezone.now() - timedelta(days=int(value))
        return queryset.filter(last_seen__gte=cutoff)


class HoneypotPayloadFilterSet(django_filters.FilterSet):
    """Filter payloads by hash (SHA256, SHA1 or MD5 substring), honeypot name and MIME type."""

    search = django_filters.CharFilter(method="filter_hash")
    honeypot = django_filters.CharFilter(
        field_name="source_honeypots__name",
        lookup_expr="iexact",
    )
    mime_type = django_filters.CharFilter(
        field_name="mime_type",
        lookup_expr="iexact",
    )

    def filter_hash(self, queryset: QuerySet, name: str, value: str) -> QuerySet:
        return queryset.filter(Q(sha256__icontains=value) | Q(sha1__icontains=value) | Q(md5__icontains=value))

    class Meta:
        model = HoneypotPayload
        fields = ["search", "honeypot", "mime_type"]
