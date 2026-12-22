# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
import ipaddress

from django.conf import settings
from django.db.models import Q
from django.http import Http404
from drf_spectacular.utils import OpenApiResponse, extend_schema, extend_schema_view
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from api.authentication import CSRFProtectedCookieTokenAuthentication
from api.mixins import QueryParamValidationMixin, RequestLoggingMixin
from api.serializers import CowrieSessionRequestSerializer, CowrieSessionSerializer
from api.views.utils import save_request_source
from greedybear.models import CommandSequence, CowrieSession, ViewType
from greedybear.utils import is_ip_address, is_sha256hash, normalize_ip


def _ip_sort_key(ip: str) -> tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Sort key for IP addresses that orders IPv4 before IPv6.

    Addresses of different versions are not comparable with each other,
    so the version is used as the primary key.
    """
    address = ipaddress.ip_address(ip)
    return address.version, address


@extend_schema_view(
    get=extend_schema(
        tags=["Cowrie Session"],
        summary="Session data from the Cowrie honeypot",
        description=(
            "Retrieve Cowrie honeypot session data including command sequences, credentials, and session details. "
            "Queries can be performed using an IP address to find all sessions from that source, "
            "a SHA-256 hash to find sessions containing a specific command sequence, "
            "or a password to find all sessions where that password was used. "
            "Alternatively, pass `id` to look up one specific session by its hex ID, "
            "as returned by the payloads API. "
            "Leave out both `query` and `id` to get all sessions, "
            "optionally limited to a time window with `start_date` and `end_date`."
        ),
        parameters=[CowrieSessionRequestSerializer],
        responses={
            200: CowrieSessionSerializer,
            400: OpenApiResponse(description="Invalid or unknown parameter, or both `query` and `id` were given."),
            401: OpenApiResponse(description="Authentication credentials were not provided or are invalid."),
            404: OpenApiResponse(description="No matching sessions found."),
        },
    )
)
class CowrieSessionView(RequestLoggingMixin, QueryParamValidationMixin, APIView):
    authentication_classes = [CSRFProtectedCookieTokenAuthentication]
    permission_classes = [IsAuthenticated]
    serializer_class = CowrieSessionRequestSerializer

    def get(self, request: Request, *args, **kwargs):
        request_serializer = self.serializer_class(data=request.query_params.dict())
        request_serializer.is_valid(raise_exception=True)
        save_request_source(request, ViewType.COWRIE_SESSION_VIEW.value)

        session_id = request_serializer.validated_data.get("id")
        observable = request_serializer.validated_data.get("query")
        start_date = request_serializer.validated_data.get("start_date")
        end_date = request_serializer.validated_data.get("end_date")
        has_date_filter = bool(start_date or end_date)

        sessions_qs = CowrieSession.objects.filter(duration__gt=0)
        if start_date:
            sessions_qs = sessions_qs.filter(start_time__date__gte=start_date)
        if end_date:
            sessions_qs = sessions_qs.filter(start_time__date__lte=end_date)

        if session_id:
            sessions = sessions_qs.filter(session_id=int(session_id, 16)).prefetch_related("source", "commands", "credentials")
            if not sessions.exists() and not has_date_filter:
                raise Http404(f"No session found with ID: {session_id}")
        elif not observable:
            sessions = sessions_qs.prefetch_related("source", "commands", "credentials")
        elif is_ip_address(observable):
            observable = normalize_ip(observable)
            sessions = sessions_qs.filter(source__name=observable).prefetch_related("source", "commands", "credentials")
            if not sessions.exists() and not has_date_filter:
                raise Http404(f"No information found for IP: {observable}")

        elif is_sha256hash(observable):
            try:
                commands = CommandSequence.objects.get(commands_hash=observable.lower())
            except CommandSequence.DoesNotExist as exc:
                raise Http404(f"No command sequences found with hash: {observable}") from exc

            sessions = sessions_qs.filter(commands=commands).prefetch_related("source", "commands", "credentials")
            if not sessions.exists() and not has_date_filter:
                raise Http404(f"No session found with command sequences with hash: {observable}")

        else:
            sessions = sessions_qs.filter(credentials__password=observable).distinct().prefetch_related("source", "commands", "credentials")
            if not sessions.exists() and not has_date_filter:
                raise Http404(f"No information found for password: {observable}")

        if request_serializer.validated_data["include_similar"]:
            commands = {s.commands for s in sessions if s.commands}
            clusters = {cmd.cluster for cmd in commands if cmd.cluster is not None}
            # Use a Q filter instead of .union() so that prefetch_related caches
            # remain intact and Django does not issue N+1 queries for credentials.
            sessions = CowrieSession.objects.filter(
                Q(pk__in=sessions) | Q(commands__cluster__in=clusters),
                duration__gt=0,
            ).prefetch_related("source", "commands", "credentials")

        data = {}
        if session_id is not None:
            data["id"] = session_id
        elif observable:
            data["query"] = observable
        if settings.FEEDS_LICENSE:
            data["license"] = settings.FEEDS_LICENSE

        unique_commands = {s.commands for s in sessions if s.commands}
        data["commands"] = sorted("\n".join(cmd.commands) for cmd in unique_commands)

        def _sort_key(name: str):
            """Sort sources: valid IPs first (by address value), then domains lexicographically."""
            try:
                return (0, ipaddress.ip_address(name))
            except ValueError:
                return (1, name)

        data["sources"] = sorted({s.source.name for s in sessions}, key=_sort_key)
        if request_serializer.validated_data["include_credentials"]:
            data["credentials"] = sorted({str(c) for s in sessions for c in s.credentials.all()})
        if request_serializer.validated_data["include_session_data"]:
            data["sessions"] = [
                {
                    "time": s.start_time,
                    "duration": s.duration,
                    "source": s.source.name,
                    "interactions": s.interaction_count,
                    "credentials": [str(c) for c in s.credentials.all()],
                    "commands": "\n".join(s.commands.commands) if s.commands else "",
                }
                for s in sessions
            ]

        response_serializer = CowrieSessionSerializer(data)
        return Response(response_serializer.data, status=status.HTTP_200_OK)
