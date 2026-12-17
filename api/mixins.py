import logging
import urllib.parse
from functools import cached_property

from django.http import HttpResponse
from rest_framework.exceptions import ValidationError
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from greedybear.cache import Cache, build_versioned_key
from greedybear.consts import API_CACHE_ALIAS, API_CACHE_TIMEOUT_SECONDS, IOC_DATA_VERSION_KEY

logger = logging.getLogger(__name__)


class CachedResponseMixin(APIView):
    """Adds versioned response caching to an APIView.
    Subclasses opt in by setting cache_namespace."""

    cache = Cache(API_CACHE_ALIAS)
    cache_namespace: str | None = None
    cache_version_key: str = IOC_DATA_VERSION_KEY
    cache_timeout: int = API_CACHE_TIMEOUT_SECONDS

    @cached_property
    def cache_key(self) -> str | None:
        """Versioned cache key for this request, or None when caching is disabled.
        Computed once on first access (during the read)
        and memoized on the per-request view instance.
        The negotiated media type is part of the key material,
        because a view may select its output format from the Accept header."""
        if self.cache_namespace is None or not self._cache_enabled():
            return None
        version = self.cache.get_data_version(self.cache_version_key)
        return build_versioned_key(self.cache_namespace, version, self.get_cache_key_material())

    def get_cache_key_material(self) -> str:
        """Return the request-specific portion of the cache key."""
        sorted_params = sorted(self.request.query_params.lists())
        origin = self.request.build_absolute_uri("/")
        params_string = urllib.parse.urlencode(sorted_params, doseq=True)
        media_type = getattr(self.request, "accepted_media_type", None) or ""
        return f"{self.__class__.__name__}|{origin}|{self.request.path}|{params_string}|{media_type}"

    def get_cached_response(self) -> HttpResponse | None:
        """Return a hit, or None when caching is disabled or on a miss."""
        if self.cache_key is None:
            return None
        cached = self.cache.get(self.cache_key)
        if cached is None:
            return None
        return HttpResponse(cached["content"], content_type=cached["content_type"], status=cached["status"])

    def finalize_response(self, request, response, *args, **kwargs):
        """Cache the rendered response under the key captured during the read.
        Runs after DRF has attached the renderer to the response."""
        response = super().finalize_response(request, response, *args, **kwargs)
        self._store_api_response(response)
        return response

    def _cache_enabled(self) -> bool:
        """Hook for subclasses to disable caching per request.
        Only consulted when cache_namespace is set."""
        return True

    def _store_api_response(self, response: Response) -> bool:
        """Store a successful (200) and rendered DRF Response under cache_key."""
        if self.cache_key is None:
            return False
        if not isinstance(response, Response):
            return False
        if response.status_code != 200:
            return False
        if not response.is_rendered:
            response.render()
        if not response.content:
            return False
        self.cache.set(
            self.cache_key,
            {
                "content": response.content,
                "content_type": response["content-type"],
                "status": response.status_code,
            },
            timeout=self.cache_timeout,
        )
        return True


class RequestLoggingMixin(APIView):
    """Emit a access-log line per request for any APIView/ViewSet it is mixed into."""

    EXCLUDED_LOG_PARAMS = frozenset({"reason"})

    def initial(self, request: Request, *args, **kwargs):
        route = getattr(getattr(request, "resolver_match", None), "route", None) or request.path.lstrip("/")
        params = {k: v for k, v in request.query_params.items() if k not in self.EXCLUDED_LOG_PARAMS}
        logger.info(f"request {request.method} /{route} params: {params}")
        super().initial(request, *args, **kwargs)


class QueryParamValidationMixin(APIView):
    """Rejects requests carrying query params the view does not accept (HTTP 400).
    Accepted are the fields of serializer_class and, when the view paginates, the page params."""

    def get_allowed_query_params(self) -> set[str]:
        """Names of the query params the view accepts.
        Override for views whose query string does not map onto serializer_class."""
        allowed_params = self.get_page_query_params()
        serializer_class = getattr(self, "serializer_class", None)
        if serializer_class is not None:
            allowed_params |= set(serializer_class().fields.keys())
        return allowed_params

    def get_page_query_params(self) -> set[str]:
        """Names of the page params of the view's pagination_class, none when the view does not paginate."""
        pagination_class = getattr(self, "pagination_class", None)
        if pagination_class is None:
            return set()
        page_params = (getattr(pagination_class, "page_query_param", None), getattr(pagination_class, "page_size_query_param", None))
        return {param for param in page_params if param}

    def initial(self, request: Request, *args, **kwargs):
        """Reject unknown query params after DRF's authentication, permission and throttling checks,
        so unauthenticated or throttled requests keep their usual error responses.
        Requests with an HTTP method the view does not handle are left to DRF's 405."""
        super().initial(request, *args, **kwargs)
        if request.method is None or not hasattr(self, request.method.lower()):
            return
        unknown_params = set(request.query_params) - self.get_allowed_query_params()
        if unknown_params:
            raise ValidationError({param: ["Unknown query parameter."] for param in sorted(unknown_params)})
