# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from api.authentication import CSRFProtectedCookieTokenAuthentication
from api.mixins import QueryParamValidationMixin, RequestLoggingMixin
from api.serializers import HoneypotRequestSerializer
from greedybear.models import Honeypot


class HoneypotView(RequestLoggingMixin, QueryParamValidationMixin, APIView):
    authentication_classes = [CSRFProtectedCookieTokenAuthentication]
    permission_classes = [AllowAny]
    serializer_class = HoneypotRequestSerializer

    @extend_schema(
        tags=["Honeypots"],
        summary="Retrieve a list of all honeypots",
        description=("Retrieve a list of all honeypots, optionally filtering by active status."),
        auth=[],
        parameters=[HoneypotRequestSerializer],
        responses={
            200: OpenApiResponse(
                response={"type": "array", "items": {"type": "string"}},
                description="A JSON response containing the names of the honeypots.",
            ),
            400: OpenApiResponse(description="Invalid or unknown query parameter."),
        },
    )
    def get(self, request: Request, *args, **kwargs):
        request_serializer = self.serializer_class(data=request.query_params.dict())
        request_serializer.is_valid(raise_exception=True)
        honeypots = Honeypot.objects.order_by("name")
        if request_serializer.validated_data["only_active"]:
            honeypots = honeypots.filter(active=True)
        return Response(list(honeypots.values_list("name", flat=True)))
