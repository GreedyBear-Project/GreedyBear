# This file is a part of GreedyBear https://github.com/honeynet/GreedyBear
# See the file 'LICENSE' for copying permission.
from rest_framework import serializers

from api.serializers.common import SensorSerializer
from greedybear.models import HoneypotPayload


class HoneypotPayloadSerializer(serializers.ModelSerializer):
    source_honeypots = serializers.SlugRelatedField(
        many=True,
        read_only=True,
        slug_field="name",
        help_text="Names of the honeypots that captured this payload.",
    )
    sensors = SensorSerializer(many=True, read_only=True, help_text="T-Pot sensors whose payload server reported this payload.")
    iocs = serializers.SlugRelatedField(
        many=True,
        read_only=True,
        slug_field="name",
        help_text="Attacker IPs (or other IOCs) linked to this payload.",
    )
    cowrie_sessions = serializers.SerializerMethodField(help_text="IDs of the Cowrie sessions that transferred this payload, as hex strings.")
    has_file = serializers.SerializerMethodField(help_text="Whether a quarantined file is available for download.")

    class Meta:
        model = HoneypotPayload
        fields = [
            "id",
            "sha256",
            "md5",
            "sha1",
            "mime_type",
            "size",
            "has_file",
            "source_honeypots",
            "sensors",
            "iocs",
            "cowrie_sessions",
        ]
        extra_kwargs = {
            "id": {"help_text": "Unique identifier of the payload."},
            "sha256": {"help_text": "SHA256 hash of the payload."},
            "md5": {"help_text": "MD5 hash of the payload."},
            "sha1": {"help_text": "SHA1 hash of the payload."},
            "mime_type": {"help_text": "MIME type of the payload file."},
            "size": {"help_text": "Size of the payload in bytes."},
        }

    def get_cowrie_sessions(self, obj: HoneypotPayload) -> list[str]:
        return [f"{session.session_id:x}" for session in obj.cowrie_sessions.all()]

    def get_has_file(self, obj: HoneypotPayload) -> bool:
        return bool(obj.payload_file)
