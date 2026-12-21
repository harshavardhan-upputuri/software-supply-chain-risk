import re

from django.shortcuts import get_object_or_404
from rest_framework import serializers
from rest_framework.permissions import IsAdminUser
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.dependency_graph.models import Project
from .profile import ENTRIES
from .service import analyze


TYPE = r"[\w$]+(?:\.[\w$]+)*(?:\[\])*"
SIGNATURE = re.compile(
    rf"<[\w$]+(?:\.[\w$]+)*: {TYPE} (?:[\w$]+|<init>|<clinit>)\((?:{TYPE}(?:,{TYPE})*)?\)>"
)


class AnalysisRequest(serializers.Serializer):
    cve = serializers.RegexField(r"^CVE-[0-9]{4}-[0-9]{4,19}$", required=False)
    revision = serializers.RegexField(r"^[a-f0-9]{40}$", required=False)
    entry = serializers.CharField(max_length=2048)
    target = serializers.CharField(max_length=2048, required=False)

    def validate(self, attrs):
        if ("cve" in attrs) == ("target" in attrs):
            raise serializers.ValidationError("Specify exactly one of cve or target.")
        if attrs["entry"] not in ENTRIES and not SIGNATURE.fullmatch(attrs["entry"]):
            raise serializers.ValidationError({"entry": "Expected an alias or exact SootUp signature."})
        if "target" in attrs and not SIGNATURE.fullmatch(attrs["target"]):
            raise serializers.ValidationError({"target": "Expected an exact SootUp signature."})
        if "target" in attrs and ENTRIES.get(attrs["entry"], attrs["entry"]) == attrs["target"]:
            raise serializers.ValidationError("Choose distinct methods.")
        if "revision" not in attrs and ("target" in attrs or attrs["entry"] not in ENTRIES):
            raise serializers.ValidationError({"revision": "Provide the full Git commit."})
        return attrs


class Analyze(APIView):
    permission_classes = [IsAdminUser]

    def post(self, request, id):
        data = AnalysisRequest(data=request.data)
        data.is_valid(raise_exception=True)
        project = get_object_or_404(Project, pk=id)
        return Response(analyze(project, **data.validated_data))
