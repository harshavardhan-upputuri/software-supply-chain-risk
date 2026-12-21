"""Exact Maven cache keys. Only HTTP work leaves the Django thread."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import local
from django.db.models import Q
from django.utils import timezone

from apps.dependency_graph.models import PackageVulnerabilityCache as Cache
from apps.dependency_graph.services.osv_client import OSVDevClient, OSVDevAPIError
from apps.dependency_graph.services.vulnerability_service import VulnerabilityService


def cache_rows(keys, *, findings=False):
    keys = sorted(set(keys))
    result = {}
    for offset in range(0, len(keys), 150):
        predicate = Q()
        for name, version in keys[offset:offset + 150]:
            predicate |= Q(package_name=name, package_version=version)
        rows = Cache.objects.filter(predicate, ecosystem="MAVEN")
        if findings:
            rows = rows.filter(check_status=Cache.STATUS_VULNERABLE).prefetch_related("findings")
        for row in rows:
            result[row.package_name, row.package_version] = row
    return result


def statuses(selected, refresh, workers=4):
    rows = cache_rows(selected)
    now = timezone.now()
    result, missing, errors = {}, [], set()
    for key in sorted(selected):
        row = rows.get(key)
        if refresh and (not row or row.next_check_at <= now or row.check_status == Cache.STATUS_ERROR):
            missing.append(key)
        elif row:
            result[key] = row.check_status
            if row.last_error or row.next_check_at <= now:
                errors.add(key)
    if not missing:
        return result, errors, 0

    state = local()
    clients = []
    def fetch(key):
        if not hasattr(state, 'client'):
            state.client = OSVDevClient()
            clients.append(state.client)
        return state.client.query_vulnerabilities(ecosystem='MAVEN', package_name=key[0], version=key[1])

    service = VulnerabilityService()
    try:
        with ThreadPoolExecutor(max_workers=min(4, max(1, workers))) as pool:
            # Bound the number of outstanding responses even on large reactors.
            for offset in range(0, len(missing), 32):
                jobs = {pool.submit(fetch, k): k for k in missing[offset:offset+32]}
                for job in as_completed(jobs):
                    key = jobs[job]
                    try:
                        response = job.result()
                        if not isinstance(response, list) or any(
                                not isinstance(v, dict) or not v.get("id") for v in response):
                            raise OSVDevAPIError("Malformed OSV response")
                    except Exception as exc:
                        response = OSVDevAPIError(str(exc) or "OSV lookup failed")
                        errors.add(key)
                    # Recheck the cache before writing in case another run filled it.
                    saved = service.check_package_version("MAVEN", *key, _response=response)
                    result[key] = saved["check_status"]
    finally:
        for client in [service.client, *clients]:
            client.session.close()
    return result, errors, len(missing)
