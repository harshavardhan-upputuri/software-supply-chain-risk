"""Models for CVE reachability analysis and false positive reduction."""

from django.db import models


class ProjectReachabilityReport(models.Model):
    """Stores the aggregated reachability assessment for a project."""

    STATUS_PENDING = "PENDING"
    STATUS_COMPLETED = "COMPLETED"
    STATUS_PARTIAL = "PARTIAL"
    STATUS_INTERRUPTED = "INTERRUPTED"
    STATUS_FAILED = "FAILED"

    STATUS_CHOICES = [
        (STATUS_PENDING, "Pending"),
        (STATUS_COMPLETED, "Completed"),
        (STATUS_PARTIAL, "Partial (Incomplete Scan or Layer)"),
        (STATUS_INTERRUPTED, "Interrupted"),
        (STATUS_FAILED, "Failed"),
    ]

    project = models.ForeignKey(
        "dependency_graph.Project",
        on_delete=models.CASCADE,
        related_name="reachability_reports",
    )
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default=STATUS_PENDING, db_index=True
    )
    total_cves = models.IntegerField(default=0)
    reachable_cves = models.IntegerField(default=0)
    unreachable_cves = models.IntegerField(default=0)
    dead_code_pruned_cves = models.IntegerField(default=0)
    unverified_cves = models.IntegerField(default=0)
    pruning_ratio = models.FloatField(default=0.0)  # Percentage of proven pruned CVEs (UNREACHABLE + DEAD_CODE_PRUNED), excluding UNVERIFIED
    scanned_files_count = models.IntegerField(default=0)
    error_message = models.TextField(blank=True, default="")

    # Shared Workspace & Snapshot Completeness Metadata
    workspace_id = models.CharField(max_length=120, blank=True, default="", db_index=True)
    workspace_path = models.CharField(max_length=1000, blank=True, default="")
    workspace_retained = models.BooleanField(default=False)
    commit_sha = models.CharField(max_length=64, blank=True, default="")
    snapshot_checksum = models.CharField(max_length=64, blank=True, default="")
    scan_completeness = models.CharField(max_length=20, default="COMPLETE")  # COMPLETE, PARTIAL, FAILED
    file_inventory_summary = models.JSONField(default=dict, blank=True)
    layer_status_metadata = models.JSONField(default=dict, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "project_reachability_reports"
        ordering = ["-updated_at"]

    def __str__(self):
        return f"Reachability for Project {self.project_id} ({self.status}) - {self.reachable_cves}/{self.total_cves} reachable"


class CVEReachabilityFinding(models.Model):
    """Detailed reachability analysis for an individual CVE under a project."""

    VERDICT_REACHABLE = "REACHABLE"
    VERDICT_UNREACHABLE = "UNREACHABLE"
    VERDICT_DEAD_CODE = "DEAD_CODE_PRUNED"
    VERDICT_UNVERIFIED = "UNVERIFIED"

    VERDICT_CHOICES = [
        (VERDICT_REACHABLE, "Reachable (True Positive)"),
        (VERDICT_UNREACHABLE, "Unreachable (Proven Excluded)"),
        (VERDICT_DEAD_CODE, "Dead Code (Pruned)"),
        (VERDICT_UNVERIFIED, "Unverified (Insufficient Evidence)"),
    ]

    report = models.ForeignKey(
        ProjectReachabilityReport,
        on_delete=models.CASCADE,
        related_name="findings",
    )
    cve_id = models.CharField(max_length=100, db_index=True)
    package_name = models.CharField(max_length=255)
    package_version = models.CharField(max_length=100, blank=True, default="")
    vulnerable_symbol = models.CharField(max_length=255, blank=True, default="")

    # Intermediate Layer Evaluation States
    layer1_scope = models.CharField(max_length=50, default="UNKNOWN")   # RUNTIME, TEST_ONLY, DEV_ONLY, PROVIDED, SYSTEM, BUILD_ONLY, UNVERIFIED
    layer1_metadata = models.JSONField(default=dict, blank=True)
    layer2_import = models.CharField(max_length=50, default="UNKNOWN")  # IMPORTED, NOT_IMPORTED, UNVERIFIED, SKIPPED_TEST_SCOPE
    layer2_metadata = models.JSONField(default=dict, blank=True)
    layer3_call = models.CharField(max_length=50, default="UNKNOWN")    # CALLED, NOT_CALLED, UNVERIFIED, SKIPPED_*

    verdict = models.CharField(
        max_length=30, choices=VERDICT_CHOICES, default=VERDICT_UNVERIFIED, db_index=True
    )
    call_chain = models.JSONField(default=list, blank=True)
    call_chain_string = models.TextField(blank=True, default="")
    evidence = models.TextField(blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "cve_reachability_findings"
        indexes = [
            models.Index(fields=["report", "cve_id"]),
            models.Index(fields=["verdict"]),
        ]

    def __str__(self):
        return f"{self.cve_id} in {self.package_name}: {self.verdict}"
