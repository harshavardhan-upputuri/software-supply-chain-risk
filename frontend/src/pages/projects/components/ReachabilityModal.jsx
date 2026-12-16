import React, { useState, useEffect, useCallback } from "react";
import { Link } from "react-router-dom";
import {
  X,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  FileCode2,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Target,
  Sparkles,
  Info,
  Network,
  CheckCircle2,
} from "lucide-react";
import graphService from "../../../services/dependency-graph/graphService";
import { EcosystemBadge } from "../../../components/common/Badge";

const VERDICT_CONFIG = {
  REACHABLE: {
    label: "REACHABLE",
    badgeClass: "bg-emerald-100 text-emerald-800 border border-emerald-200",
    rowClass: "bg-emerald-50/25",
    description:
      "Proven Reachable — execution path confirmed from an entry point to the vulnerable sink.",
  },
  UNREACHABLE: {
    label: "UNREACHABLE",
    badgeClass: "bg-rose-100 text-rose-800 border border-rose-200",
    rowClass: "",
    description:
      "Proven Unreachable — excluded by reliable test scope, unused direct dependency, or verified sink absence.",
  },
  DEAD_CODE_PRUNED: {
    label: "DEAD CODE PRUNED",
    badgeClass: "bg-blue-100 text-blue-800 border border-blue-200",
    rowClass: "",
    description:
      "Dead Code Pruned — vulnerable call site exists in code, but no path connects from identified entry points in a verified call graph.",
  },
  UNVERIFIED: {
    label: "UNVERIFIED",
    badgeClass: "bg-amber-100 text-amber-800 border border-amber-300",
    rowClass: "bg-amber-50/20",
    description:
      "Unverified — analysis evidence is insufficient or incomplete; excluded from proven pruning counts and ratios.",
  },
};

export function ReachabilityModal({ isOpen, onClose, project }) {
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState("ALL"); // ALL, REACHABLE, UNREACHABLE, DEAD_CODE_PRUNED, UNVERIFIED
  const [expandedRow, setExpandedRow] = useState(null);
  const [refreshing, setRefreshing] = useState(false);
  const [liveStatus, setLiveStatus] = useState(null);
  const [hasGraph, setHasGraph] = useState(Boolean(project?.has_graph));
  const [vulnStatus, setVulnStatus] = useState(project?.vulnerability_status || "not_analyzed");
  const [prereqBusy, setPrereqBusy] = useState(""); // "graph" | "vuln" | ""

  useEffect(() => {
    setHasGraph(Boolean(project?.has_graph));
    setVulnStatus(project?.vulnerability_status || "not_analyzed");
  }, [project]);

  const prerequisitesMet = hasGraph && vulnStatus !== "not_analyzed";

  useEffect(() => {
    if (!isOpen || !project?.id || (!loading && !refreshing)) {
      return undefined;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const status = await graphService.getReachabilityStatus(project.id);
        if (!cancelled) setLiveStatus(status);
      } catch (_) {}
    };
    poll();
    const timer = setInterval(poll, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isOpen, project?.id, loading, refreshing]);

  const fetchAnalysis = useCallback(
    async (forceRefresh = false) => {
      if (!project?.id) return;
      if (forceRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);

      try {
        const result = await graphService.analyzeReachability(project.id, forceRefresh);
        setData(result);
      } catch (err) {
        // If timed out or aborted, check if the backend completed the analysis in the background
        try {
          const cached = await graphService.getReachability(project.id);
          if (cached && cached.status === "COMPLETED") {
            setData(cached);
            return;
          }
        } catch (_) {}

        const msg =
          err.response?.data?.error ||
          err.message ||
          "Failed to run reachability analysis.";
        setError(msg);
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [project?.id]
  );

  useEffect(() => {
    if (isOpen && project) {
      setData(null);
      setError(null);
      setFilter("ALL");
      setExpandedRow(null);
      if (project.has_graph && project.vulnerability_status !== "not_analyzed") {
        fetchAnalysis(false);
      }
    }
  }, [isOpen, project, fetchAnalysis]);

  const handleBuildGraphPrereq = async () => {
    if (!project?.id || prereqBusy) return;
    setPrereqBusy("graph");
    setError(null);
    try {
      await graphService.buildDependencyGraph(project.id, false);
      setHasGraph(true);
    } catch (err) {
      setError(err.response?.data?.error || err.message || "Failed to build dependency graph.");
    } finally {
      setPrereqBusy("");
    }
  };

  const handleAnalyzeVulnsPrereq = async () => {
    if (!project?.id || prereqBusy || !hasGraph) return;
    setPrereqBusy("vuln");
    setError(null);
    try {
      const res = await graphService.analyzeVulnerabilities(project.id);
      const count = res?.summary?.vulnerable_packages_count || 0;
      setVulnStatus(count > 0 ? "vulnerable" : "safe");
      setPrereqBusy("");
      fetchAnalysis(false);
    } catch (err) {
      setError(err.response?.data?.error || err.message || "Failed to analyze OSV vulnerabilities.");
    } finally {
      setPrereqBusy("");
    }
  };

  if (!isOpen || !project) return null;

  const findings = data?.findings || [];
  const totalCount = data?.total_cves ?? findings.length;
  const reachableCount =
    data?.reachable_cves ?? findings.filter((f) => f.verdict === "REACHABLE").length;
  const unreachableCount =
    data?.unreachable_cves ?? findings.filter((f) => f.verdict === "UNREACHABLE").length;
  const deadCodeCount =
    data?.dead_code_pruned_cves ??
    findings.filter((f) => f.verdict === "DEAD_CODE_PRUNED").length;
  const unverifiedCount =
    data?.unverified_cves ??
    findings.filter(
      (f) => !["REACHABLE", "UNREACHABLE", "DEAD_CODE_PRUNED"].includes(f.verdict)
    ).length;
  const provenPrunedCount =
    data?.proven_pruned_cves ?? unreachableCount + deadCodeCount;
  const provenPruningRatio =
    data?.proven_pruning_ratio ??
    (totalCount > 0
      ? Number(((provenPrunedCount / totalCount) * 100).toFixed(1))
      : 0);
  const unverifiedRate =
    data?.unverified_rate ??
    (totalCount > 0 ? Number(((unverifiedCount / totalCount) * 100).toFixed(1)) : 0);

  const filteredFindings = findings.filter((f) => {
    const normalizedVerdict = VERDICT_CONFIG[f.verdict] ? f.verdict : "UNVERIFIED";
    if (filter === "ALL") return true;
    return normalizedVerdict === filter;
  });

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-slate-900/60 backdrop-blur-xs transition-opacity"
        onClick={onClose}
      />

      {/* Modal Card */}
      <div className="relative flex max-h-[90vh] w-full max-w-5xl flex-col rounded-2xl border border-slate-200 bg-white shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-100 bg-slate-50/70 px-6 py-4.5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-purple-100 text-purple-700 shadow-xs">
              <Target className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-slate-900">
                  CVE Reachability & False Positive Analysis
                </h2>
                <EcosystemBadge ecosystem={project.ecosystem} />
              </div>
              <p className="mt-0.5 text-xs text-slate-500 font-mono">
                {project.project_name}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => fetchAnalysis(true)}
              disabled={loading || refreshing || !prerequisitesMet}
              className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 shadow-xs transition-all hover:bg-slate-50 disabled:opacity-50"
              title="Force re-scan via GitHub API"
            >
              <RotateCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin text-purple-600" : ""}`} />
              <span>{refreshing ? "Scanning..." : "Re-analyze"}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-600 transition-colors"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {refreshing && (
            <div className="rounded-xl border border-purple-200 bg-purple-50/70 p-3.5 text-xs text-purple-900 space-y-2">
              <div className="flex items-center justify-between gap-2 font-semibold">
                <span>
                  {liveStatus?.stage || "Re-analyzing..."} — {liveStatus?.detail || "Scanning repository..."}
                </span>
                <span className="shrink-0 font-mono">
                  {liveStatus?.percent ?? 5}% ({liveStatus?.elapsed_s ?? 0}s
                  {liveStatus?.eta_s != null ? ` • ~${liveStatus.eta_s}s left` : ""})
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-purple-200">
                <div
                  className="h-full rounded-full bg-purple-600 transition-all duration-300"
                  style={{ width: `${liveStatus?.percent ?? 5}%` }}
                />
              </div>
            </div>
          )}
          {!prerequisitesMet && !loading && !data ? (
            <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-6 space-y-4">
              <div className="flex items-start gap-3">
                <AlertTriangle className="h-5 w-5 text-amber-600 shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-sm font-bold text-slate-900">
                    Complete Prerequisites Before Running Reachability
                  </h3>
                  <p className="mt-1 text-xs text-slate-600">
                    3-Layer Reachability needs a built dependency graph and OSV vulnerability scan first so it knows which CVEs to trace.
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="rounded-lg border border-slate-200 bg-white p-4 flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-bold text-slate-900">1. Dependency Graph</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      {hasGraph ? "Graph built & ready" : "Not built yet"}
                    </div>
                  </div>
                  {hasGraph ? (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2.5 py-1 rounded-full">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Done
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={handleBuildGraphPrereq}
                      disabled={Boolean(prereqBusy)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
                    >
                      <Network className="w-3.5 h-3.5" />
                      {prereqBusy === "graph" ? "Building..." : "Build Graph"}
                    </button>
                  )}
                </div>

                <div className="rounded-lg border border-slate-200 bg-white p-4 flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-bold text-slate-900">2. OSV Vulnerability Scan</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      {vulnStatus !== "not_analyzed" ? `Analyzed (${vulnStatus})` : "Not analyzed yet"}
                    </div>
                  </div>
                  {vulnStatus !== "not_analyzed" ? (
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2.5 py-1 rounded-full">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Done
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={handleAnalyzeVulnsPrereq}
                      disabled={!hasGraph || Boolean(prereqBusy)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      {prereqBusy === "vuln" ? "Scanning..." : "Analyze Vulns"}
                    </button>
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between pt-1">
                <Link
                  to={`/projects/${project.id}/graph`}
                  onClick={onClose}
                  className="text-xs font-medium text-blue-600 hover:underline"
                >
                  Or open Dependency Graph page →
                </Link>
              </div>
            </div>
          ) : loading ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <div className="relative flex h-16 w-16 items-center justify-center rounded-2xl bg-purple-50 text-purple-600">
                <Target className="h-8 w-8 animate-pulse" />
              </div>
              <h3 className="mt-4 text-sm font-semibold text-slate-900">
                {liveStatus?.stage || "Evaluating 3-Layer Reachability Pipeline..."}
              </h3>
              <p className="mt-1 text-xs text-slate-500 max-w-md">
                {liveStatus?.detail ||
                  "Querying GitHub repository file tree in RAM. Checking Layer 1 (Scope) ➔ Layer 2 (Imports) ➔ Layer 3 (Function Call Graph)."}
              </p>

              <div className="mt-5 w-full max-w-md space-y-2">
                <div className="flex items-center justify-between text-[11px] font-medium text-slate-600">
                  <span>Progress: {liveStatus?.percent ?? 5}%</span>
                  <span>
                    Elapsed: {liveStatus?.elapsed_s ?? 0}s
                    {liveStatus?.eta_s != null ? ` • Est. remaining: ~${liveStatus.eta_s}s` : " • Estimating time..."}
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100">
                  <div
                    className="h-full rounded-full bg-purple-600 transition-all duration-300"
                    style={{ width: `${liveStatus?.percent ?? 5}%` }}
                  />
                </div>
              </div>
            </div>
          ) : error ? (
            <div className="rounded-xl border border-rose-200 bg-rose-50 p-5 text-rose-800">
              <div className="flex items-start gap-3">
                <AlertTriangle className="h-5 w-5 text-rose-600 shrink-0 mt-0.5" />
                <div className="space-y-1 text-xs">
                  <div className="font-semibold text-sm text-rose-900">Reachability Check Failed</div>
                  <p>{error}</p>
                  <p className="text-rose-600 pt-1">
                    Tip: If hitting GitHub API rate limits, ensure your <code className="bg-rose-100 px-1 py-0.5 rounded font-mono">GITHUB_TOKEN</code> is set in <code className="bg-rose-100 px-1 py-0.5 rounded font-mono">backend/.env</code>.
                  </p>
                </div>
              </div>
            </div>
          ) : data?.status === "FAILED" || data?.error_message ? (
            <div className="rounded-xl border border-amber-200 bg-amber-50/90 p-6 text-amber-900 shadow-xs">
              <div className="flex items-start gap-3.5">
                <AlertTriangle className="h-6 w-6 text-amber-600 shrink-0 mt-0.5" />
                <div className="space-y-2.5 text-xs">
                  <div className="font-bold text-sm text-amber-950">
                    Repository Source Code Unavailable for Reachability Analysis
                  </div>
                  <p className="text-amber-800 leading-relaxed font-medium">
                    {data.error_message}
                  </p>
                  <div className="rounded-xl bg-white/90 border border-amber-200 p-4 text-[11px] text-slate-700 space-y-1.5 shadow-2xs">
                    <div className="font-bold text-slate-900">Why did this happen?</div>
                    <ul className="list-disc pl-4 space-y-1 text-slate-600">
                      <li>
                        <strong>Platform:</strong> This project is registered as <span className="font-mono font-bold text-purple-700">{project.project_type || "BITBUCKET"}</span> (not public GitHub).
                      </li>
                      <li>
                        <strong>Source Requirement:</strong> In-memory reachability analysis requires an accessible Git repository to read manifests, imports, and AST function calls.
                      </li>
                      <li>
                        <strong>VDGraph Baseline Intact:</strong> The baseline dependency graph and OSV vulnerability alerts (<span className="font-bold text-slate-900">{data.total_cves} CVEs</span>) remain fully functional in your Graph view.
                      </li>
                    </ul>
                  </div>
                </div>
              </div>
            </div>
          ) : data ? (
            <>
              {/* Executive Metrics Banner: Four Mutually Exclusive Verdict Counters + Proven Pruning Summary */}
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                  {/* Metric 1: Total CVEs */}
                  <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-3.5 shadow-2xs">
                    <div className="text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
                      Total CVEs
                    </div>
                    <div className="mt-1.5 text-2xl font-bold text-slate-800">
                      {totalCount}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">
                      Dependency baseline alerts
                    </div>
                  </div>

                  {/* Metric 2: Reachable (Green) */}
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-3.5 shadow-2xs">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-emerald-700 uppercase tracking-wider">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      <span>Reachable</span>
                    </div>
                    <div className="mt-1.5 text-2xl font-bold text-emerald-700">
                      {reachableCount}
                    </div>
                    <div className="mt-1 text-[11px] text-emerald-600 font-medium">
                      Proven call path
                    </div>
                  </div>

                  {/* Metric 3: Proven Unreachable (Red) */}
                  <div className="rounded-xl border border-rose-200 bg-rose-50/60 p-3.5 shadow-2xs">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-rose-700 uppercase tracking-wider">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>Unreachable</span>
                    </div>
                    <div className="mt-1.5 text-2xl font-bold text-rose-700">
                      {unreachableCount}
                    </div>
                    <div className="mt-1 text-[11px] text-rose-600 font-medium">
                      Proven excluded
                    </div>
                  </div>

                  {/* Metric 4: Dead Code Pruned (Blue) */}
                  <div className="rounded-xl border border-blue-200 bg-blue-50/60 p-3.5 shadow-2xs">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-blue-700 uppercase tracking-wider">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>Dead Code</span>
                    </div>
                    <div className="mt-1.5 text-2xl font-bold text-blue-700">
                      {deadCodeCount}
                    </div>
                    <div className="mt-1 text-[11px] text-blue-600 font-medium">
                      Pruned (unreachable caller)
                    </div>
                  </div>

                  {/* Metric 5: Unverified (Amber) */}
                  <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3.5 shadow-2xs">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold text-amber-800 uppercase tracking-wider">
                      <AlertTriangle className="h-3.5 w-3.5" />
                      <span>Unverified</span>
                    </div>
                    <div className="mt-1.5 text-2xl font-bold text-amber-800">
                      {unverifiedCount}
                    </div>
                    <div className="mt-1 text-[11px] text-amber-700 font-medium">
                      Insufficient evidence ({unverifiedRate}%)
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-indigo-200/80 bg-gradient-to-r from-indigo-50/70 to-blue-50/60 px-4 py-2.5 text-xs">
                  <div className="flex items-center gap-2 text-indigo-950 font-medium">
                    <Sparkles className="h-3.5 w-3.5 text-indigo-600" />
                    <span>
                      <strong>Proven Pruned (Unreachable + Dead Code):</strong>{" "}
                      {provenPrunedCount} / {totalCount} CVEs ({provenPruningRatio}%)
                    </span>
                  </div>
                  <div className="text-[11px] text-amber-800 font-medium">
                    {unverifiedCount} Unverified finding{unverifiedCount === 1 ? "" : "s"} excluded from pruning metrics
                  </div>
                </div>
              </div>

              {/* Filter Tabs & Subtitle */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setFilter("ALL")}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                      filter === "ALL"
                        ? "bg-slate-900 text-white shadow-xs"
                        : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                    }`}
                  >
                    All Findings ({totalCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilter("REACHABLE")}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                      filter === "REACHABLE"
                        ? "bg-emerald-600 text-white shadow-xs"
                        : "bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                    }`}
                  >
                    Reachable ({reachableCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilter("UNREACHABLE")}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                      filter === "UNREACHABLE"
                        ? "bg-rose-600 text-white shadow-xs"
                        : "bg-rose-50 text-rose-700 hover:bg-rose-100"
                    }`}
                  >
                    Unreachable ({unreachableCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilter("DEAD_CODE_PRUNED")}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                      filter === "DEAD_CODE_PRUNED"
                        ? "bg-blue-600 text-white shadow-xs"
                        : "bg-blue-50 text-blue-700 hover:bg-blue-100"
                    }`}
                  >
                    Dead Code ({deadCodeCount})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilter("UNVERIFIED")}
                    className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                      filter === "UNVERIFIED"
                        ? "bg-amber-600 text-white shadow-xs"
                        : "bg-amber-50 text-amber-800 hover:bg-amber-100"
                    }`}
                  >
                    Unverified ({unverifiedCount})
                  </button>
                </div>

                <div className="text-xs text-slate-400">
                  Scanned <span className="font-semibold text-slate-600">{data.scanned_files_count}</span> files via GitHub API in memory
                </div>
              </div>

              {/* Detailed Findings Table */}
              {filteredFindings.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-200 p-8 text-center text-xs text-slate-500">
                  No CVE findings match the selected filter.
                </div>
              ) : (
                <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xs">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-100 bg-slate-50 font-semibold text-slate-600 uppercase tracking-wider text-[11px]">
                        <tr>
                          <th className="px-4 py-3">CVE ID</th>
                          <th className="px-4 py-3">Package</th>
                          <th className="px-3 py-3 text-center">Layer 1: Scope</th>
                          <th className="px-3 py-3 text-center">Layer 2: Import</th>
                          <th className="px-3 py-3 text-center">Layer 3: Call</th>
                          <th className="px-4 py-3 text-center">Verdict</th>
                          <th className="px-4 py-3 text-right">Evidence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 text-slate-700">
                        {filteredFindings.map((finding, idx) => {
                          const rowKey = `${finding.cve_id}-${finding.package_name}-${finding.package_version || ""}-${idx}`;
                          const isExpanded = expandedRow === rowKey;
                          const normalizedVerdict = VERDICT_CONFIG[finding.verdict]
                            ? finding.verdict
                            : "UNVERIFIED";
                          const verdictMeta = VERDICT_CONFIG[normalizedVerdict];

                          return (
                            <React.Fragment key={rowKey}>
                              <tr
                                className={`transition-colors hover:bg-slate-50/70 ${verdictMeta.rowClass}`}
                              >
                                <td className="px-4 py-3.5 font-semibold text-slate-900">
                                  <a
                                    href={`https://osv.dev/vulnerability/${finding.cve_id}`}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="inline-flex items-center gap-1 text-blue-600 hover:underline"
                                  >
                                    <span>{finding.cve_id}</span>
                                    <ExternalLink className="h-3 w-3" />
                                  </a>
                                </td>
                                <td className="px-4 py-3.5">
                                  <div className="font-medium text-slate-900">
                                    {finding.package_name}
                                  </div>
                                  {finding.package_version && (
                                    <div className="text-[11px] text-slate-400 font-mono">
                                      v{finding.package_version}
                                    </div>
                                  )}
                                </td>

                                {/* Layer 1: Scope */}
                                <td className="px-3 py-3.5 text-center">
                                  <span
                                    className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold ${
                                      finding.layer1_scope === "RUNTIME"
                                        ? "bg-emerald-50 text-emerald-700 border border-emerald-200"
                                        : finding.layer1_scope === "PROVIDED"
                                        ? "bg-sky-50 text-sky-700 border border-sky-200"
                                        : finding.layer1_scope === "UNVERIFIED"
                                        ? "bg-amber-50 text-amber-800 border border-amber-200"
                                        : "bg-slate-100 text-slate-600 border border-slate-200"
                                    }`}
                                  >
                                    {finding.layer1_scope}
                                  </span>
                                </td>

                                {/* Layer 2: Import */}
                                <td className="px-3 py-3.5 text-center">
                                  <span
                                    className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold ${
                                      finding.layer2_import === "IMPORTED"
                                        ? "bg-purple-50 text-purple-700 border border-purple-200"
                                        : finding.layer2_import === "NOT_IMPORTED"
                                        ? "bg-slate-100 text-slate-600 border border-slate-200"
                                        : finding.layer2_import === "UNVERIFIED"
                                        ? "bg-amber-50 text-amber-800 border border-amber-200"
                                        : "bg-slate-50 text-slate-400 border border-slate-200"
                                    }`}
                                  >
                                    {finding.layer2_import}
                                  </span>
                                </td>

                                {/* Layer 3: Call */}
                                <td className="px-3 py-3.5 text-center">
                                  <span
                                    className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold ${
                                      finding.layer3_call === "CALLED"
                                        ? normalizedVerdict === "DEAD_CODE_PRUNED"
                                          ? "bg-blue-50 text-blue-700 border border-blue-200"
                                          : "bg-emerald-50 text-emerald-700 border border-emerald-200 font-bold"
                                        : finding.layer3_call === "NOT_CALLED"
                                        ? "bg-slate-100 text-slate-600 border border-slate-200"
                                        : finding.layer3_call === "UNVERIFIED" ||
                                          finding.layer3_call === "SKIPPED_UNVERIFIED"
                                        ? "bg-amber-50 text-amber-800 border border-amber-200"
                                        : "bg-slate-50 text-slate-400 border border-slate-200"
                                    }`}
                                  >
                                    {finding.layer3_call}
                                  </span>
                                </td>

                                {/* Final Verdict */}
                                <td className="px-4 py-3.5 text-center">
                                  <span
                                    className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-bold ${verdictMeta.badgeClass}`}
                                  >
                                    {normalizedVerdict === "REACHABLE" ? (
                                      <ShieldAlert className="h-3 w-3" />
                                    ) : normalizedVerdict === "UNREACHABLE" ||
                                      normalizedVerdict === "DEAD_CODE_PRUNED" ? (
                                      <ShieldCheck className="h-3 w-3" />
                                    ) : (
                                      <AlertTriangle className="h-3 w-3" />
                                    )}
                                    <span>{verdictMeta.label}</span>
                                  </span>
                                </td>

                                {/* Expand/Evidence Button */}
                                <td className="px-4 py-3.5 text-right">
                                  <button
                                    type="button"
                                    onClick={() => setExpandedRow(isExpanded ? null : rowKey)}
                                    className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-800 text-xs font-medium"
                                  >
                                    <span>Details</span>
                                    {isExpanded ? (
                                      <ChevronUp className="h-3.5 w-3.5" />
                                    ) : (
                                      <ChevronDown className="h-3.5 w-3.5" />
                                    )}
                                  </button>
                                </td>
                              </tr>

                              {/* Expanded Evidence Row */}
                              {isExpanded && (
                                <tr className="bg-slate-50/60">
                                  <td colSpan={7} className="px-6 py-4">
                                    <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 text-xs shadow-2xs">
                                      {/* Header */}
                                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
                                        <div className="flex items-center gap-2 font-bold text-slate-800">
                                          <FileCode2 className="h-4 w-4 text-purple-600" />
                                          <span>Static Reachability Analysis Evidence</span>
                                        </div>
                                        {finding.vulnerable_symbol && (
                                          <div className="text-[11px] text-slate-500">
                                            Target Sink Symbol: <code className="bg-purple-50 text-purple-700 px-1.5 py-0.5 rounded font-mono font-semibold border border-purple-200">{finding.vulnerable_symbol}</code>
                                          </div>
                                        )}
                                      </div>

                                      <div className="rounded-lg border border-slate-200/80 bg-slate-50/80 px-3 py-2 text-[11px] text-slate-700">
                                        {verdictMeta.description}
                                      </div>

                                      {/* Visual Call Chain Certificate (if reachable or multi-hop path exists) */}
                                      {finding.call_chain && finding.call_chain.length > 0 ? (
                                        <div className="rounded-lg border border-purple-200 bg-purple-50/40 p-3 space-y-2">
                                          <div className="flex items-center gap-1.5 text-xs font-bold text-purple-900">
                                            <span className="flex h-2 w-2 rounded-full bg-purple-600 animate-pulse"></span>
                                            <span>Inter-Procedural Call Chain Certificate:</span>
                                          </div>
                                          <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[11px]">
                                            {finding.call_chain.map((hop, hIdx) => (
                                              <React.Fragment key={hIdx}>
                                                <div className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-slate-800 shadow-2xs">
                                                  <span className="font-bold text-purple-600">
                                                    {hop.is_entry_point ? "[Entry Point]" : `[Step ${hop.step}]`}
                                                  </span>
                                                  <span className="font-semibold">{hop.function}()</span>
                                                  <span className="text-[10px] text-slate-400">({hop.file.split("/").pop()}:{hop.line})</span>
                                                </div>
                                                {hIdx < finding.call_chain.length - 1 && (
                                                  <span className="text-purple-400 font-bold">➔</span>
                                                )}
                                              </React.Fragment>
                                            ))}
                                            {/* Sink call node */}
                                            {finding.call_chain[finding.call_chain.length - 1]?.sink_symbol && (
                                              <>
                                                <span className="text-purple-400 font-bold">➔</span>
                                                <div className="flex items-center gap-1.5 rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1 text-rose-900 font-bold shadow-2xs">
                                                  <span className="text-rose-600">[Vulnerable Sink]</span>
                                                  <span>{finding.call_chain[finding.call_chain.length - 1].sink_symbol}()</span>
                                                  <span className="text-[10px] text-rose-500 font-normal">
                                                    (line {finding.call_chain[finding.call_chain.length - 1].sink_call_line})
                                                  </span>
                                                </div>
                                              </>
                                            )}
                                          </div>
                                        </div>
                                      ) : null}

                                      {/* Textual Scientific Evidence */}
                                      <div className="rounded-lg bg-slate-50 border border-slate-100 p-2.5">
                                        <div className="text-[11px] text-slate-700 font-mono leading-relaxed break-all">
                                          {finding.evidence || "No call or import evidence found."}
                                        </div>
                                      </div>
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          ) : null}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-100 bg-slate-50/60 px-6 py-3 text-xs text-slate-400">
          <div className="flex items-center gap-1.5">
            <Info className="h-3.5 w-3.5 text-slate-400" />
            <span>
              {data?.is_cached ? "Serving from PostgreSQL cache." : "Analysis freshly computed & cached."}
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-200 bg-white px-4 py-1.5 text-xs font-semibold text-slate-700 shadow-xs hover:bg-slate-50 transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

export default ReachabilityModal;
