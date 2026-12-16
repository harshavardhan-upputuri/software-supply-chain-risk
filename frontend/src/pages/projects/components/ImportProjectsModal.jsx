import React, { useState, useRef } from "react";
import { Link } from "react-router-dom";
import {
  GitBranch,
  FileSpreadsheet,
  Upload,
  CheckCircle2,
  AlertCircle,
  SkipForward,
  Network,
  ShieldCheck,
} from "lucide-react";
import { Modal } from "../../../components/common/Modal";
import { Button } from "../../../components/common/Button";
import graphService from "../../../services/dependency-graph/graphService";

export function ImportProjectsModal({ isOpen, onClose, onImportSuccess }) {
  const [activeTab, setActiveTab] = useState("github");
  const [repoUrl, setRepoUrl] = useState("");
  const [selectedFile, setSelectedFile] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [githubResult, setGithubResult] = useState(null);
  const [excelResult, setExcelResult] = useState(null);
  const [batchProgress, setBatchProgress] = useState(null);
  const stopRequestedRef = useRef(false);

  const resetFeedback = () => {
    setError(null);
    setGithubResult(null);
    setExcelResult(null);
    setBatchProgress(null);
  };

  const handleTabChange = (tab) => {
    if (submitting) return;
    setActiveTab(tab);
    resetFeedback();
  };

  const handleGitHubSubmit = async (e) => {
    e.preventDefault();
    if (!repoUrl.trim() || submitting) return;
    setSubmitting(true);
    resetFeedback();

    try {
      const data = await graphService.importGitHubProject(repoUrl.trim());
      setGithubResult(data);
      if (data.status === "imported" && onImportSuccess) {
        onImportSuccess();
      }
    } catch (err) {
      setError(
        err.response?.data?.error ||
          err.message ||
          "Failed to import GitHub repository."
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleExcelSubmit = async (e) => {
    e.preventDefault();
    if (!selectedFile || submitting) return;
    setSubmitting(true);
    stopRequestedRef.current = false;
    resetFeedback();

    try {
      const parsed = await graphService.parseExcelProjects(selectedFile);
      const items = parsed.items || [];
      let imported = 0;
      let skipped = 0;
      let failed = 0;
      const results = [];

      items.forEach((it) => {
        if (it.status === "skipped_duplicate") {
          skipped += 1;
          results.push({ ...it, projects: [] });
        } else if (it.status === "failed") {
          failed += 1;
          results.push({ ...it, projects: [] });
        }
      });

      const pendingItems = items.filter((it) => it.status === "pending");
      setBatchProgress({ current: 0, total: pendingItems.length, currentUrl: "" });
      setExcelResult({
        summary: { total_rows: parsed.total_rows || items.length, imported, skipped_duplicate: skipped, failed },
        results: [...results],
      });

      // Process 1 repo at a time with 45s per-repo timeout so Django dev server stays responsive
      const CONCURRENCY = 1;
      let completedCount = 0;
      for (let i = 0; i < pendingItems.length; i += CONCURRENCY) {
        if (stopRequestedRef.current) break;
        const chunk = pendingItems.slice(i, i + CONCURRENCY);
        setBatchProgress({
          current: completedCount,
          total: pendingItems.length,
          currentUrl: chunk.map((c) => c.url.replace("https://github.com/", "")).join(", "),
        });

        await Promise.all(
          chunk.map(async (item) => {
            if (stopRequestedRef.current) return;
            try {
              const res = await graphService.importGitHubProject(item.url, 45000);
              if (res.status === "skipped_duplicate") {
                skipped += 1;
                results.push({
                  row: item.row,
                  url: item.url,
                  status: "skipped_duplicate",
                  projects: [],
                  error: res.message || "Skipped duplicate.",
                });
              } else {
                imported += 1;
                results.push({
                  row: item.row,
                  url: item.url,
                  status: "imported",
                  projects: res.projects || [],
                  error: null,
                });
              }
            } catch (err) {
              failed += 1;
              results.push({
                row: item.row,
                url: item.url,
                status: "failed",
                projects: [],
                error: err.response?.data?.error || err.message || "Timed out or failed.",
              });
            } finally {
              completedCount += 1;
            }
          })
        );

        setBatchProgress({
          current: completedCount,
          total: pendingItems.length,
          currentUrl: "",
        });
        setExcelResult({
          summary: {
            total_rows: parsed.total_rows || items.length,
            imported,
            skipped_duplicate: skipped,
            failed,
          },
          results: [...results].sort((a, b) => a.row - b.row),
        });
      }

      if (imported > 0 && onImportSuccess) {
        onImportSuccess();
      }
    } catch (err) {
      setError(
        err.response?.data?.error ||
          err.message ||
          "Failed to process uploaded spreadsheet."
      );
    } finally {
      setSubmitting(false);
    }
  };

  const renderProjectQuickLinks = (projects = []) => {
    if (!projects.length) return null;
    return (
      <div className="mt-3 space-y-2">
        {projects.map((proj) => (
          <div
            key={proj.id}
            className="flex flex-wrap items-center justify-between gap-2 p-2.5 bg-white border border-slate-200 rounded-lg text-xs"
          >
            <div>
              <span className="font-semibold text-slate-900">{proj.project_name}</span>
              <span className="ml-2 px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-medium">
                {proj.ecosystem}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <Link
                to={`/projects/${proj.id}/graph`}
                onClick={onClose}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-blue-50 text-blue-700 hover:bg-blue-100 font-medium transition-colors"
              >
                <Network className="w-3.5 h-3.5" />
                Dependency Graph
              </Link>
              <Link
                to={`/projects/${proj.id}`}
                onClick={onClose}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-emerald-50 text-emerald-700 hover:bg-emerald-100 font-medium transition-colors"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Reachability
              </Link>
            </div>
          </div>
        ))}
      </div>
    );
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Import Projects from GitHub"
      maxWidth="max-w-2xl"
      loading={submitting}
    >
      <div className="space-y-4">
        {/* Tabs */}
        <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-lg">
          <button
            type="button"
            onClick={() => handleTabChange("github")}
            className={`flex-1 flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-all ${
              activeTab === "github"
                ? "bg-white text-slate-900 shadow-xs"
                : "text-slate-500 hover:text-slate-800"
            }`}
          >
            <GitBranch className="w-4 h-4" />
            Paste GitHub URL
          </button>
          <button
            type="button"
            onClick={() => handleTabChange("excel")}
            className={`flex-1 flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold transition-all ${
              activeTab === "excel"
                ? "bg-white text-slate-900 shadow-xs"
                : "text-slate-500 hover:text-slate-800"
            }`}
          >
            <FileSpreadsheet className="w-4 h-4" />
            Upload Excel Sheet
          </button>
        </div>

        {/* Error Banner */}
        {error && (
          <div className="flex items-start gap-2 p-3 rounded-lg bg-rose-50 border border-rose-200 text-rose-800 text-xs">
            <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {/* Tab 1: Single GitHub URL */}
        {activeTab === "github" && (
          <form onSubmit={handleGitHubSubmit} className="space-y-3">
            <div>
              <label
                htmlFor="github-url-input"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                GitHub Repository URL
              </label>
              <input
                id="github-url-input"
                type="text"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/owner/repo"
                disabled={submitting}
                className="w-full px-3 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-1 focus:ring-blue-500 focus:bg-white text-slate-800"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Resolves root and sub-module <code>pom.xml</code>, <code>requirements.txt</code>, and{" "}
                <code>pyproject.toml</code> manifests.
              </p>
            </div>

            <div className="flex justify-end">
              <Button
                type="submit"
                variant="primary"
                size="sm"
                icon={GitBranch}
                loading={submitting}
                disabled={!repoUrl.trim() || submitting}
              >
                Import Repository
              </Button>
            </div>

            {githubResult && (
              <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs">
                <div className="flex items-center gap-2 font-semibold">
                  <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                  <span>{githubResult.message}</span>
                </div>
                {githubResult.manifests_found?.length > 0 && (
                  <p className="mt-1 text-[11px] text-emerald-700">
                    Manifests: {githubResult.manifests_found.join(", ")}
                  </p>
                )}
                {renderProjectQuickLinks(githubResult.projects)}
              </div>
            )}
          </form>
        )}

        {/* Tab 2: Excel / CSV Upload */}
        {activeTab === "excel" && (
          <form onSubmit={handleExcelSubmit} className="space-y-3">
            <div>
              <label
                htmlFor="excel-file-input"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Upload <code>.xlsx</code> or <code>.csv</code> File
              </label>
              <input
                id="excel-file-input"
                type="file"
                accept=".xlsx,.csv"
                disabled={submitting}
                onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                className="block w-full text-xs text-slate-600 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-blue-50 file:text-blue-700 hover:file:bg-blue-100 border border-slate-200 rounded-lg bg-slate-50 cursor-pointer"
              />
              <p className="mt-1 text-[11px] text-slate-500">
                Include a column of GitHub repository URLs (e.g., <code>repo_url</code>). Duplicates and malformed rows are skipped automatically.
              </p>
            </div>

            <div className="flex justify-end gap-2">
              {submitting && (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    stopRequestedRef.current = true;
                  }}
                >
                  Stop Batch
                </Button>
              )}
              <Button
                type="submit"
                variant="primary"
                size="sm"
                icon={Upload}
                loading={submitting}
                disabled={!selectedFile || submitting}
              >
                Upload & Import
              </Button>
            </div>

            {batchProgress && submitting && (
              <div className="p-2.5 rounded-lg bg-blue-50 border border-blue-200 text-xs text-blue-800 space-y-1.5">
                <div className="flex items-center justify-between font-medium">
                  <span>
                    Importing {batchProgress.current} / {batchProgress.total} repositories...
                  </span>
                  <span>
                    {batchProgress.total > 0
                      ? Math.round((batchProgress.current / batchProgress.total) * 100)
                      : 100}
                    %
                  </span>
                </div>
                <div className="w-full h-1.5 bg-blue-200 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-600 transition-all duration-300"
                    style={{
                      width: `${
                        batchProgress.total > 0
                          ? (batchProgress.current / batchProgress.total) * 100
                          : 100
                      }%`,
                    }}
                  />
                </div>
                {batchProgress.currentUrl && (
                  <div className="text-[11px] text-blue-600 truncate font-mono">
                    Fetching: {batchProgress.currentUrl}
                  </div>
                )}
              </div>
            )}

            {excelResult && (
              <div className="space-y-3">
                <div className="grid grid-cols-3 gap-2 text-center text-xs">
                  <div className="p-2 rounded-lg bg-emerald-50 border border-emerald-200">
                    <div className="font-bold text-emerald-700 text-sm">
                      {excelResult.summary?.imported ?? 0}
                    </div>
                    <div className="text-emerald-700">Imported</div>
                  </div>
                  <div className="p-2 rounded-lg bg-amber-50 border border-amber-200">
                    <div className="font-bold text-amber-700 text-sm">
                      {excelResult.summary?.skipped_duplicate ?? 0}
                    </div>
                    <div className="text-amber-700">Skipped / Dup</div>
                  </div>
                  <div className="p-2 rounded-lg bg-rose-50 border border-rose-200">
                    <div className="font-bold text-rose-700 text-sm">
                      {excelResult.summary?.failed ?? 0}
                    </div>
                    <div className="text-rose-700">Failed</div>
                  </div>
                </div>

                {excelResult.results?.length > 0 && (
                  <div className="max-h-56 overflow-y-auto border border-slate-200 rounded-lg divide-y divide-slate-100 text-xs">
                    {excelResult.results.map((item) => (
                      <div key={`${item.row}-${item.url}`} className="p-2.5 flex flex-col gap-1 bg-white">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-slate-700 truncate">
                            Row {item.row}: {item.url}
                          </span>
                          {item.status === "imported" ? (
                            <span className="inline-flex items-center gap-1 text-emerald-700 font-medium shrink-0">
                              <CheckCircle2 className="w-3.5 h-3.5" /> Imported
                            </span>
                          ) : item.status === "skipped_duplicate" ? (
                            <span className="inline-flex items-center gap-1 text-amber-700 font-medium shrink-0">
                              <SkipForward className="w-3.5 h-3.5" /> Skipped
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-rose-700 font-medium shrink-0">
                              <AlertCircle className="w-3.5 h-3.5" /> Failed
                            </span>
                          )}
                        </div>
                        {item.error && (
                          <span className="text-[11px] text-slate-500">{item.error}</span>
                        )}
                        {item.projects?.length > 0 && renderProjectQuickLinks(item.projects)}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </form>
        )}
      </div>
    </Modal>
  );
}

export default ImportProjectsModal;
