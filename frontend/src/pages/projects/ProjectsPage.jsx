import React, { useState, useEffect, useCallback } from "react";
import graphService from "../../services/dependency-graph/graphService";
import ProjectSearchBar from "./components/ProjectSearchBar";
import ProjectTable from "./components/ProjectTable";
import ProjectPagination from "./components/ProjectPagination";
import ImportProjectsModal from "./components/ImportProjectsModal";
import { LoadingState } from "../../components/common/LoadingState";
import { ErrorState } from "../../components/common/ErrorState";
import { EmptyState } from "../../components/common/EmptyState";
import { Boxes, CheckCircle2, AlertCircle, Info, X } from "lucide-react";

export function ProjectsPage() {
  const [projects, setProjects] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [ecosystem, setEcosystem] = useState("ALL");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [importing, setImporting] = useState(false);
  const [notification, setNotification] = useState(null);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [deletingId, setDeletingId] = useState(null);

  const loadProjects = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await graphService.getProjects({
        page: currentPage,
        pageSize,
        ecosystem,
        search,
      });
      setProjects(data.results || []);
      setTotalCount(data.count || data.results?.length || 0);
    } catch (err) {
      setError(err.message || "Failed to load project inventory");
    } finally {
      setLoading(false);
    }
  }, [currentPage, pageSize, ecosystem, search]);

  useEffect(() => {
    loadProjects();
  }, [loadProjects]);

  // When search or filter changes, reset to page 1
  const handleEcosystemChange = (newEco) => {
    setEcosystem(newEco);
    setCurrentPage(1);
  };

  const handleSearchChange = (newQuery) => {
    setSearch(newQuery);
    setCurrentPage(1);
  };

  const handleImportBatch = async ({ count, ecosystem: targetEco }) => {
    if (importing) return;
    setImporting(true);
    setNotification(null);

    try {
      const result = await graphService.importProjects(count, targetEco);
      const importedCount = result.imported_count ?? (result.project ? 1 : 0);

      if (result.is_end_of_dataset && importedCount === 0) {
        setNotification({
          type: "info",
          message:
            result.message ||
            `All eligible ${targetEco !== "ALL" ? targetEco : ""} projects in the dataset have already been scanned.`,
        });
      } else {
        const skippedDuplicates = result.skipped_existing || 0;
        const skippedInfo =
          skippedDuplicates > 0
            ? ` (${skippedDuplicates} existing duplicate${skippedDuplicates > 1 ? "s" : ""} skipped)`
            : "";
        setNotification({
          type: "success",
          message:
            result.message ||
            `Successfully imported ${importedCount} ${targetEco !== "ALL" ? targetEco : ""} project${importedCount !== 1 ? "s" : ""}${skippedInfo}.`,
        });
        // Refresh project list using current fetching mechanism
        await loadProjects();
      }
    } catch (err) {
      const errMsg =
        err.response?.data?.error ||
        err.response?.data?.message ||
        err.message ||
        "Failed to import projects from dataset";
      setNotification({
        type: "error",
        message: errMsg,
      });
    } finally {
      setImporting(false);
    }
  };

  const handleDeleteProject = async (proj) => {
    if (deletingId) return;
    setDeletingId(proj.id);
    setNotification(null);
    try {
      const res = await graphService.deleteProject(proj.id);
      setNotification({
        type: "success",
        message: res.message || `Removed project '${proj.project_name}' from database.`,
      });
      await loadProjects();
    } catch (err) {
      setNotification({
        type: "error",
        message:
          err.response?.data?.error ||
          err.message ||
          `Failed to remove '${proj.project_name}'.`,
      });
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Feedback Banner for Import Actions */}
      {notification && (
        <div
          className={`flex items-start justify-between gap-3 p-3.5 rounded-xl border text-xs transition-all ${
            notification.type === "success"
              ? "bg-emerald-50 border-emerald-200 text-emerald-800"
              : notification.type === "error"
              ? "bg-rose-50 border-rose-200 text-rose-800"
              : "bg-blue-50 border-blue-200 text-blue-800"
          }`}
        >
          <div className="flex items-center gap-2">
            {notification.type === "success" ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
            ) : notification.type === "error" ? (
              <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
            ) : (
              <Info className="w-4 h-4 text-blue-600 shrink-0" />
            )}
            <span className="font-medium">{notification.message}</span>
          </div>
          <button
            onClick={() => setNotification(null)}
            className="text-slate-400 hover:text-slate-600 p-0.5 rounded transition-colors shrink-0"
            title="Dismiss message"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Filter and Search Bar with Batch Import */}
      <ProjectSearchBar
        searchQuery={search}
        onSearchChange={handleSearchChange}
        selectedEcosystem={ecosystem}
        onEcosystemChange={handleEcosystemChange}
        onRefresh={loadProjects}
        loading={loading}
        onImportBatch={handleImportBatch}
        importing={importing}
        onOpenImportModal={() => setImportModalOpen(true)}
      />

      <ImportProjectsModal
        isOpen={importModalOpen}
        onClose={() => setImportModalOpen(false)}
        onImportSuccess={loadProjects}
      />

      {/* Content State */}
      {loading ? (
        <LoadingState message="Loading projects from PostgreSQL..." />
      ) : error ? (
        <ErrorState message={error} onRetry={loadProjects} />
      ) : projects.length === 0 ? (
        <EmptyState
          title="No Projects Found"
          description={
            search || ecosystem !== "ALL"
              ? "No projects matched your search criteria. Try modifying your filters."
              : "No projects exist in the database yet. Run the import command to ingest projects."
          }
          icon={Boxes}
        />
      ) : (
        <div className="space-y-4">
          <ProjectTable
            projects={projects}
            onDeleteProject={handleDeleteProject}
            deletingId={deletingId}
          />
          <ProjectPagination
            currentPage={currentPage}
            totalCount={totalCount}
            pageSize={pageSize}
            onPageChange={(newPage) => setCurrentPage(newPage)}
            // onPageSizeChange={(newSize) => {
            //   setPageSize(newSize);
            //   setCurrentPage(1);
            // }}
          />
        </div>
      )}
    </div>
  );
}

export default ProjectsPage;
