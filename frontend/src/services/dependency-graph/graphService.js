/** Service for project and dependency graph API calls */
import apiClient from "../api";

export const graphService = {
  /**
   * Fetch paginated projects with optional ecosystem and search filters
   */
  async getProjects({ page = 1, pageSize = 20, ecosystem = null, search = "" } = {}) {
    const params = { page, page_size: pageSize };
    if (ecosystem && ecosystem !== "ALL") {
      params.ecosystem = ecosystem;
    }
    if (search && search.trim()) {
      params.search = search.trim();
    }
    const response = await apiClient.get("/projects/", { params });
    return response.data;
  },

  /**
   * Fetch a single project with its metadata and original packages
   */
  async getProject(id) {
    const response = await apiClient.get(`/projects/${id}/`);
    return response.data;
  },

  /**
   * Delete a project and its cascaded dependency graph/reports from the database
   */
  async deleteProject(id) {
    const response = await apiClient.delete(`/projects/${id}/`);
    return response.data;
  },

  /**
   * Trigger construction of dependency graph for a project
   */
  async buildDependencyGraph(id, forceRebuild = false) {
    const response = await apiClient.post(`/projects/${id}/dependency-graph/`, {
      force_rebuild: forceRebuild,
    });
    return response.data;
  },

  /**
   * Retrieve graph status, summary and paginated nodes/edges
   */
  async getDependencyGraph(id, { nodesPage = 1, nodesPageSize = 100, edgesPage = 1, edgesPageSize = 100 } = {}) {
    const params = {
      nodes_page: nodesPage,
      nodes_page_size: nodesPageSize,
      edges_page: edgesPage,
      edges_page_size: edgesPageSize,
    };
    const response = await apiClient.get(`/projects/${id}/dependency-graph/`, { params });
    return response.data;
  },

  /**
   * Import projects from dataset CSV in batch
   * @param {number} count Number of projects to import (e.g. 1, 5, 10)
   * @param {string} ecosystem "MAVEN", "PYPI", or "ALL"
   */
  async importProjects(count = 1, ecosystem = "ALL") {
    const response = await apiClient.post("/projects/import-batch/", {
      count: Number(count) || 1,
      ecosystem: ecosystem || "ALL",
    });
    return response.data;
  },

  /**
   * Import projects (backward compatibility wrapper)
   */
  async importNextProject(count = 1, ecosystem = "ALL") {
    return this.importProjects(count, ecosystem);
  },

  /**
   * Import a single project from a GitHub repository URL
   */
  async importGitHubProject(repoUrl, timeoutMs = 45000) {
    const response = await apiClient.post(
      "/projects/import-github/",
      { repo_url: repoUrl },
      { timeout: timeoutMs }
    );
    return response.data;
  },

  /**
   * Fast parse & validate GitHub URLs from an uploaded .xlsx or .csv file
   */
  async parseExcelProjects(file) {
    const formData = new FormData();
    formData.append("file", file);
    const response = await apiClient.post("/projects/parse-excel/", formData, {
      headers: { "Content-Type": "multipart/form-data" },
      timeout: 30000,
    });
    return response.data;
  },

  /**
   * Batch-import GitHub projects from an uploaded .xlsx or .csv file
   */
  async importExcelProjects(file) {
    const formData = new FormData();
    formData.append("file", file);
    const response = await apiClient.post("/projects/import-excel/", formData, {
      headers: { "Content-Type": "multipart/form-data" },
      timeout: 600000,
    });
    return response.data;
  },

  /**
   * Run vulnerability analysis for a project's dependency graph
   */
  async analyzeVulnerabilities(id) {
    const response = await apiClient.post(`/projects/${id}/vulnerabilities/analyze/`);
    return response.data;
  },

  /**
   * Retrieve global package graph cache statistics
   */
  async getCacheStats() {
    const response = await apiClient.get("/dependency-graph/cache-stats/");
    return response.data;
  },

  /**
   * Retrieve global vulnerability statistics and latest findings for dashboard
   */
  async getVulnerabilityDashboardStats() {
    const response = await apiClient.get("/vulnerabilities/dashboard-stats/");
    return response.data;
  },

  /**
   * Retrieve cached CVE reachability analysis for a project
   */
  async getReachability(projectId) {
    const response = await apiClient.get(`/projects/${projectId}/reachability/`, {
      timeout: 300000,
    });
    return response.data;
  },

  /**
   * Trigger or re-run 3-layer in-memory CVE reachability analysis
   */
  async analyzeReachability(projectId, forceRefresh = false) {
    const response = await apiClient.post(
      `/projects/${projectId}/reachability/analyze/`,
      { force_refresh: forceRefresh },
      { timeout: 300000 }
    );
    return response.data;
  },

  /**
   * Poll live reachability pipeline stage, percent, elapsed time, and ETA
   */
  async getReachabilityStatus(projectId) {
    const response = await apiClient.get(`/projects/${projectId}/reachability/status/`, {
      timeout: 5000,
    });
    return response.data;
  },
};

export default graphService;
