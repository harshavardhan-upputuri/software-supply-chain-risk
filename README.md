# Software Supply Chain Reachability Analysis

Research repository for dependency-graph construction, OSV vulnerability matching, static reachability analysis, and SootUp bytecode verification for Maven applications.

## Repository Layout

- `backend/` — Django project and research pipelines
  - `config/` — Django settings, URL routing, WSGI
  - `apps/` — Active Django applications
    - `dependency_graph/` — Project/package models, deps.dev + OSV clients, REST API
    - `reachability_analysis/` — 4-layer static reachability pipeline, Maven resolvers, REST API
    - `sootup_analysis/` — Revision-bound SootUp 2.0.0 API worker
    - `vulnerability_analysis/` — Clean-build Maven + SootUp + diff-mapper pipeline and VEX-Bench commands
  - `maven_central_analysis/` — Standalone CLI pipeline for published Maven Central releases (isolated SQLite DB)
  - `scripts/` — Standalone helper & diagnostic scripts (`check_maven_repairs.py`, `validate_maven.py`, `audit_exploitable.py`)
  - `tests/` — Unit and regression test suites
- `data/` — Datasets (`project_list.csv`, `vex_bench.jsonl`, `maven_central/releases.csv`, `maven_central/phase6.csv`)
- `docs/research_audit/` — Consolidated research audit documents and paper notes
- `results/` — Generated outputs (gitignored: `backend/`, `paper-reports/`, `vulnerability_analysis/`)
- `archive/experiments/` — Historical prototypes (`sootup_poc/`, `method_attribution/`, `candidate_pilot/`)
- `frontend/` — Frontend application

## Running the Pipeline on One Application (PowerShell)

```powershell
Set-Location backend

# Fast Maven Central pipeline run (Phase 1 only: graph + OSV comparison)
.\.venv\Scripts\python.exe -m maven_central_analysis.pipeline org.alfasoftware astra-cli 2.6.1 --phase1-only

# Full Layers 1-3 run using cached artifacts and isolated SQLite DB
.\.venv\Scripts\python.exe -m maven_central_analysis.pipeline org.alfasoftware astra-cli 2.6.1 --policy cli

# Batch runner using the separated releases dataset
.\.venv\Scripts\python.exe -m maven_central_analysis.dataset ..\data\maven_central\releases.csv ..\results\backend\maven25_rerun
```
