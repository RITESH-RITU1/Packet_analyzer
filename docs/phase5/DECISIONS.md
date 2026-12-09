# Phase 5 Architectural Decisions

1. **Single-Process FastAPI Backend:** Uvicorn runs as a single process because the bounded job queue (`AnalysisManager`) is in-memory. Multi-worker Uvicorn is intentionally not enabled.
2. **Localhost-Only Default Bind & Origin Validation:** FastAPI binds to `127.0.0.1:8000` by default. State-changing requests (`POST`, `DELETE`, `PUT`, `PATCH`) validate the `Origin` header against `NETSENTRY_ALLOWED_ORIGINS`.
3. **Staged Deletion:** `DELETE /api/analyses/{id}` marks the SQLite row `DELETING`, removes the analysis directory from disk, and then deletes the SQLite row, preventing dangling records or orphaned files.
4. **Bounded Subprocess Pipe Draining & Process-Group Timeout:** `engine_runner.py` spawns `dpi_engine` with `start_new_session=True`, drains stdout/stderr up to `NETSENTRY_MAX_STDIO_BYTES` while continuing to drain to EOF to prevent pipe deadlocks, and kills the entire process group on timeout.
5. **Bounded Concurrency:** `MAX_CONCURRENT_JOBS` (default 2) and `MAX_QUEUED_JOBS` (default 8) protect disk, memory, and CPU; excess requests return HTTP `429`.
