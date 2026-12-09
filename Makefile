ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
PID_DIR := $(ROOT_DIR)/data/pids

.PHONY: dev status stop verify

dev:
	@mkdir -p $(PID_DIR) $(ROOT_DIR)/data
	@if lsof -nP -iTCP:8000 -sTCP:LISTEN >/dev/null 2>&1; then echo "Port 8000 already in use"; exit 1; fi
	@if lsof -nP -iTCP:3000 -sTCP:LISTEN >/dev/null 2>&1; then echo "Port 3000 already in use"; exit 1; fi
	@test -x $(ROOT_DIR)/.venv/bin/uvicorn || (echo "Missing .venv/bin/uvicorn"; exit 1)
	@test -x $(ROOT_DIR)/build/dpi_engine || (echo "Missing build/dpi_engine"; exit 1)
	@test -d $(ROOT_DIR)/frontend/node_modules || (echo "Missing frontend/node_modules"; exit 1)
	@cd $(ROOT_DIR) && PYTHONPATH=. $(ROOT_DIR)/.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 > $(ROOT_DIR)/data/backend.log 2>&1 & echo $$! > $(PID_DIR)/backend.pid
	@cd $(ROOT_DIR)/frontend && npm run dev > $(ROOT_DIR)/data/frontend.log 2>&1 & echo $$! > $(PID_DIR)/frontend.pid
	@for i in $$(seq 1 30); do \
		if curl -sf http://127.0.0.1:8000/api/health >/dev/null && curl -sf -I http://127.0.0.1:3000 >/dev/null; then \
			echo "NetSentry running: http://127.0.0.1:3000 (API: http://127.0.0.1:8000)"; exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "Startup timed out; check data/backend.log and data/frontend.log"; exit 1

status:
	@lsof -nP -iTCP:8000 -sTCP:LISTEN || echo "Port 8000: free"
	@lsof -nP -iTCP:3000 -sTCP:LISTEN || echo "Port 3000: free"
	@curl -sf http://127.0.0.1:8000/api/health && echo "" || echo "Backend health: down"
	@curl -sf -I http://127.0.0.1:3000 | head -n 1 || echo "Frontend: down"

stop:
	@if [ -f $(PID_DIR)/backend.pid ]; then kill $$(cat $(PID_DIR)/backend.pid) 2>/dev/null || true; rm -f $(PID_DIR)/backend.pid; fi
	@if [ -f $(PID_DIR)/frontend.pid ]; then kill $$(cat $(PID_DIR)/frontend.pid) 2>/dev/null || true; rm -f $(PID_DIR)/frontend.pid; fi
	@echo "Stopped NetSentry dev servers."

verify:
	cmake --build $(ROOT_DIR)/build -j4
	ctest --test-dir $(ROOT_DIR)/build --output-on-failure
	cd $(ROOT_DIR) && PYTHONPATH=. $(ROOT_DIR)/.venv/bin/pytest backend/tests/test_api.py -v
	cd $(ROOT_DIR)/frontend && npm run build
