import asyncio
import json
import os
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from backend import config, database
from backend.schemas.engine_output import NetSentryEngineOutput
from backend.services.engine_runner import run_dpi_engine

PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(name: str) -> str:
    base = Path(name or "capture.pcap").name
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    return cleaned or "capture.pcap"


def validate_pcap_bytes(header: bytes) -> Optional[str]:
    if len(header) < 24:
        return "File is too small to be a valid classic PCAP (minimum 24-byte header)."
    magic = header[:4]
    if magic == PCAPNG_MAGIC:
        return "PCAPNG format is not supported; please convert to classic PCAP."
    if magic not in PCAP_MAGICS:
        return "Invalid PCAP magic number; expected classic PCAP."
    return None


class AnalysisManager:
    def __init__(self, db_path: Path = config.DB_PATH, data_dir: Path = config.DATA_DIR):
        self.db_path = db_path
        self.data_dir = data_dir
        self._semaphore = asyncio.Semaphore(config.MAX_CONCURRENT_JOBS)
        self._active_or_queued = 0
        self._lock = asyncio.Lock()

    async def submit(
        self,
        filename: str,
        content: bytes,
        workers: int,
        engine_path: Path = config.ENGINE_PATH,
        rules_config: Path = config.RULES_CONFIG_PATH,
    ) -> Dict[str, Any]:
        if workers < 1 or workers > 64:
            raise ValueError("workers must be between 1 and 64")
        if len(content) > config.MAX_UPLOAD_BYTES:
            raise OverflowError(f"File exceeds maximum upload size of {config.MAX_UPLOAD_BYTES} bytes")
        if not filename.lower().endswith(".pcap"):
            raise ValueError("Only .pcap files are supported")
        err = validate_pcap_bytes(content[:24])
        if err:
            raise ValueError(err)

        async with self._lock:
            if self._active_or_queued >= config.MAX_CONCURRENT_JOBS + config.MAX_QUEUED_JOBS:
                raise RuntimeError("Server job queue is full; please retry shortly")
            self._active_or_queued += 1

        analysis_id = uuid.uuid4().hex[:12]
        safe_name = sanitize_filename(filename)
        run_dir = self.data_dir / analysis_id
        run_dir.mkdir(parents=True, exist_ok=True)

        input_pcap = run_dir / "input.pcap"
        input_pcap.write_bytes(content)

        now = datetime.now(timezone.utc).isoformat()
        row = {
            "id": analysis_id,
            "filename": safe_name,
            "created_at": now,
            "status": "QUEUED",
            "workers": workers,
            "packet_count": None,
            "alert_count": None,
            "report_path": str(run_dir / "report.json"),
            "error_summary": None,
        }
        database.insert_analysis(self.db_path, row)

        asyncio.create_task(
            self._execute_job(analysis_id, run_dir, input_pcap, workers, engine_path, rules_config)
        )
        return row

    async def _execute_job(
        self,
        analysis_id: str,
        run_dir: Path,
        input_pcap: Path,
        workers: int,
        engine_path: Path,
        rules_config: Path,
    ) -> None:
        output_pcap = run_dir / "output.pcap"
        report_json = run_dir / "report.json"
        try:
            async with self._semaphore:
                database.update_analysis(self.db_path, analysis_id, status="RUNNING")
                res = await run_dpi_engine(
                    engine_path=engine_path,
                    input_pcap=input_pcap,
                    output_pcap=output_pcap,
                    rules_config=rules_config,
                    json_out=report_json,
                    workers=workers,
                    timeout_seconds=config.ENGINE_TIMEOUT_SECONDS,
                    max_stdio_bytes=config.MAX_STDIO_BYTES,
                )
                if res.timed_out:
                    database.update_analysis(
                        self.db_path, analysis_id, status="FAILED", error_summary="Engine execution timed out"
                    )
                    return
                if res.exit_code != 0 or not report_json.is_file():
                    msg = (res.stderr_tail or res.stdout_tail or f"Engine exited with code {res.exit_code}").strip()
                    database.update_analysis(
                        self.db_path, analysis_id, status="FAILED", error_summary=msg[:500]
                    )
                    return

                raw = json.loads(report_json.read_text(encoding="utf-8"))
                validated = NetSentryEngineOutput.model_validate(raw)
                database.update_analysis(
                    self.db_path,
                    analysis_id,
                    status="COMPLETED",
                    packet_count=validated.packetStats.totalPackets,
                    alert_count=len(validated.alerts),
                    error_summary=None,
                )
        except Exception as exc:
            database.update_analysis(
                self.db_path, analysis_id, status="FAILED", error_summary=str(exc)[:500]
            )
        finally:
            if output_pcap.exists():
                output_pcap.unlink(missing_ok=True)
            async with self._lock:
                self._active_or_queued = max(0, self._active_or_queued - 1)

    def delete_staged(self, analysis_id: str) -> bool:
        row = database.get_analysis(self.db_path, analysis_id)
        if not row:
            return False
        database.update_analysis(self.db_path, analysis_id, status="DELETING")
        run_dir = (self.data_dir / analysis_id).resolve()
        if run_dir.parent == self.data_dir.resolve() and run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)
        database.delete_analysis_row(self.db_path, analysis_id)
        return True
