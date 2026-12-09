import asyncio
import os
import signal
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple


@dataclass
class EngineRunResult:
    exit_code: int
    timed_out: bool
    stdout_tail: str
    stderr_tail: str


async def _drain_stream_bounded(stream: asyncio.StreamReader, max_bytes: int) -> str:
    """Read stream to EOF, retaining up to max_bytes without blocking child."""
    kept = bytearray()
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        if len(kept) < max_bytes:
            remaining = max_bytes - len(kept)
            kept.extend(chunk[:remaining])
    return kept.decode("utf-8", errors="replace")


async def run_dpi_engine(
    engine_path: Path,
    input_pcap: Path,
    output_pcap: Path,
    rules_config: Path,
    json_out: Path,
    workers: int,
    timeout_seconds: int,
    max_stdio_bytes: int,
) -> EngineRunResult:
    if not engine_path.is_file():
        return EngineRunResult(-1, False, "", f"Engine binary not found: {engine_path.name}")

    args = [
        str(engine_path),
        str(input_pcap),
        str(output_pcap),
        "--config",
        str(rules_config),
        "--workers",
        str(workers),
        "--json-out",
        str(json_out),
    ]

    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )

    assert proc.stdout is not None and proc.stderr is not None
    stdout_task = asyncio.create_task(_drain_stream_bounded(proc.stdout, max_stdio_bytes))
    stderr_task = asyncio.create_task(_drain_stream_bounded(proc.stderr, max_stdio_bytes))

    timed_out = False
    try:
        exit_code = await asyncio.wait_for(proc.wait(), timeout=timeout_seconds)
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        exit_code = await proc.wait()

    stdout_str = await stdout_task
    stderr_str = await stderr_task
    return EngineRunResult(exit_code=exit_code, timed_out=timed_out, stdout_tail=stdout_str, stderr_tail=stderr_str)
