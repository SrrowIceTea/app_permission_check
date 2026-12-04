"""为已授权的本地模拟器 UI 探索保存录像。仅用于授权测试。"""
from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import time
import uuid
from pathlib import Path

from mobile.workbench import ui_explorer, ui_steps
from mobile.workbench.store import now, write_json

LOG = logging.getLogger(__name__)
MAX_RECORDING_BYTES = 70 * 1024 * 1024
RECORDING_SECONDS = 150


class UIRecording:
    def __init__(self, adb: str, serial: str, task_dir: Path):
        self.adb = [adb, "-s", serial]
        self.id = uuid.uuid4().hex[:16]
        self.directory = task_dir / "ui-replays" / self.id
        self.remote = f"/data/local/tmp/vscan-ui-{self.id}.mp4"
        self.pid_file = self.remote + ".pid"
        self.started_at = now()
        self.started_ms = 0
        self.process = None

    def start(self):
        self.directory.mkdir(parents=True, exist_ok=False)
        command = (
            f"echo $$ > {self.pid_file} && "
            f"exec screenrecord --bit-rate 3000000 --time-limit {RECORDING_SECONDS} {self.remote}"
        )
        self.started_ms = time.time_ns() // 1_000_000
        with (self.directory / "screenrecord.stderr.log").open("wb") as errors:
            self.process = subprocess.Popen(
                [*self.adb, "shell", command], stdout=subprocess.DEVNULL, stderr=errors,
            )

    def _run(self, *args, timeout=8, check=True):
        return subprocess.run([*self.adb, *args], capture_output=True, timeout=timeout, check=check)

    def _stop(self):
        if self.process and self.process.poll() is None:
            command = (
                f'if [ -s {self.pid_file} ]; then pid=$(cat {self.pid_file}); '
                f'if tr "\\000" " " < "/proc/$pid/cmdline" | grep -Fq {self.remote}; '
                'then kill -INT "$pid"; fi; fi'
            )
            self._run("shell", command, check=False)
            self.process.wait(timeout=12)

    def finish(self, timeline: list[dict]):
        video = self.directory / "video.mp4"
        part = video.with_suffix(".part")
        try:
            self._stop()
            size = int(self._run("shell", "stat", "-c", "%s", self.remote).stdout.strip())
            if not 0 < size <= MAX_RECORDING_BYTES:
                raise ValueError("录像为空或超出大小上限")
            self._run("pull", self.remote, str(part), timeout=45)
            with part.open("rb") as handle:
                if handle.read(8)[4:] != b"ftyp" or part.stat().st_size != size:
                    raise ValueError("MP4 文件头或长度无效")
                handle.seek(0)
                digest = hashlib.file_digest(handle, "sha256").hexdigest()
            part.replace(video)
            steps = [
                {"time_ms": max(0, row["ts"] - self.started_ms), "label": row.get("label"),
                 "action": row.get("action"), "evidence_id": row.get("evidence_id")}
                for row in timeline
                if isinstance(row.get("ts"), int) and row.get("action")
            ]
            write_json(self.directory / "recording.json", {
                "id": self.id, "started_at": self.started_at, "source_sha256": digest,
                "size": size, "steps": steps,
            })
        finally:
            part.unlink(missing_ok=True)
            try:
                if self.process and self.process.poll() is None:
                    self.process.terminate()
                    self.process.wait(timeout=5)
                self._run("shell", "rm", "-f", self.remote, self.pid_file)
            except (OSError, subprocess.SubprocessError) as exc:
                LOG.warning("UI 录像资源回收失败：%s", type(exc).__name__)


def explore(adb, serial, package, component, session_dir, **options):
    """保存每轮步骤，可用时补充模拟器录像。"""
    recorder = UIRecording(adb, serial, session_dir.parent)
    archive_root = recorder.directory.parent
    result = None
    failures = []
    since = time.time_ns() // 1_000_000
    try:
        if not any(archive_root.glob("*/steps.json")):
            try:
                old = ui_steps.legacy_steps(session_dir.parent)
                if old:
                    ui_steps.preserve_legacy(session_dir, archive_root / uuid.uuid4().hex[:16], old)
            except (OSError, ValueError) as exc:
                failures.append(f"旧 UI 步骤归档失败：{type(exc).__name__}")
        if re.fullmatch(r"emulator-[0-9]+", serial):
            try:
                recorder.start()
            except (OSError, subprocess.SubprocessError) as exc:
                failures.append(f"UI 录像启动失败：{type(exc).__name__}")
        since = time.time_ns() // 1_000_000
        result = ui_explorer.explore_app(adb, serial, package, component, session_dir, **options)
        return result
    finally:
        timeline = (result or {}).get("timeline", [])
        if recorder.process:
            try:
                recorder.finish(timeline)
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                failures.append(f"UI 录像保存失败：{type(exc).__name__}")
        try:
            rows = ui_steps.recorded_steps(session_dir, timeline, since=since)
            if ui_steps.archive(session_dir, recorder.directory, rows, recorder.started_at,
                                recorder.started_ms if recorder.process else None) and result is not None:
                result["ui_replay_id"] = recorder.id
        except (OSError, ValueError) as exc:
            failures.append(f"UI 步骤截图归档失败：{type(exc).__name__}")
        for failure in failures:
            LOG.warning("%s", failure)
        if failures and result is not None:
            result.setdefault("gaps", []).extend(failures)
