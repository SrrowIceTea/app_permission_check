"""按任务保存和访问 UI 回放及人工选帧。仅用于授权测试。"""
from __future__ import annotations

import hashlib
import io
import re
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image

from mobile.workbench import ui_steps
from mobile.workbench.store import now, read_json, write_json

ID = re.compile(r"[0-9a-f]{16}")
VIDEO_RANGE = re.compile(r"bytes=([0-9]{0,18})-([0-9]{0,18})")
MAX_FRAME_BYTES = 5 * 1024 * 1024
MAX_FRAME_COUNT = 80


def _task_url(task_id):
    return f"/api/tasks/{task_id}"


def _recording(directory, run_id):
    if not ID.fullmatch(run_id):
        return None
    folder = directory / "ui-replays" / run_id
    video = folder / "video.mp4"
    meta = read_json(folder / "recording.json", {})
    if not video.is_file() or meta.get("size") != video.stat().st_size:
        return None
    return video, meta


def _with_step_urls(steps, base):
    return [
        {**step, "url": f"{base}/{step['file']}" if step.get("file") else None}
        for step in steps
    ]


def step_path(directory, run_id, name):
    if not ui_steps.STEP_FILE.fullmatch(name):
        return None
    if run_id == "storyboard":
        return directory / "dynamic-session" / name
    if ID.fullmatch(run_id):
        folder = directory / "ui-replays" / run_id
        if (folder / "steps.json").is_file():
            return folder / name
    return None


def _storyboard_started_at(directory, steps, updated_at):
    stamps = [step["ts"] for step in steps if step["ts"] is not None]
    if stamps:
        timestamp = min(stamps) / 1000
    else:
        try:
            timestamp = (directory / "dynamic-session").stat().st_mtime
        except OSError:
            return updated_at
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def catalog(store):
    runs = []
    with store.lock:
        for task in store.list():
            task_id = task["id"]
            directory = store.task_dir(task_id)
            detail = {"task_id": task_id, "task_name": task["name"],
                      "package": (task["apk"] or {}).get("package")}
            recent = []
            has_archived_steps = False
            for folder in (directory / "ui-replays").glob("*"):
                if not ID.fullmatch(folder.name):
                    continue
                record = _recording(directory, folder.name)
                archive = read_json(folder / "steps.json") or {}
                if not (record or archive):
                    continue
                has_archived_steps |= bool(archive)
                meta = record[1] if record else {}
                base = f"{_task_url(task_id)}/ui-replays/{folder.name}"
                steps = archive.get("steps", meta.get("steps", []))
                recent.append({**detail, "id": folder.name, "kind": "video" if record else "storyboard",
                               "started_at": archive.get("started_at") or meta.get("started_at") or task["updated_at"],
                               "video_url": f"{base}/video" if record else None,
                               "steps": _with_step_urls(steps, f"{base}/steps")})
            if not has_archived_steps and (steps := ui_steps.legacy_steps(directory)):
                recent.append({**detail, "id": "storyboard", "kind": "storyboard",
                               "steps": _with_step_urls(steps, f"{_task_url(task_id)}/artifact"),
                               "started_at": _storyboard_started_at(directory, steps, task["updated_at"]),
                               "video_url": None})
            runs.extend(recent)
    return sorted(runs, key=lambda run: run["started_at"], reverse=True)


def frames(directory: Path, task_id: str):
    result = []
    folder = directory / "ui-frames"
    for path in folder.glob("*.json"):
        if ID.fullmatch(path.stem) and (folder / f"{path.stem}.png").is_file():
            if row := read_json(path):
                result.append({**row, "url": f"{_task_url(task_id)}/ui-frames/{path.stem}"})
    return sorted(result, key=lambda row: row["created_at"], reverse=True)


def frame_path(directory: Path, frame_id: str):
    if not ID.fullmatch(frame_id):
        return None
    folder = directory / "ui-frames"
    return folder / f"{frame_id}.png" if (folder / f"{frame_id}.json").is_file() else None


def _validate_png(raw: bytes):
    try:
        with Image.open(io.BytesIO(raw), formats=["PNG"]) as image:
            if image.width * image.height > 5_000_000 or image.is_animated:
                raise ValueError("仅支持单张、不超过 500 万像素的 PNG")
            image.verify()
    except (OSError, SyntaxError, Image.DecompressionBombError) as exc:
        raise ValueError("截图不是有效的 PNG") from exc


def save_frame(store, task_id, run_id, query, raw: bytes):
    with store.lock:
        if store.get(task_id) is None:
            raise ValueError("任务已删除")
        directory = store.task_dir(task_id)
        if "step" in query:
            name = query.get("step", [""])[0]
            original = step_path(directory, run_id, name)
            if original is None or not original.is_file() or original.stat().st_size > MAX_FRAME_BYTES:
                raise ValueError("步骤截图不存在或超出大小上限")
            raw = original.read_bytes()
            source = {"kind": "storyboard", "step": name,
                      "source_sha256": hashlib.sha256(raw).hexdigest()}
        else:
            record = _recording(directory, run_id)
            ms = query.get("time_ms", [""])[0]
            if not record or not re.fullmatch(r"[0-9]{1,6}", ms) or int(ms) > 180_000:
                raise ValueError("录像或时间点无效")
            source = {"kind": "manual_video_frame", "time_ms": int(ms),
                      "source_sha256": record[1]["source_sha256"]}
        _validate_png(raw)
        digest = hashlib.sha256(raw).hexdigest()
        frame_id = hashlib.sha256(f"{run_id}:{source}:{digest}".encode()).hexdigest()[:16]
        folder = directory / "ui-frames"
        meta = folder / f"{frame_id}.json"
        row = read_json(meta)
        if not row:
            if len(list(folder.glob("*.json"))) >= MAX_FRAME_COUNT:
                raise ValueError("此任务的 UI 截图证据已达 80 张")
            row = {"id": frame_id, "run_id": run_id, "created_at": now(), "sha256": digest, **source}
            folder.mkdir(exist_ok=True)
            image = folder / f"{frame_id}.png"
            try:
                image.write_bytes(raw)
                write_json(meta, row)
            except OSError:
                image.unlink(missing_ok=True)
                raise
        return {**row, "url": f"{_task_url(task_id)}/ui-frames/{frame_id}"}


def _range(value, size):
    match = VIDEO_RANGE.fullmatch(value)
    if not match:
        return None
    left, right = match.groups()
    if left:
        start, end = int(left), min(int(right), size - 1) if right else size - 1
    elif right and int(right) > 0:
        start, end = max(0, size - int(right)), size - 1
    else:
        return None
    return (start, end) if start <= end else None


def serve_video(handler, directory, run_id):
    record = _recording(directory, run_id)
    if not record:
        return handler.json({"error": "该次录像不可用", "code": "video_not_found"}, 404)
    video, _ = record
    with video.open("rb") as handle:
        size = video.stat().st_size
        requested = handler.headers.get("Range")
        section = _range(requested, size) if requested is not None else (0, size - 1)
        if section is None:
            handler.send_response(416)
            handler.send_header("Content-Range", f"bytes */{size}")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        start, end = section
        remaining = end - start + 1
        handler.send_response(206 if requested is not None else 200)
        handler.send_header("Content-Type", "video/mp4")
        handler.send_header("Accept-Ranges", "bytes")
        handler.send_header("Cache-Control", "private, no-store")
        handler.send_header("Cross-Origin-Resource-Policy", "same-origin")
        handler.send_header("Content-Length", str(remaining))
        if requested is not None:
            handler.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        handler.end_headers()
        handle.seek(start)
        while remaining and (chunk := handle.read(min(remaining, 1 << 18))):
            handler.wfile.write(chunk)
            remaining -= len(chunk)
