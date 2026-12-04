"""HTTP 薄路由；仅用于授权测试。所有输入路径都限制在服务管理的目录。"""
from __future__ import annotations

import json
import mimetypes
import shutil
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from core.static import jadx, jobs
from mobile.workbench import dynamic_runner, emulator_preview, evidence_adapter, health, reports, static_adapter, ui_replays

MAX_JSON_BYTES = 16 * 1024 * 1024


def public_task(task: dict, runtime=None) -> dict:
    out = {key: value for key, value in task.items() if key != "cache_key"}
    if runtime is not None and not out.get("risk"):
        try:
            if task.get("stages", {}).get("dynamic", {}).get("state") == "done":
                ev = evidence_adapter.result(runtime.store, task, rules_db=runtime.rules, version=runtime.version)
                if r := ev.get("risk_assessment"):
                    out["risk"] = {
                        "total_score": r["total_score"],
                        "risk_band": r["risk_band"],
                        "risk_band_zh": r["risk_band_zh"],
                        "confidence_level": r["confidence"]["level"],
                        "confidence_zh": r["confidence"]["level_zh"],
                    }
        except (AttributeError, KeyError, TypeError, ValueError, OSError):
            out["risk"] = None
    return out


def _task(handler, task_id: str):
    task = handler.server.runtime.store.get(task_id)
    if not task:
        handler.json({"error": "没有这个任务", "code": "task_not_found"}, 404)
    return task


def get(handler) -> None:
    runtime = handler.server.runtime
    parsed = urlsplit(handler.path)
    path, query = unquote(parsed.path), parse_qs(parsed.query)
    if path == "/api/health":
        return handler.json(health.describe(runtime.rules, runtime.version, emulator=runtime.emulator))
    if path == "/api/emulator/preview":
        return emulator_preview.serve(handler)
    if path == "/api/ui-replays":
        return handler.json({"runs": ui_replays.catalog(runtime.store)})
    if path == "/api/tasks":
        tasks = [public_task(task, runtime) for task in runtime.store.list()]
        return handler.json({"tasks": tasks, "count": len(tasks)})
    if path == "/api/reports":
        values = reports.catalog(runtime.store)
        return handler.json({"reports": values, "count": len(values)})
    parts = path.strip("/").split("/")
    if parts[:2] == ["api", "tasks"] and (
        (len(parts) == 6 and parts[3] == "ui-replays" and parts[5] == "video")
        or (len(parts) == 7 and parts[3] == "ui-replays" and parts[5] == "steps")
        or (len(parts) == 5 and parts[3] == "ui-frames")
    ):
        if _task(handler, parts[2]) is None:
            return
        directory = runtime.store.task_dir(parts[2])
        if parts[3] == "ui-frames":
            return handler.file(ui_replays.frame_path(directory, parts[4]), "image/png")
        if len(parts) == 7:
            return handler.file(ui_replays.step_path(directory, parts[4], parts[6]), "image/png")
        return ui_replays.serve_video(handler, directory, parts[4])
    if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
        job = runtime.job(parts[2])
        return handler.json(job or {"error": "没有这个任务", "code": "job_not_found"},
                            200 if job else 404)
    if len(parts) == 4 and parts[:2] == ["api", "reports"] and parts[3] == "file":
        report = reports.path_for(runtime.store, parts[2])
        return handler.file(report, "application/pdf") if report else handler.json(
            {"error": "没有这个报告", "code": "report_not_found"}, 404)
    if len(parts) == 5 and parts[:2] == ["api", "tasks"] and parts[3] == "artifact":
        task = _task(handler, parts[2])
        if task is None:
            return
        name = parts[4]
        allowed_art = {"launch.png", "explore.png", "notice.png", "capture.pcap", "appops.txt",
                       "privacy.jsonl", "consent.jsonl", "flows.jsonl", "exploration.jsonl", "sslkeylog.log"}
        if name not in allowed_art and not evidence_adapter.STEP_SCREENSHOT.fullmatch(name):
            return handler.json({"error": "没有该采集附件", "code": "not_found"}, 404)
        fpath = runtime.store.task_dir(task["id"]) / "dynamic-session" / name
        is_img = name.endswith(".png")
        mime = ("image/png" if is_img else
                "application/vnd.tcpdump.pcap" if name.endswith(".pcap") else
                "application/x-ndjson; charset=utf-8" if name.endswith(".jsonl") else
                "text/plain; charset=utf-8")
        return handler.file(fpath, mime, download_name=None if is_img else name)
    if path == "/api/devices":
        devices = dynamic_runner.list_devices()
        return handler.json({"devices": devices, "count": len(devices)})
    if len(parts) in (3, 4) and parts[:2] == ["api", "tasks"]:
        task = _task(handler, parts[2])
        if task is None:
            return
        if len(parts) == 3:
            return handler.json(public_task(task))
        action = parts[3]
        if action == "static":
            return handler.json(static_adapter.result(
                runtime.store, task, rules_db=runtime.rules, version=runtime.version))
        if action == "finding-sources":
            finding_id = (query.get("finding_id") or query.get("rule_id") or [""])[0]
            return handler.json(static_adapter.locate_finding_sources(
                runtime.store, task, finding_id, rules_db=runtime.rules, version=runtime.version))
        if action == "evidence":
            result = evidence_adapter.result(
                runtime.store, task, rules_db=runtime.rules, version=runtime.version
            )
            result["ui_frames"] = ui_replays.frames(runtime.store.task_dir(task["id"]), task["id"])
            return handler.json(result)
        cache = runtime.store.cache_dir(task)
        if action == "tree":
            files = jadx.load_tree(cache) if cache else []
            dec_state = (task.get("stages") or {}).get("decompile", {}).get("state", "not_requested")
            return handler.json({"available": bool(files), "files": files, "decompile_state": dec_state,
                                 "reason": None if files else "此任务没有可查看的反编译源码"})
        if action == "source":
            if cache is None:
                return handler.json({"error": "此任务没有反编译源码"}, 404)
            relative = (query.get("path") or [""])[0]
            try:
                return handler.json(jadx.read_source(cache, relative))
            except FileNotFoundError:
                return handler.json({"error": "没有这个源码文件"}, 404)
    if path.startswith("/api/"):
        return handler.json({"error": "没有这个接口", "code": "not_found"}, 404)
    relative = path.lstrip("/") or "app.html"
    root = handler.server.frontend.resolve()
    target = (root / relative).resolve()
    if not target.is_relative_to(root):
        return handler.json({"error": "静态文件路径越界", "code": "invalid_path"}, 400)
    allowed = {".html", ".css", ".js", ".mjs", ".svg", ".ico", ".png", ".jpg",
               ".webp", ".woff", ".woff2", ".pdf"}
    if target.suffix.lower() not in allowed:
        return handler.json({"error": "不支持的静态资源"}, 404)
    mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
    if target.suffix in (".js", ".mjs"):
        mime = "text/javascript; charset=utf-8"
    return handler.file(target, mime)


def length(handler, maximum: int) -> int | None:
    try:
        size = int(handler.headers.get("Content-Length", "-1"))
    except ValueError:
        size = -1
    if size < 0:
        handler.json({"error": "缺少或无效的 Content-Length", "code": "length_required"}, 411)
        return None
    if size > maximum:
        handler.json({"error": f"上传超过上限 {maximum // (1024 * 1024)} MiB",
                      "code": "payload_too_large"}, 413)
        return None
    return size


def delete(handler) -> None:
    parts = unquote(urlsplit(handler.path).path).strip("/").split("/")
    if len(parts) != 3 or parts[:2] != ["api", "tasks"]:
        return handler.json({"error": "接口不存在", "code": "not_found"}, 404)
    store = handler.server.runtime.store
    with store.lock:
        task = _task(handler, parts[2])
        if task is None:
            return
        job = handler.server.runtime.registry.get(task.get("job_id"))
        if task["state"] in ("queued", "running") or (job and job.state in ("queued", "running")):
            return handler.json({"error": "任务正在运行，请等待结束或取消后再删除", "code": "conflict"}, 409)
        directory = store.task_dir(task["id"])
        if directory.resolve().parent != store.tasks.resolve():
            raise ValueError("无效的任务目录")
        shutil.rmtree(directory)
    return handler.json({"deleted": task["id"]})


def _read_json_object(handler, size: int) -> dict | None:
    raw = handler.rfile.read(size)
    try:
        if len(raw) != size:
            raise ValueError("上传不完整")
        value = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(value, dict):
            raise ValueError("请求体必须是 JSON 对象")
    except (ValueError, RecursionError) as exc:
        handler.json({"error": f"请求体不是有效 JSON 对象：{exc}", "code": "invalid_input"}, 400)
        return None
    return value


def _read_optional_json(handler) -> dict | None:
    if handler.headers.get("Content-Length") is None:
        return {}
    size = length(handler, 65536)
    if size is None:
        return None
    return _read_json_object(handler, size) if size else {}


def post(handler) -> None:
    runtime = handler.server.runtime
    parsed = urlsplit(handler.path)
    path, query = unquote(parsed.path), parse_qs(parsed.query)
    parts = path.strip("/").split("/")
    if len(parts) == 6 and parts[:2] == ["api", "tasks"] and parts[3] == "ui-replays" and parts[5] == "frames":
        if _task(handler, parts[2]) is None:
            return
        if handler.headers.get("X-VScan-UI-Evidence") != "1":
            return handler.json({"error": "请从回放页面保存证据", "code": "evidence_header_required"}, 403)
        size = length(handler, ui_replays.MAX_FRAME_BYTES)
        if size is None:
            return
        if "step" not in query and handler.headers.get("Content-Type") != "image/png":
            return handler.json({"error": "仅支持 PNG 截图", "code": "content_type"}, 415)
        handler.connection.settimeout(10)
        raw = handler.rfile.read(size)
        if len(raw) != size:
            raise ValueError("截图上传不完整")
        return handler.json(ui_replays.save_frame(runtime.store, parts[2], parts[4], query, raw), 201)
    if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
        return handler.json({"cancelled": runtime.cancel(parts[2]),
                             "note": "运行中任务在当前步骤可停止时取消"})
    if len(parts) == 4 and parts[:2] == ["api", "tasks"] and parts[3] in ("decompile", "dynamic", "ai", "report", "full-audit"):
        task = _task(handler, parts[2])
        if task is None:
            return
        action = parts[3]
        body = _read_optional_json(handler)
        if body is None:
            return
        if action == "decompile":
            return handler.json(runtime.start_decompile(task["id"]), 202)
        if action == "dynamic":
            dur = int(body.get("duration_s") or 35)
            return handler.json(runtime.start_dynamic(
                task["id"], serial=body.get("adb_serial", body.get("serial")),
                duration_s=max(10, min(dur, 120)),
                explore_engine=body.get("explore_engine")), 202)
        if action == "ai":
            return handler.json(runtime.start_ai(task["id"]), 202)
        if action == "report":
            return handler.json(runtime.start_report(task["id"]), 202)
        dur = int(body.get("duration_s") or 35)
        return handler.json(runtime.start_full_audit(
            task["id"], serial=body.get("adb_serial", body.get("serial")),
            duration_s=max(10, min(dur, 120)),
            explore_engine=body.get("explore_engine")), 202)
    if path == "/api/apk":
        size = length(handler, jobs.MAX_APK_BYTES)
        if size is None:
            return
        name = (query.get("name") or ["uploaded.apk"])[0].replace("\\", "/").rsplit("/", 1)[-1]
        name = "".join(c for c in name if ord(c) >= 32)[:200] or "uploaded.apk"
        decompile_now = (query.get("decompile") or ["0"])[0] in ("1", "true", "yes")
        auto_run = (query.get("auto") or ["1"])[0] not in ("0", "false", "no")
        handler.connection.settimeout(60)
        with tempfile.TemporaryDirectory(prefix="upload-", dir=runtime.store.root) as temporary:
            target = Path(temporary) / "uploaded.apk"
            remaining = size
            with target.open("wb") as handle:
                while remaining:
                    block = handler.rfile.read(min(1 << 20, remaining))
                    if not block:
                        raise ValueError("上传不完整")
                    handle.write(block)
                    remaining -= len(block)
            return handler.json(runtime.upload(target, name, decompile_source=decompile_now, auto_pipeline=auto_run), 202)
    if path == "/api/evidence/import":
        size = length(handler, MAX_JSON_BYTES)
        if size is None:
            return
        content = handler.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content != "application/json":
            if size > 0:
                handler.rfile.read(size)
            return handler.json({"error": "证据导入需要 application/json", "code": "content_type"}, 415)
        payload = _read_json_object(handler, size)
        if payload is None:
            return
        value = runtime.import_evidence(payload)
        value["task"] = public_task(value["task"])
        return handler.json(value, 201)
    return handler.json({"error": "没有这个接口", "code": "not_found"}, 404)
