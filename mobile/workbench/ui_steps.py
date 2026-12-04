"""保留每轮 UI 探索的实测步骤和截图。仅用于授权测试。"""
from __future__ import annotations

import json
import re
import shutil
from collections import defaultdict, deque
from datetime import datetime, timezone

from mobile.workbench.store import read_json, write_json

STEP_FILE = re.compile(r"(?:step_\d{2}|launch|notice|explore)\.png")
SCENES = {
    "permission": "系统权限", "consent": "隐私弹窗", "checkbox": "协议勾选",
    "dismiss": "关闭弹窗", "explore": "控件点击", "tap": "控件点击",
    "scroll": "页面滚动", "swipe": "页面滑动", "back": "返回上一页",
    "done": "结束探索", "monkey": "随机交互",
}


def _trace(session):
    rows = []
    try:
        with (session / "exploration.jsonl").open(encoding="utf-8") as handle:
            for raw in handle:
                try:
                    row = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        pass
    return rows


def _normalize(row, step):
    action = row.get("action")
    source = row.get("decision_source")
    recovery = action == "back" and row.get("reason") == "前台不在目标应用"
    label = row.get("label") or SCENES.get(action, f"步骤 {step:02}")
    node_id = row.get("node_id")
    control = row.get("control")
    if not control and type(node_id) is int:
        control = {"id": node_id, "label": label if action in ("explore", "tap", "click") else None}
    if not control and row.get("bounds") and action in ("permission", "consent", "checkbox", "dismiss", "explore"):
        control = {"label": label}
    ts = row.get("ts")
    filename = row.get("screenshot")
    return {
        "step": step, "title": label, "scene": "前台恢复" if recovery else SCENES.get(action, "界面记录"),
        "action": action, "activity": row.get("activity"), "decision_source": source,
        "control": control, "bounds": row.get("bounds"), "reason": row.get("reason"),
        "degradation_reason": row.get("degradation_reason"), "recovery": recovery,
        "ts": ts if type(ts) is int else None, "evidence_id": row.get("evidence_id"),
        "file": filename if isinstance(filename, str) and STEP_FILE.fullmatch(filename) else None,
    }


def recorded_steps(session, timeline=(), *, since=None):
    trace = _trace(session)
    events = [row for row in timeline if str(row.get("evidence_id", "")).startswith("UI-")]
    by_stamp = defaultdict(deque)
    for row in events:
        by_stamp[(row.get("ts"), row.get("screenshot"))].append(row)
    rows = []
    for index, row in enumerate(trace, 1):
        matching = by_stamp.get((row.get("ts"), row.get("screenshot")))
        event = matching.popleft() if matching else {}
        step = row.get("step")
        number = step if type(step) is int and 0 < step <= 99 else index
        rows.append(_normalize({**event, **row}, number))
    for unmatched in by_stamp.values():
        for row in unmatched:
            rows.append(_normalize(row, len(rows) + 1))
    if since is not None:
        rows = [row for row in rows if row["ts"] is not None and row["ts"] >= since]
    else:
        known = {row["file"] for row in rows}
        for path in sorted(session.glob("step_*.png")):
            if STEP_FILE.fullmatch(path.name) and path.name not in known:
                rows.append(_normalize({"screenshot": path.name}, int(path.stem[-2:])))
    rows.sort(key=lambda row: (row["ts"] is None, row["ts"] or row["step"]))
    for idx, row in enumerate(rows):
        if row["file"] and not (session / row["file"]).is_file():
            row["file"] = None
        if since is None and row["file"] is None:
            if row.get("action") in ("consent", "checkbox", "dismiss") and (session / "notice.png").is_file():
                row["file"] = "notice.png"
            elif idx == 0 and (session / "launch.png").is_file():
                row["file"] = "launch.png"
            else:
                row["file"] = next((name for name in ("explore.png", "notice.png", "launch.png")
                                    if (session / name).is_file()), None)
    return rows


def _effects(rows, ts, field):
    found = {}
    for row in rows:
        observed = row.get("ts")
        if type(observed) in (int, float) and ts <= observed <= ts + 5000:
            name = row.get(field) or (row.get("api") if field == "data_type" else None)
            if name:
                found.setdefault(name, row.get("evidence_id"))
    return [{"label": label, "evidence_id": eid} for label, eid in found.items()]


def observations(steps, reads, flows):
    for step in steps:
        if step["ts"] is not None:
            step["observations"] = {
                "reads": _effects(reads, step["ts"], "data_type"),
                "domains": _effects(flows, step["ts"], "host"),
            }
    return steps


def legacy_steps(directory):
    bundle = read_json(directory / "bundle.json", {}) or {}
    dynamic = bundle.get("dynamic", {})
    rows = recorded_steps(directory / "dynamic-session", dynamic.get("consent_timeline", []))
    return observations(rows, dynamic.get("reads", []), bundle.get("traffic", {}).get("flows", []))


def archive(session, folder, rows, started_at, video_start_ms=None):
    if not rows:
        return False
    folder.mkdir(parents=True, exist_ok=True)
    for row in rows:
        if row["file"]:
            shutil.copyfile(session / row["file"], folder / row["file"])
        if video_start_ms is not None and row["ts"] is not None:
            row["time_ms"] = max(0, row["ts"] - video_start_ms)
    write_json(folder / "steps.json", {"started_at": started_at, "steps": rows})
    return True


def preserve_legacy(session, folder, rows):
    stamps = [row["ts"] for row in rows if row["ts"] is not None]
    started_at = (datetime.fromtimestamp(min(stamps) / 1000, timezone.utc).isoformat()
                  if stamps else None)
    if started_at is None:
        started_at = datetime.fromtimestamp(session.stat().st_mtime, timezone.utc).isoformat()
    return archive(session, folder, rows, started_at)


def store_observations(directory, run_id, reads, flows):
    if not run_id:
        return
    path = directory / "ui-replays" / run_id / "steps.json"
    if manifest := read_json(path):
        observations(manifest["steps"], reads, flows)
        write_json(path, manifest)
