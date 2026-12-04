"""主动 UI 自动化探索器：默认启用受约束 LLM 辅助（llm），支持切换启发式（heuristic）。

安全护栏（LLM 模式）：
1. 仅从当前 UIAutomator XML 生成带编号的控件候选集，拒绝越界 node_id 与模型编造坐标；
2. 过滤并硬拒绝支付/购买/注销/卸载等高危控件（DANGER_BTN）；
3. 施加步数上限（max_llm_steps）、单步超时（8s）、连续失败 2 次熔断与页面停滞检测；
4. 任一异常均自动降级为启发式策略，并逐条记录至 exploration.jsonl 供审计复核。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, UnidentifiedImageError

from mobile.ai import llm_client
from mobile.workbench.rl_engine import BanditUIController

PERM_PKGS = {
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
}
PERM_ALLOW_IDS = (
    "permission_allow_foreground_only_button",
    "permission_allow_button",
    "permission_allow_one_time_button",
    "permission_allow_always_button",
)
PERM_ALLOW_TEXT = re.compile(r"仅在使用.*允许|始终允许|本次允许|允许|allow|while using|only this time", re.I)
NOTICE_HINT = re.compile(r"隐私|个人信息保护|用户协议|服务协议|隐私政策|privacy|terms of|data protection", re.I)
ACCEPT_BTN = re.compile(
    r"同意|接受|同意并|我知道了|知道了|进入应用|开始体验|立即体验|开启|继续|确定|好的|"
    r"agree|accept|continue|get started|start|ok\b|got it|confirm", re.I
)
SKIP_AD = re.compile(r"跳过|skip|关闭广告|以后再说|暂不更新|稍后再说|暂不|取消更新|close|dismiss|later|not now", re.I)
DANGER_BTN = re.compile(r"付款|支付|购买|充值|结算|注销账号|删除账号|卸载|退出登录|checkout|purchase|pay now|delete account", re.I)
HIGH_VALUE = re.compile(
    r"首页|发现|推荐|附近|地图|定位|搜索|消息|我的|设置|个人|天气|刷新|更新|扫描|相机|扫一扫|"
    r"视频|音乐|新闻|分类|频道|热搜|精选|home|discover|search|map|locat|nearby|profile|setting|refresh|update|feed|tab",
    re.I,
)
CHECKBOX_HINT = re.compile(r"已阅读|阅读并同意|同意.*协议|i have read|agree to", re.I)

STEP_SCREENSHOT_LIMIT = 10

_LLM_SYSTEM_PROMPT = (
    "你是移动端隐私合规动态测试的受约束 UI 探索决策器。"
    "你会收到当前界面中真实存在的控件候选列表（带唯一整数 id）。\n"
    "目标：优先点击未访问且能触发应用核心业务、定位、权限申请、个人中心或网络请求的控件，"
    "严禁选择 dangerous=true 的危险控件（支付、购买、注销、卸载等）。\n"
    "你必须且只能输出一个合法 JSON 对象，字段严格为：\n"
    '{"action": "click"|"scroll"|"back"|"done", "node_id": <候选整数id或null>, '
    '"direction": "down"|"up"|"", "reason": "<20字以内中文理由>"}\n'
    "规则：click 时 node_id 必须是列表中 clickable=true 且 dangerous=false 的整数 id；"
    "scroll 时 direction 为 down 或 up，node_id 可为 null；back/done 时 node_id 必须为 null。"
)


def _adb(adb_bin: str, serial: str, *args: str, binary: bool = False, timeout: int = 20):
    try:
        proc = subprocess.run([adb_bin, "-s", serial, *args], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return b"" if binary else ""
    if binary:
        return proc.stdout if proc.returncode == 0 else b""
    return (proc.stdout or b"").decode("utf-8", "replace").strip()


def _save_annotated_step(
    raw_png: bytes, out_path: Path, step_no: int, bounds: tuple[int, int, int, int] | None
) -> bool:
    try:
        source = Image.open(BytesIO(raw_png), formats=("PNG",))
    except UnidentifiedImageError:
        return False
    with source:
        frame = source.convert("RGB")
    if bounds is not None:
        draw = ImageDraw.Draw(frame)
        red = "#EF4444"
        draw.rectangle(bounds, outline=red, width=5)
        x, y, _, _ = bounds
        label = str(step_no)
        font = ImageFont.load_default(size=24)
        left, top, right, bottom = draw.textbbox((0, 0), label, font=font)
        pad = 4
        draw.rectangle((x, y, x + right - left + 2 * pad, y + bottom - top + 2 * pad), fill=red)
        draw.text((x + pad - left, y + pad - top), label, fill="white", font=font)
    frame.save(out_path, format="PNG")
    return True


def foreground_info(adb_bin: str, serial: str) -> tuple[str | None, str | None]:
    raw = _adb(adb_bin, serial, "shell", "dumpsys", "activity", "activities", timeout=10)
    rec = lambda line: re.search(r"\bu0 ([\w.]+)/([\w.$]+)", line)
    for line in raw.splitlines():
        if "mResumedActivity:" in line or "topResumedActivity=" in line:
            m = rec(line)
            if m:
                return m.group(1), m.group(2)
    return None, None


def screen_size(adb_bin: str, serial: str) -> tuple[int, int]:
    raw = _adb(adb_bin, serial, "shell", "wm", "size", timeout=8)
    m = re.search(r"(\d+)x(\d+)", raw)
    return (int(m.group(1)), int(m.group(2))) if m else (1080, 1920)


def dump_ui(adb_bin: str, serial: str, remote_xml: str = "/sdcard/vscan_ui.xml") -> str:
    for _ in range(2):
        _adb(adb_bin, serial, "shell", f"rm -f {remote_xml}; uiautomator dump {remote_xml}", timeout=12)
        xml = _adb(adb_bin, serial, "shell", "cat", remote_xml, timeout=10)
        if xml.lstrip().startswith("<") and "hierarchy" in xml:
            return xml
        time.sleep(0.5)
    return ""


def parse_nodes(xml: str) -> list[dict]:
    if not xml:
        return []
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    out = []
    for idx, elem in enumerate(root.iter("node"), start=1):
        a = elem.attrib
        m = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", a.get("bounds", ""))
        if not m:
            continue
        x1, y1, x2, y2 = map(int, m.groups())
        if x2 <= x1 or y2 <= y1:
            continue
        text = (a.get("text") or "").strip()
        desc = (a.get("content-desc") or "").strip()
        rid = (a.get("resource-id") or "").strip()
        out.append({
            "id": idx,
            "text": text, "desc": desc, "label": text or desc,
            "rid": rid, "cls": a.get("class") or "", "pkg": a.get("package") or "",
            "clickable": a.get("clickable") == "true",
            "scrollable": a.get("scrollable") == "true",
            "checkable": a.get("checkable") == "true",
            "checked": a.get("checked") == "true",
            "enabled": a.get("enabled") != "false",
            "bounds": (x1, y1, x2, y2),
            "center": ((x1 + x2) // 2, (y1 + y2) // 2),
            "area": (x2 - x1) * (y2 - y1),
        })
    return out


def _is_dangerous(node: dict) -> bool:
    return bool(DANGER_BTN.search(f"{node['text']} {node['desc']} {node['rid']}"))


# ── 受约束 LLM 候选构建与动作校验 ────────────────────────────────────────────
def build_llm_candidates(nodes: list[dict], package: str, visited: set[tuple], *, limit: int = 30, controller=None) -> list[dict]:
    """从当前 XML 节点提取受控候选表：保留危险标记用于硬拦截，不暴露外部敏感坐标。"""
    own = [n for n in nodes if n["pkg"] == package or not n["pkg"]]
    if not own:
        own = nodes
    out: list[dict] = []
    for n in own:
        if not n["enabled"] or n["area"] < 300:
            continue
        if not n["scrollable"] and n["area"] > 900000:
            continue
        if not (n["clickable"] or n["scrollable"]):
            continue
        lab = (n["label"] or n["rid"].rsplit("/", 1)[-1] or n["cls"].rsplit(".", 1)[-1])[:64]
        key = ("tap", n["label"], n["rid"], n["bounds"])
        out.append({
            "id": n["id"],
            "label": lab,
            "rid": n["rid"].rsplit("/", 1)[-1][:48],
            "cls": n["cls"].rsplit(".", 1)[-1],
            "clickable": n["clickable"],
            "scrollable": n["scrollable"],
            "bounds": list(n["bounds"]),
            "center": n["center"],
            "visited": key in visited,
            "dangerous": _is_dangerous(n),
            "_key": key,
        })
    if controller:
        out.sort(key=lambda a: controller.ucb_bonus(controller.classify_arm(a)), reverse=True)
    return out[:limit]


def _extract_json_object(raw: str | dict) -> dict:
    if isinstance(raw, dict):
        return raw
    txt = str(raw or "").strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", txt, re.S | re.I)
    if m:
        txt = m.group(1)
    else:
        start, end = txt.find("{"), txt.rfind("}")
        if start != -1 and end > start:
            txt = txt[start:end + 1]
    obj = json.loads(txt)
    if not isinstance(obj, dict):
        raise ValueError("LLM 返回不是 JSON 对象")
    return obj


def validate_llm_action(raw: str | dict, candidates: list[dict]) -> tuple[dict, dict | None]:
    """严格校验 LLM 决策：必须在当前 XML 候选内、可交互且非危险控件。"""
    obj = _extract_json_object(raw)
    action = obj.get("action")
    if action not in ("click", "scroll", "back", "done"):
        raise ValueError(f"非法动作类型：{action!r}")
    reason = str(obj.get("reason") or "").strip()
    if not reason:
        raise ValueError("缺少决策理由 reason")
    direction = str(obj.get("direction") or "").strip().lower()
    node_id = obj.get("node_id")

    if action in ("back", "done"):
        if node_id is not None:
            raise ValueError(f"{action} 动作的 node_id 必须为 null")
        return {"action": action, "node_id": None, "direction": "", "reason": reason[:120]}, None

    if action == "scroll":
        if direction not in ("down", "up", "left", "right"):
            direction = "down"
        node = None
        if node_id is not None:
            if type(node_id) is not int:
                raise ValueError("scroll 的 node_id 必须为整数或 null")
            node = next((c for c in candidates if c["id"] == node_id), None)
            if node is None:
                raise ValueError(f"越界 node_id={node_id}（不在当前 XML 候选中）")
            if node["dangerous"]:
                raise ValueError(f"高危控件被护栏拦截：{node['label']}")
        return {"action": "scroll", "node_id": node_id, "direction": direction, "reason": reason[:120]}, node

    # action == "click"
    if type(node_id) is not int:
        raise ValueError("click 动作的 node_id 必须为整数")
    node = next((c for c in candidates if c["id"] == node_id), None)
    if node is None:
        raise ValueError(f"越界 node_id={node_id}（不在当前 XML 候选中）")
    if node["dangerous"]:
        raise ValueError(f"高危控件被护栏拦截：{node['label']}")
    if not node["clickable"]:
        raise ValueError(f"目标控件不可点击：node_id={node_id}")
    return {"action": "click", "node_id": node_id, "direction": "", "reason": reason[:120]}, node


def _pick_priority_dialog(nodes: list[dict], package: str, fg: str | None, visited: set[tuple]) -> dict | None:
    """优先确定性处理系统权限弹窗、隐私协议弹窗与开屏广告跳过（双模式共用）。"""
    if fg in PERM_PKGS:
        for rid_end in PERM_ALLOW_IDS:
            for n in nodes:
                if n["enabled"] and n["rid"].endswith(":id/" + rid_end):
                    return {"kind": "permission", "label": n["label"] or rid_end, "point": n["center"],
                            "bounds": tuple(n["bounds"]), "notice": ""}
        for n in nodes:
            if n["enabled"] and n["clickable"] and PERM_ALLOW_TEXT.search(n["label"]):
                return {"kind": "permission", "label": n["label"], "point": n["center"],
                        "bounds": tuple(n["bounds"]), "notice": ""}
        return None

    own = [n for n in nodes if n["pkg"] == package or not fg] or nodes

    notice_hits = [n["label"] for n in own if n["label"] and NOTICE_HINT.search(n["label"])]
    if notice_hits:
        para_lines = list(dict.fromkeys(
            n["label"] for n in own
            if n["label"] and (NOTICE_HINT.search(n["label"]) or len(n["label"]) >= 16)
        ))
        full_notice = "\n".join(para_lines or notice_hits)[:4000]
        for n in own:
            if n["enabled"] and not n["checked"] and (n["checkable"] or "CheckBox" in n["cls"]):
                if CHECKBOX_HINT.search(n["label"]) or not n["label"]:
                    key = ("cb", n["bounds"])
                    if key not in visited:
                        return {"kind": "checkbox", "label": n["label"] or "勾选协议", "point": n["center"],
                                "bounds": tuple(n["bounds"]), "notice": full_notice, "key": key}
        for n in own:
            if not n["enabled"] or not n["label"]:
                continue
            if ACCEPT_BTN.search(n["label"]) and not re.search(r"不同意|拒绝|退出|disagree|decline|reject", n["label"], re.I):
                if n["clickable"] or "Button" in n["cls"] or "TextView" in n["cls"]:
                    key = ("consent", n["label"], n["bounds"])
                    if key not in visited:
                        return {"kind": "consent", "label": n["label"], "point": n["center"],
                                "bounds": tuple(n["bounds"]), "notice": full_notice, "key": key}

    for n in own:
        if n["enabled"] and n["label"] and SKIP_AD.search(n["label"]) and len(n["label"]) <= 16:
            key = ("skip", n["label"], n["bounds"])
            if key not in visited:
                return {"kind": "dismiss", "label": n["label"], "point": n["center"],
                        "bounds": tuple(n["bounds"]), "notice": "", "key": key}
    return None


def pick_action(nodes: list[dict], package: str, fg: str | None, visited: set[tuple], controller=None) -> dict | None:
    priority = _pick_priority_dialog(nodes, package, fg, visited)
    if priority is not None or fg in PERM_PKGS:
        return priority

    own = [n for n in nodes if n["pkg"] == package or not fg] or nodes
    scored = []
    for n in own:
        if not n["enabled"] or not n["clickable"]:
            continue
        if n["area"] < 400 or n["area"] > 800000:
            continue
        lab = n["label"] or n["rid"].rsplit("/", 1)[-1]
        if lab and DANGER_BTN.search(lab):
            continue
        key = ("tap", n["label"], n["rid"], n["bounds"])
        if key in visited:
            continue
        score = 10
        if lab and HIGH_VALUE.search(lab):
            score += 200
        if any(k in n["cls"] for k in ("Tab", "Button", "ImageView", "TextView")):
            score += 30
        if n["text"]:
            score += 25
        if n["bounds"][1] > 1400:
            score += 60
        if controller:
            score = score / 100 + controller.ucb_bonus(controller.classify_arm({"label": lab}))
        scored.append((score, n, lab or n["cls"].rsplit(".", 1)[-1], key))

    if scored:
        scored.sort(key=lambda item: -item[0])
        _, best, lab, key = scored[0]
        return {"kind": "explore", "label": lab[:60], "point": best["center"],
                "bounds": tuple(best["bounds"]), "notice": "", "key": key}
    return None


def decide_with_llm(
    nodes: list[dict],
    package: str,
    activity_name: str,
    visited: set[tuple],
    history: list[dict],
    *,
    llm_config: dict | None = None,
    llm_caller=None,
    timeout_s: float = 8.0,
    controller=None,
) -> tuple[dict | None, dict]:
    """在安全护栏内请求 LLM 做单步 UI 决策；失败则返回 (None, meta) 由调用方降级。"""
    cands = build_llm_candidates(nodes, package, visited, controller=controller)
    if not cands:
        return None, {"degraded": True, "reason": "当前界面无可用可交互候选控件"}

    prompt_cands = [
        {k: v for k, v in c.items() if k not in ("center", "_key")}
        for c in cands
    ]
    user_payload = json.dumps({
        "package": package,
        "activity": activity_name,
        "candidates": prompt_cands,
        "recent_steps": history[-5:],
    }, ensure_ascii=False)

    try:
        if llm_caller is not None:
            res = llm_caller(_LLM_SYSTEM_PROMPT, user_payload)
        else:
            if not llm_config or not llm_config.get("api_key"):
                raise RuntimeError("未配置 VSCAN_LLM_API_KEY")
            cfg = dict(llm_config)
            cfg["timeout_s"] = timeout_s
            cfg["max_tokens"] = 256
            res = llm_client.chat(cfg, system=_LLM_SYSTEM_PROMPT, user=user_payload, tag="ui-explore")
        raw_text = res.get("text") if isinstance(res, dict) else res
        validated, node = validate_llm_action(raw_text, cands)
        return {
            "llm_action": validated,
            "node": node,
        }, {"degraded": False, "reason": None}
    except Exception as exc:  # noqa: BLE001
        return None, {"degraded": True, "reason": f"{type(exc).__name__}: {exc}"}


def explore_app(
    adb_bin: str,
    serial: str,
    package: str,
    component: str,
    out_dir: Path,
    *,
    duration_s: int = 35,
    max_steps: int = 16,
    engine: str | None = None,
    llm_config: dict | None = None,
    llm_caller=None,
    reward_fn=None,
    bandit_path: Path | None = None,
) -> dict:
    """在目标 App 上执行主动探索，返回 {timeline, notices, screenshots, gaps, exploration}。"""
    eff_engine = (engine or os.environ.get("VSCAN_EXPLORE_ENGINE") or "llm").strip().lower()
    if eff_engine not in ("heuristic", "llm"):
        eff_engine = "llm"
    max_llm_steps = max(1, int(os.environ.get("VSCAN_EXPLORE_MAX_STEPS", "6")))
    stale_limit = max(2, int(os.environ.get("VSCAN_EXPLORE_STALE_STEPS", "3")))
    llm_timeout = max(3.0, float(os.environ.get("VSCAN_EXPLORE_TIMEOUT", "8")))

    w, h = screen_size(adb_bin, serial)
    timeline: list[dict] = []
    notices: list[str] = []
    screenshots: list[str] = []
    gaps: list[str] = []
    visited: set[tuple] = set()
    trace_rows: list[dict] = []
    activities: set[str] = set()
    deadline = time.monotonic() + duration_s
    dump_failures = 0
    llm_steps_used = 0
    llm_fail_streak = 0
    prev_fp = None
    stale_count = 0

    log_path = out_dir / "exploration.jsonl"
    log_path.unlink(missing_ok=True)
    for step_no in range(1, STEP_SCREENSHOT_LIMIT + 1):
        (out_dir / f"step_{step_no:02d}.png").unlink(missing_ok=True)

    def _log_step(row: dict):
        trace_rows.append(row)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    def snap(name: str):
        data = _adb(adb_bin, serial, "exec-out", "screencap", "-p", binary=True, timeout=10)
        if data.startswith(b"\x89PNG"):
            (out_dir / name).write_bytes(data)
            if name not in screenshots:
                screenshots.append(name)

    def capture_step(step_no: int, nodes: list[dict], bounds: tuple[int, int, int, int] | None = None) -> dict:
        filtered_danger_count = sum(_is_dangerous(node) for node in nodes)
        screenshot = None
        if step_no <= STEP_SCREENSHOT_LIMIT:
            name = f"step_{step_no:02d}.png"
            data = _adb(adb_bin, serial, "exec-out", "screencap", "-p", binary=True, timeout=10)
            if _save_annotated_step(data, out_dir / name, step_no, bounds):
                screenshots.append(name)
                screenshot = name
        return {
            "screenshot": screenshot,
            "bounds": list(bounds) if bounds is not None else None,
            "filtered_danger_count": filtered_danger_count,
        }

    def do_swipe(direction: str = "down"):
        if direction == "up":
            pts = (w // 2, int(h * 0.28), w // 2, int(h * 0.72))
        elif direction == "left":
            pts = (int(w * 0.8), h // 2, int(w * 0.2), h // 2)
        elif direction == "right":
            pts = (int(w * 0.2), h // 2, int(w * 0.8), h // 2)
        else:
            pts = (w // 2, int(h * 0.74), w // 2, int(h * 0.26))
        _adb(adb_bin, serial, "shell", "input", "swipe", *map(str, pts), "320", timeout=8)

    bandit_path = bandit_path or out_dir / "ui_bandit.json"
    controller = BanditUIController.load(bandit_path)

    def record_reward():
        action = trace_rows[-1]
        controller.update(controller.classify_arm(action), reward_fn() if reward_fn else 0.0)
        controller.save(bandit_path)

    snap("launch.png")
    for step_idx in range(max_steps):
        if time.monotonic() >= deadline:
            break
        fg, act = foreground_info(adb_bin, serial)
        act_full = f"{fg}/{act}" if fg and act else (fg or "")
        if act_full:
            activities.add(act_full)
        nodes = parse_nodes(dump_ui(adb_bin, serial))
        if fg and fg != package and fg not in PERM_PKGS:
            step_evidence = capture_step(step_idx + 1, nodes)
            _adb(adb_bin, serial, "shell", "input", "keyevent", "4", timeout=8)
            ts_now = int(time.time() * 1000)
            label = "返回目标应用"
            timeline.append({
                "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                "signal": "UI_BACK", "action": "back", "label": label,
                "decision_source": "heuristic", "ts": ts_now, **step_evidence,
            })
            _log_step({
                "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                "engine": eff_engine, "decision_source": "heuristic",
                "action": "back", "node_id": None, "label": label,
                "reason": "前台不在目标应用", "degraded": False,
                "degradation_reason": None, **step_evidence,
            })
            time.sleep(0.8)
            fg2, _ = foreground_info(adb_bin, serial)
            if fg2 != package and fg2 not in PERM_PKGS:
                _adb(adb_bin, serial, "shell", "am", "start", "--user", "0", "-n", component, timeout=12)
                time.sleep(1.5)
            record_reward()
            continue

        if not nodes:
            dump_failures += 1
            step_evidence = capture_step(step_idx + 1, nodes)
            do_swipe("down")
            ts_now = int(time.time() * 1000)
            timeline.append({
                "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                "signal": "UI_SWIPE", "action": "swipe", "label": "页面滑动触发加载",
                "decision_source": "heuristic", "ts": ts_now, **step_evidence,
            })
            _log_step({
                "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                "engine": eff_engine, "decision_source": "heuristic",
                "action": "swipe", "node_id": None, "label": "页面滑动触发加载",
                "reason": "UI XML 不可用，执行下滑触发", "degraded": eff_engine == "llm",
                "degradation_reason": "uiautomator dump 为空" if eff_engine == "llm" else None,
                **step_evidence,
            })
            if dump_failures >= 2:
                _adb(adb_bin, serial, "shell", "monkey", "-p", package,
                     "--pct-touch", "60", "--pct-motion", "25", "--pct-nav", "15",
                     "--ignore-crashes", "--ignore-timeouts", "10", timeout=15)
                timeline.append({
                    "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                    "signal": "UI_MONKEY", "action": "monkey", "label": "自动化随机交互触发",
                    "decision_source": "heuristic", "ts": int(time.time() * 1000),
                    "screenshot": None, "bounds": None, "filtered_danger_count": 0,
                })
            time.sleep(1.5)
            record_reward()
            continue

        # 捕获首屏/弹窗隐私政策正文
        screen_notices = [n["label"] for n in nodes if n["pkg"] == package and n["label"] and NOTICE_HINT.search(n["label"])]
        if screen_notices and not notices:
            para = "\n".join(dict.fromkeys(
                n["label"] for n in nodes
                if n["pkg"] == package and n["label"] and (NOTICE_HINT.search(n["label"]) or len(n["label"]) >= 18)
            ))[:4000]
            if len(para) >= 30:
                snap("notice.png")
                notices.append(para)

        # 停滞指纹检测
        fp = (act_full, tuple((n["label"], n["rid"], n["bounds"]) for n in nodes[:25]))
        stale_count = stale_count + 1 if fp == prev_fp else 0
        prev_fp = fp

        decision_source = "heuristic"
        degraded = False
        degradation_reason = None
        step_reason = "启发式规则匹配"
        chosen_node_id = None
        chosen_control = None

        # 1) 系统权限与隐私弹窗始终确定性优先处理
        action = _pick_priority_dialog(nodes, package, fg, visited)

        # 2) 若启用 LLM 模式且未命中优先弹窗，走受约束 LLM 决策并在任何异常时自动降级
        if action is None and fg not in PERM_PKGS and eff_engine == "llm":
            if stale_count >= stale_limit:
                degraded = True
                degradation_reason = f"页面连续 {stale_count} 步无变化，触发停滞回退策略"
                decision_source = "stagnation"
                step_evidence = capture_step(step_idx + 1, nodes)
                _adb(adb_bin, serial, "shell", "input", "keyevent", "4", timeout=8)
                ts_now = int(time.time() * 1000)
                timeline.append({
                    "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                    "signal": "UI_BACK", "action": "back", "label": "停滞返回上一页",
                    "decision_source": "stagnation", "ts": ts_now, **step_evidence,
                })
                _log_step({
                    "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                    "engine": eff_engine, "decision_source": "stagnation",
                    "action": "back", "node_id": None, "label": "停滞返回上一页",
                    "reason": degradation_reason, "degraded": True,
                    "degradation_reason": degradation_reason, **step_evidence,
                })
                stale_count = 0
                time.sleep(1.2)
                record_reward()
                continue
            elif llm_fail_streak >= 2:
                degraded = True
                degradation_reason = "LLM 连续失败 2 次，本轮熔断切回启发式"
            elif llm_steps_used >= max_llm_steps:
                degraded = True
                degradation_reason = f"已达 LLM 步数上限 ({max_llm_steps})，后续切回启发式"
            else:
                llm_out, meta = decide_with_llm(
                    nodes, package, act_full, visited,
                    [{"step": r["step"], "action": r["action"], "label": r["label"]} for r in trace_rows[-5:]],
                    llm_config=llm_config, llm_caller=llm_caller, timeout_s=llm_timeout, controller=controller,
                )
                if llm_out is not None:
                    llm_fail_streak = 0
                    llm_steps_used += 1
                    decision_source = "llm"
                    act_obj = llm_out["llm_action"]
                    node = llm_out["node"]
                    step_reason = act_obj["reason"]
                    chosen_node_id = act_obj["node_id"]
                    if node is not None:
                        chosen_control = {key: node[key] for key in ("id", "label", "rid", "cls", "bounds")}
                    if act_obj["action"] == "done":
                        step_evidence = capture_step(step_idx + 1, nodes)
                        ts_now = int(time.time() * 1000)
                        _log_step({
                            "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                            "engine": eff_engine, "decision_source": "llm",
                            "action": "done", "node_id": None, "label": "LLM 判断探索完成",
                            "reason": step_reason, "degraded": False,
                            "degradation_reason": None,
                            **step_evidence,
                        })
                        break
                    if act_obj["action"] == "back":
                        step_evidence = capture_step(step_idx + 1, nodes)
                        ts_now = int(time.time() * 1000)
                        _adb(adb_bin, serial, "shell", "input", "keyevent", "4", timeout=8)
                        timeline.append({
                            "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                            "signal": "UI_BACK", "action": "back", "label": f"LLM 返回：{step_reason}",
                            "decision_source": "llm", "ts": ts_now, **step_evidence,
                        })
                        _log_step({
                            "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                            "engine": eff_engine, "decision_source": "llm",
                            "action": "back", "node_id": None, "label": "返回上一页",
                            "reason": step_reason, "degraded": False,
                            "degradation_reason": None, **step_evidence,
                        })
                        time.sleep(1.4)
                        record_reward()
                        continue
                    if act_obj["action"] == "scroll":
                        step_evidence = capture_step(step_idx + 1, nodes, tuple(node["bounds"]) if node else None)
                        ts_now = int(time.time() * 1000)
                        do_swipe(act_obj["direction"] or "down")
                        timeline.append({
                            "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                            "signal": "UI_SWIPE", "action": "swipe",
                            "label": f"LLM 滑动 ({act_obj['direction'] or 'down'})：{step_reason}",
                            "decision_source": "llm", "ts": ts_now, **step_evidence,
                        })
                        _log_step({
                            "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                            "engine": eff_engine, "decision_source": "llm",
                            "action": "scroll", "node_id": chosen_node_id,
                            "control": chosen_control,
                            "label": f"滑动 {act_obj['direction'] or 'down'}",
                            "reason": step_reason, "degraded": False,
                            "degradation_reason": None, **step_evidence,
                        })
                        time.sleep(1.5)
                        record_reward()
                        continue
                    # click
                    action = {
                        "kind": "explore",
                        "label": node["label"][:60],
                        "point": node["center"],
                        "bounds": tuple(node["bounds"]),
                        "notice": "",
                        "key": node["_key"],
                    }
                else:
                    llm_fail_streak += 1
                    degraded = True
                    degradation_reason = meta.get("reason") or "LLM 决策不可用，已降级为启发式"

        # 3) 启发式兜底或默认路径
        if action is None:
            action = pick_action(nodes, package, fg, visited, controller)

        if action is None:
            step_evidence = capture_step(step_idx + 1, nodes)
            ts_now = int(time.time() * 1000)
            do_swipe("down")
            timeline.append({
                "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
                "signal": "UI_SWIPE", "action": "swipe", "label": "下滑浏览触发内容请求",
                "decision_source": decision_source, "ts": ts_now, **step_evidence,
            })
            _log_step({
                "step": step_idx + 1, "ts": ts_now, "activity": act_full,
                "engine": eff_engine, "decision_source": decision_source,
                "action": "swipe", "node_id": None, "label": "下滑浏览触发内容请求",
                "reason": "无未访问控件，下滑加载", "degraded": degraded,
                "degradation_reason": degradation_reason, **step_evidence,
            })
            time.sleep(1.8)
            record_reward()
            continue

        if "key" in action:
            visited.add(action["key"])
        if action["notice"]:
            if not notices:
                snap("notice.png")
            notices.append(action["notice"])
        x, y = action["point"]
        step_evidence = capture_step(step_idx + 1, nodes, action["bounds"])
        ts_now = int(time.time() * 1000)
        _adb(adb_bin, serial, "shell", "input", "tap", str(x), str(y), timeout=8)
        sig_map = {"permission": "PERM_ALLOW", "consent": "CONSENT_TAP", "checkbox": "CONSENT_CHECK"}
        timeline.append({
            "evidence_id": f"UI-{len(timeline)+1}", "phase": "interaction",
            "signal": sig_map.get(action["kind"], "UI_TAP"),
            "action": action["kind"], "label": action["label"],
            "decision_source": decision_source,
            "reason": step_reason if decision_source == "llm" else None,
            "point": [x, y], "ts": ts_now, **step_evidence,
        })
        _log_step({
            "step": step_idx + 1, "ts": ts_now, "activity": act_full,
            "engine": eff_engine, "decision_source": decision_source,
            "action": action["kind"], "node_id": chosen_node_id,
            "control": chosen_control,
            "label": action["label"], "reason": step_reason,
            "degraded": degraded, "degradation_reason": degradation_reason, **step_evidence,
        })
        time.sleep(1.6)
        record_reward()
        if step_idx == 4:
            snap("explore.png")

    snap("explore.png")
    degraded_reasons = list(dict.fromkeys(
        r["degradation_reason"] for r in trace_rows if r.get("degraded") and r.get("degradation_reason")
    ))
    exploration = {
        "engine": eff_engine,
        "steps": len(trace_rows),
        "rl_bandit": controller.summary(),
        "total_danger_filtered": sum(r["filtered_danger_count"] for r in trace_rows),
        "llm_steps": sum(1 for r in trace_rows if r.get("decision_source") == "llm"),
        "heuristic_steps": sum(1 for r in trace_rows if r.get("decision_source") == "heuristic"),
        "degradation_count": sum(1 for r in trace_rows if r.get("degraded")),
        "degradation_reasons": degraded_reasons,
        "max_llm_steps": max_llm_steps,
        "activities": sorted(activities),
    }
    if degraded_reasons:
        gaps.append(f"LLM 探索降级 {exploration['degradation_count']} 次：{degraded_reasons[0]}")
    return {
        "timeline": timeline,
        "notices": notices,
        "screenshots": screenshots,
        "gaps": gaps,
        "exploration": exploration,
    }
