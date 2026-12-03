"""只读工具就绪检查；不运行 adb，不启动设备，不读取或发出 API key。"""
from __future__ import annotations

import hashlib
import importlib.util
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from core.static import toolchain
from mobile.workbench.store import now


def installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def rules_info(path: Path, version: str) -> dict:
    result = {"version": version, "db_sha256": None, "available": False, "count": None}
    if not path.is_file():
        result["reason"] = "移动规则库不存在"
        return result
    try:
        result["db_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with closing(sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True)) as conn:
            count = conn.execute("SELECT COUNT(*) FROM risk_rules WHERE android_version=?"
                                 " AND enabled=1 AND rule_id LIKE 'MOB-%'", (version,)).fetchone()[0]
        result.update(available=count > 0, count=count,
                      reason=None if count else "所选版本没有启用的移动规则")
    except (OSError, sqlite3.Error) as exc:
        result["reason"] = f"规则库无法读取：{exc}"
    return result


def tool_selection(tools: dict) -> dict:
    """仅记录真正选中的工具路径，不把错误说明或就绪猜测作为缓存身份。"""
    return {name: tools.get(name) or None for name in ("aapt2", "dexdump", "jadx", "java")}


def describe(rules: Path, version: str, emulator=None) -> dict:
    from mobile.workbench import dynamic_runner
    tools = toolchain.describe()
    info = rules_info(rules, version)
    missing = [name for name in ("aapt2", "dexdump") if not tools.get(name)]
    if not info["available"]:
        missing.append("mobile_rules")
    dec_missing = [name for name in ("jadx", "java") if not tools.get(name)]
    reportlab = installed("reportlab")
    devices = dynamic_runner.list_devices()
    booting = bool(emulator and getattr(emulator, "booting", False))
    try:
        llm_cfg = dynamic_runner._load_llm_config()
        ai_ready = True
        ai_model = llm_cfg.get("model")
    except Exception:  # noqa: BLE001
        ai_ready = False
        ai_model = None
    dev_state = "ready" if (devices and not booting) else ("booting" if booting else "offline")
    dev_reason = (f"已连接 {devices[0]['serial']}" if (devices and not booting) else
                  f"正在启动模拟器 {emulator.serial}，上传任务将自动等待开机完成后进行动态分析" if booting else
                  "未检测到在线 Android 设备或模拟器")
    return {"status": "ok", "platform": "mobile", "service_version": "2",
            "observed_at": now(), "python": sys.executable, "tools": tools, "rules": info,
            "capabilities": {
                "static": {"available": not missing, "missing": missing},
                "decompile": {"available": not dec_missing, "missing": dec_missing},
                "dynamic": {"available": bool(devices) and not booting, "booting": booting, "devices": devices},
                "ai": {"available": ai_ready, "model": ai_model},
                "evidence_import": {"available": True},
                "reports": {"available": True, "kind": "generated_and_snapshots"},
                "report_generation": {"available": reportlab, "dependency_available": reportlab}},
            "device": {"state": dev_state, "devices": devices, "reason": dev_reason},
            "ai": {"state": "ready" if ai_ready else "unconfigured",
                   "model": ai_model,
                   "reason": f"在线模型已就绪（{ai_model}）" if ai_ready else "请配置 VSCAN_LLM_API_KEY / BASE_URL / MODEL"}}
