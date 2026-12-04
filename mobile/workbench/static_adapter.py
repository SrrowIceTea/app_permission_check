"""移动静态薄适配：复用内核与既有 supplement，保留来源和 candidate 上限。"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import time
from contextlib import closing
from pathlib import Path

from core.static import analysis, jadx, static_rules, toolchain, winpath
from mobile.tools.static_scan_thirdparty import supplement
from mobile.workbench.health import rules_info, tool_selection
from mobile.workbench.store import now, read_json, write_json


RULE_TYPE_LABELS = {
    "over_permission": "清单权限复核",
    "sensitive_read": "敏感 API 读取",
    "no_consent_read": "同意或授权前读取",
    "data_egress": "读取后外发",
    "over_collection": "超范围收集",
    "plaintext_transmission": "明文传输",
    "third_party_share": "第三方共享",
    "policy_mismatch": "政策披露不符",
}
_LEGACY_COPY = re.compile("清单声明需必要性复核|不等于|人工复核|不证明|等级封顶|仅供参考|不构成违规认定")

PERMISSION_API_HINTS: dict[str, tuple[str, ...]] = {
    "ACCESS_FINE_LOCATION": ("requestLocationUpdates", "getLastKnownLocation", "getCurrentLocation", "requestSingleUpdate", "LocationManager", "getCellLocation", "getAllCellInfo"),
    "ACCESS_COARSE_LOCATION": ("getLastKnownLocation", "requestLocationUpdates", "getCellLocation", "getAllCellInfo", "LocationManager"),
    "ACCESS_BACKGROUND_LOCATION": ("requestLocationUpdates", "getLastKnownLocation", "addGeofences", "LocationManager"),
    "READ_CONTACTS": ("ContactsContract", "CommonDataKinds"),
    "READ_CALL_LOG": ("CallLog",),
    "READ_SMS": ("SmsManager", "Telephony$Sms"),
    "READ_CALENDAR": ("CalendarContract",),
    "CAMERA": ("openCamera", "CameraManager", "takePicture", "CameraDevice"),
    "RECORD_AUDIO": ("AudioRecord", "MediaRecorder", "startRecording"),
    "READ_PHONE_STATE": ("getDeviceId", "getImei", "getMeid", "getSubscriberId", "getSimSerialNumber", "TelephonyManager"),
    "READ_PHONE_NUMBERS": ("getLine1Number", "getActiveSubscriptionInfoList", "TelephonyManager"),
    "READ_EXTERNAL_STORAGE": ("getExternalStorageDirectory", "getExternalStoragePublicDirectory", "MediaStore"),
    "WRITE_EXTERNAL_STORAGE": ("getExternalStorageDirectory", "getExternalStoragePublicDirectory", "MediaStore"),
    "READ_MEDIA_IMAGES": ("MediaStore",),
    "READ_MEDIA_VIDEO": ("MediaStore",),
    "QUERY_ALL_PACKAGES": ("getInstalledPackages", "getInstalledApplications", "queryIntentActivities"),
    "ACCESS_WIFI_STATE": ("getConnectionInfo", "getScanResults", "getWifiState", "WifiManager"),
    "CHANGE_WIFI_STATE": ("setWifiEnabled", "startScan", "WifiManager"),
    "ACCESS_NETWORK_STATE": ("getActiveNetworkInfo", "getNetworkCapabilities", "ConnectivityManager"),
    "INTERNET": ("openConnection", "HttpURLConnection", "OkHttpClient"),
    "BLUETOOTH": ("BluetoothAdapter", "getBondedDevices", "startDiscovery"),
    "BLUETOOTH_CONNECT": ("BluetoothAdapter", "getBondedDevices", "BluetoothDevice"),
    "GET_ACCOUNTS": ("getAccounts", "getAccountsByType", "AccountManager"),
    "PACKAGE_USAGE_STATS": ("queryUsageStats", "queryEvents", "UsageStatsManager"),
    "BODY_SENSORS": ("SensorManager", "registerListener"),
    "HIGH_SAMPLING_RATE_SENSORS": ("SensorManager", "registerListener"),
    "FOREGROUND_SERVICE": ("startForeground", "startForegroundService"),
    "POST_NOTIFICATIONS": ("NotificationManager", "notify"),
    "WAKE_LOCK": ("newWakeLock", "PowerManager"),
    "MODIFY_AUDIO_SETTINGS": ("AudioManager", "setMode", "setSpeakerphoneOn"),
    "VIBRATE": ("Vibrator", "vibrate"),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("NotificationListenerService", "onNotificationPosted"),
}


def _api_tokens(apis):
    return [(api["method_name"], (api.get("class_name") or "").rsplit(".", 1)[-1])
            for api in apis if api.get("method_name")]


def _enrich_findings(findings: list[dict], rules_db: Path | None, version: str | None) -> list[dict]:
    if not findings:
        return []
    rules, permissions, data_types = {}, {}, {}
    if rules_db and rules_db.is_file():
        where = " WHERE android_version = COALESCE(?, android_version)"
        with closing(sqlite3.connect(rules_db.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            rules = {row["rule_id"]: dict(row) for row in db.execute(
                "SELECT rule_id, title, rule_type, permission_name, data_type_key, basis_refs_json FROM risk_rules"
                + where, (version,))}
            permissions = dict(db.execute("SELECT permission_name, description FROM permissions" + where, (version,)))
            data_types = dict(db.execute("SELECT data_type_key, name_zh FROM sensitive_data_types" + where, (version,)))

    enriched = []
    for finding in findings:
        rule_id = finding.get("rule_id")
        rule = rules.get(rule_id, {})
        kind = finding.get("rule_type") or rule.get("rule_type")
        label = RULE_TYPE_LABELS.get(kind, kind or "静态规则")
        permission = finding.get("permission_name") or rule.get("permission_name")
        short = permission.rsplit(".", 1)[-1] if permission else None
        data_type = data_types.get(finding.get("data_type_key") or rule.get("data_type_key"))
        apis = finding.get("matched_apis") or []
        if kind == "over_permission" and permission:
            desc = (permissions.get(permission) or "").strip().rstrip("。")
            name = re.split("[；。（]", desc, maxsplit=1)[0].strip().removesuffix("权限").rstrip()
            title = f"申请{name}权限" if name else f"申请 {short} 权限"
            summary = f"清单声明 {permission}" + (f"（{desc}）" if desc else "")
        else:
            title = _LEGACY_COPY.split(rule.get("title") or finding.get("title") or "", maxsplit=1)[0].strip(" ：:；。")
            if data_type:
                title = f"{data_type} · {label}"
            elif not title or title == rule_id:
                title = f"{rule_id} · {label}" if rule_id else label
            if apis:
                names = "、".join(f"{cls}.{method}" if cls else method for method, cls in _api_tokens(apis)[:2])
                count = f" 等 {len(apis)} 个" if len(apis) > 1 else " "
                summary = f"DEX 命中 {names}{count}敏感 API 调用"
            else:
                note = (finding.get("note") or "").strip()
                summary = note if note and not _LEGACY_COPY.search(note) else title
        refs = finding.get("basis_refs") or json.loads(rule.get("basis_refs_json") or "[]")
        enriched.append({**finding, "rule_type_zh": label, "permission_name": permission,
                         "permission_short": short, "data_type_zh": data_type, "display_title": title,
                         "summary": summary, "basis_refs": [{k: ref[k] for k in ("doc", "title", "clause")
                                                             if k in ref} for ref in refs]})
    return enriched


def locate_finding_sources(store, task: dict, finding_id: str, *, rules_db: Path | None = None,
                           version: str | None = None, limit: int = 18) -> dict:
    findings = result(store, task, rules_db=rules_db, version=version)["findings"]
    finding = next((f for f in findings if f.get("finding_id") == finding_id), None)
    if finding is None:
        finding = next((f for f in findings if f.get("rule_id") == finding_id), None)
    if finding is None:
        return {"available": False, "reason": "未找到对应的静态发现项",
                "finding_id": finding_id, "tokens": [], "matches": []}

    apis = _api_tokens(finding.get("matched_apis") or [])
    permission = finding.get("permission_short")
    if permission and rules_db and rules_db.is_file():
        with closing(sqlite3.connect(rules_db.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            apis.extend((method, cls.rsplit(".", 1)[-1]) for cls, method in db.execute("""
                SELECT DISTINCT a.class_name, a.method_name FROM dangerous_apis a
                JOIN sensitive_data_types d USING (data_type_key, android_version)
                WHERE d.android_version = COALESCE(?, d.android_version)
                  AND instr(d.permission_hint, ?) > 0 AND a.class_name IS NOT NULL
                  AND length(a.method_name) > 5
                  AND a.method_name NOT IN ('invoke', 'execute', 'connect', 'create', 'remove')
                ORDER BY a.method_name, a.class_name LIMIT 8
            """, (version, permission)))

    classes = {}
    for method, cls in apis:
        classes.setdefault(method, set()).add(cls)
    hint_tokens = list(PERMISSION_API_HINTS.get(permission or "", ()))
    method_tokens = set(classes) | {t for t in hint_tokens if t[:1].islower()}
    tokens = list(dict.fromkeys(([permission] if permission else []) + hint_tokens + list(classes)))
    response = {"finding_id": finding.get("finding_id", finding_id), "rule_id": finding.get("rule_id"),
                "tokens": tokens, "matches": []}
    deadline = time.monotonic() + 1.5
    cache = store.cache_dir(task)
    tree = jadx.load_tree(cache) if cache else []
    if not tree:
        return {**response, "available": False, "reason": "当前任务尚未完成源码反编译"}

    package = (task.get("apk", {}).get("package") or "").replace(".", "/")

    def in_package(path):
        return bool(package and path.startswith(package + "/"))

    pattern = re.compile(r"(?<![\w$])(?:" + "|".join(
        re.escape(token) + (r"(?=\()" if token in method_tokens else r"(?![\w$])") for token in tokens) + ")")
    sources = cache.resolve() / "sources"
    grep_matches = _grep_sources(sources, tokens, method_tokens, pattern, permission, in_package, limit) if tokens and limit > 0 else []
    if grep_matches is not None:
        scanned = sum(1 for entry in tree if entry["path"].endswith(".java"))
        response.update(available=True, display_title=finding.get("display_title"), scanned_files=scanned, matches=grep_matches)
        return response

    paths = sorted((entry["path"] for entry in tree if entry["path"].endswith(".java")),
                   key=lambda path: (not in_package(path), path))
    scanned, ranked = 0, []
    for relative in paths[:4500] if tokens and limit > 0 else ():
        if time.monotonic() >= deadline:
            break
        try:
            target = (sources / relative).resolve()
            if Path(relative).anchor or not target.is_relative_to(sources) or winpath.size(target) > 512 * 1024:
                continue
            with open(winpath.extended(target), "rb") as handle:
                code = handle.read(512 * 1024 + 1)
        except (OSError, ValueError):
            continue
        if len(code) > 512 * 1024:
            continue
        scanned += 1
        code = code.decode("utf-8", errors="replace")
        imported = {method for method, names in classes.items() if any(name and name in code for name in names)}
        app, hits = in_package(relative), []
        for number, line in enumerate(code.splitlines(), 1):
            if time.monotonic() >= deadline:
                break
            candidates = [(token != permission and token not in imported and f".{token}(" not in line, token)
                          for token in (match[0] for match in pattern.finditer(line))]
            if candidates:
                weak, token = min(candidates)
                hits.append((weak, number, {"path": relative, "line": number, "snippet": line.strip()[:180],
                                            "token": token, "in_app_pkg": app}))
        ranked.extend((not app, weak, relative, number, hit) for weak, number, hit in sorted(hits)[:3])
    response.update(available=True, display_title=finding.get("display_title"), scanned_files=scanned,
                    matches=[item[-1] for item in sorted(ranked)[:max(0, limit)]])
    return response


def _grep_sources(sources: Path, tokens: list[str], method_tokens: set[str], pattern: re.Pattern[str],
                  permission: str | None, in_package, limit: int) -> list[dict] | None:
    git = shutil.which("git")
    if not git or not sources.is_dir():
        return None
    cmd = [git, "-c", "core.quotepath=false", "grep", "--no-index", "-n", "-I", "-F", "--max-count=3"]
    for tok in tokens:
        cmd.extend(["-e", f"{tok}(" if tok in method_tokens else tok])
    try:
        proc = subprocess.run(cmd, cwd=str(sources), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=8)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode > 1:
        return None
    ranked = []
    for raw_line in proc.stdout.splitlines():
        parts = raw_line.split(":", 2)
        if len(parts) != 3:
            continue
        rel = parts[0].replace("\\", "/")
        if not rel.endswith(".java") or Path(rel).anchor:
            continue
        try:
            line_no = int(parts[1])
            if not (sources / rel).resolve().is_relative_to(sources):
                continue
        except (OSError, ValueError):
            continue
        snippet = parts[2]
        m = pattern.search(snippet)
        if not m:
            continue
        tok = m.group(0)
        app = in_package(rel)
        weak = tok != permission and f".{tok}(" not in snippet
        ranked.append((not app, weak, rel, line_no, {
            "path": rel, "line": line_no, "snippet": snippet.strip()[:180],
            "token": tok, "in_app_pkg": app,
        }))
    return [item[-1] for item in sorted(ranked)[:max(0, limit)]]



def _has_decompiled_sources(cache: Path | None) -> bool:
    if not cache:
        return False
    tree = read_json(jadx.index_json(cache), [])
    if not isinstance(tree, list) or not tree:
        return False
    for entry in tree:
        path = entry.get("path") if isinstance(entry, dict) else None
        if isinstance(path, str) and path.endswith(".java"):
            try:
                if jadx.read_source(cache, path, max_bytes=1)["size"] > 0:
                    return True
            except (OSError, ValueError):
                continue
    return False


def _is_decompile_gap(gap) -> bool:
    return (isinstance(gap, str) and (gap == "没有产生可查看的源码" or gap.startswith("源码反编译未就绪"))
            or isinstance(gap, dict) and gap.get("kind") == "partial_decompile")


def result(store, task: dict, *, rules_db: Path | None = None, version: str | None = None) -> dict:
    cache = store.cache_dir(task)
    payload = read_json(cache / "workbench-static.json") if cache else None
    if payload:
        gaps = list(payload.get("gaps", []))
        if (task.get("stages", {}).get("decompile", {}).get("state") == "done"
                and any(map(_is_decompile_gap, gaps)) and _has_decompiled_sources(cache)):
            gaps = [g for g in gaps if not _is_decompile_gap(g)]
        gaps.extend(g for g in task.get("gaps", []) if _is_decompile_gap(g) and g not in gaps)
        enriched = {key: _enrich_findings(payload.get(key, []), rules_db, version)
                    for key in ("findings", "core_findings", "supplement_findings")}
        return {**payload, **enriched, "gaps": gaps, "status": task["state"], "cached": task.get("cache_hit", False)}
    return {"available": False, "status": task["stages"]["static"]["state"],
            "findings": [], "core_findings": [], "supplement_findings": [],
            "apk": task.get("apk", {}), "rules_evaluated": None,
            "coverage": {}, "gaps": task.get("gaps", []), "decompile": None}


def _findings(values: list[dict], source: str, rules: dict) -> list[dict]:
    findings = []
    for index, value in enumerate(values):
        rule = rules.get(value.get("rule_id"), {})
        findings.append({**value, "finding_source": source,
                         "finding_id": f"{source}:{index}:{value.get('rule_id', '')}",
                         "basis_refs": json.loads(rule.get("basis_refs_json") or "[]"),
                         "source_refs": json.loads(rule.get("source_refs_json") or "[]"),
                         "conclusion_level": "candidate"})
    return findings


def work(runtime, task_id: str, job, out: Path, *, decompile_source: bool = False) -> dict:
    store = runtime.store
    task = store.get(task_id)
    store.patch(task_id, state="running")
    tools = toolchain.describe()
    if task.get("tool_selection") != tool_selection(tools):
        reason = "工具选择在任务排队后发生变化，请重新上传以建立新缓存身份"
        store.stage(task_id, "static", "failed", reason)
        store.stage(task_id, "decompile", "blocked", "静态阶段未完成")
        store.patch(task_id, state="failed", gaps=[reason])
        raise RuntimeError(reason)
    cached = read_json(out / "workbench-static.json") if runtime.cache.has(job.digest) else None
    if cached and cached.get("available"):
        payload = {**cached, "cached": True}
        static_stage = cached["stage_states"]["static"]
        dec_stage = cached["stage_states"]["decompile"]
        if dec_stage["state"] == "done" and not _has_decompiled_sources(out):
            reason = "没有产生可查看的源码"
            dec_stage = {"state": "partial", "reason": reason}
            payload.update(status="partial", gaps=[*payload["gaps"], reason])
        store.stage(task_id, "static", static_stage["state"], static_stage.get("reason"))
        store.stage(task_id, "decompile", dec_stage["state"], dec_stage.get("reason"))
        store.patch(task_id, state=payload["status"], cache_hit=True, apk=payload["apk"], gaps=payload["gaps"],
                    counts={**task["counts"], "findings": len(payload["findings"])})
        if decompile_source and (dec_stage["state"] != "done" or not all(tools.get(name) for name in ("jadx", "java"))):
            runtime._decompile(task_id, job, out)
        return {"task_id": task_id, "static_url": task["artifact_urls"]["static"], "cached": True}
    missing = [name for name in ("aapt2", "dexdump") if not tools.get(name)]
    if not runtime.rules.is_file():
        missing.append("mobile_rules")
    if missing:
        reason = "静态工具未就绪：" + "、".join(missing)
        store.stage(task_id, "static", "blocked", reason)
        store.stage(task_id, "decompile", "blocked", "静态阶段未完成")
        store.patch(task_id, state="blocked", gaps=[reason])
        raise RuntimeError(reason)
    try:
        if rules_info(runtime.rules, runtime.version)["db_sha256"] != task["rules"]["db_sha256"]:
            raise ValueError("规则库在任务排队后发生变化，请重新上传以建立新任务")
        store.stage(task_id, "static", "running")
        job.stage = "移动静态规则扫描"
        def dex_progress(done, total, label):
            job.done, job.total = done, total
            job.stage = "静态扫描 · " + label
        raw = analysis.scan_static(out / "uploaded.apk", runtime.rules, runtime.version, out,
                                   on_dex=dex_progress)
        facts = analysis.decode_dexfacts(read_json(out / "dexfacts.json", {}))
        supp = supplement(facts, runtime.rules, runtime.version, static_rules)
        write_json(out / "static_mobile_supplement.json", supp)
        loaded = static_rules.load_rules(runtime.rules, runtime.version)
        if loaded["platform"] != "mobile":
            raise ValueError("工作台需要移动端 MOB 规则库")
        rules = {r["rule_id"]: r for r in loaded["rules"] if r["enabled"]}
        evaluated = {rid for rid, rule in rules.items() if rule["rule_type"] == "over_permission"}
        evaluated.update(r["rule_id"] for r in supp.get("rules_considered", []))
        core = _findings(raw.get("findings", []), "core_static", rules)
        extra = _findings(supp.get("findings", []), "mobile_supplement", rules)
        store.stage(task_id, "static", "done")
        apk = {**task["apk"], **raw.get("apk", {})}
        gaps = list(raw.get("apk_gaps", [])) + list(raw.get("dex_gaps", []))
        payload = {"available": True, "status": "running", "generated_at": now(), "cached": False,
                   "findings": core + extra, "core_findings": core, "supplement_findings": extra,
                   "apk": apk, "rules": task["rules"], "rules_evaluated": len(evaluated),
                   "rules_loaded": len(rules), "core_rules_visited": raw.get("rules_evaluated"),
                   "supplement_rules_considered": len(supp.get("rules_considered", [])),
                   "coverage": {"supplement": supp.get("rules_considered", []),
                                "unhandled_rule_types": raw.get("unhandled_rule_types", [])},
                   "gaps": gaps, "decompile": None,
                   "caveat": "静态扫描结果与后台自动反编译、动态抓包证据相互关联。"}
        write_json(out / "workbench-static.json", payload)
        store.patch(task_id, apk=apk, gaps=gaps,
                    counts={**task["counts"], "findings": len(payload["findings"])})
        if job.cancelled:
            store.stage(task_id, "decompile", "cancelled", "用户取消")
            store.patch(task_id, state="cancelled")
            return {"task_id": task_id, "cancelled": True}
        dec = None
        if not decompile_source:
            store.stage(task_id, "decompile", "not_requested", "待后台自动反编译")
        else:
            with runtime._decompile_lock(out.name):
                dec = _run_decompile(runtime, task_id, job, out, tools, gaps)
            if job.cancelled or (dec and dec.get("cancelled")):
                return {"task_id": task_id, "cancelled": True}
        states = store.get(task_id)["stages"]
        state = "partial" if gaps or states["decompile"]["state"] in ("blocked", "failed", "partial") else "done"
        payload.update(status=state, gaps=gaps, decompile=dec,
                       stage_states={key: states[key] for key in ("static", "decompile")})
        write_json(out / "workbench-static.json", payload)
        store.patch(task_id, state=state, apk=apk, gaps=gaps,
                    counts={**task["counts"], "findings": len(payload["findings"])})
        return {"task_id": task_id, "static_url": task["artifact_urls"]["static"], "cached": False}
    except (Exception, SystemExit) as exc:
        current = store.get(task_id)
        stages = current["stages"]
        for name in ("static", "decompile"):
            if stages[name]["state"] == "running":
                store.stage(task_id, name, "failed", str(exc))
        gaps = current.get("gaps", []) + [str(exc)]
        partial = stages["static"]["state"] == "done"
        store.patch(task_id, state="partial" if partial else "failed", gaps=gaps)
        if partial:
            payload = read_json(out / "workbench-static.json", {})
            payload.update(status="partial", gaps=gaps,
                           stage_states={key: store.get(task_id)["stages"][key]
                                         for key in ("static", "decompile")})
            write_json(out / "workbench-static.json", payload)
        raise RuntimeError(str(exc)) from exc


def _run_decompile(runtime, task_id: str, job, out: Path, tools: dict, gaps: list) -> dict | None:
    store = runtime.store
    missing = [name for name in ("jadx", "java") if not tools.get(name)]
    if missing:
        reason = "源码反编译未就绪：" + "、".join(missing)
        store.stage(task_id, "decompile", "blocked", reason)
        gaps.append(reason)
        return None
    store.stage(task_id, "decompile", "running")
    dec = analysis.decompile(out / "uploaded.apk", out, job, threads=runtime.threads)
    if job.cancelled or dec.get("cancelled"):
        store.stage(task_id, "decompile", "cancelled", "用户取消")
        store.patch(task_id, state="cancelled")
        return dec
    if dec.get("gap"):
        gaps.append(dec["gap"])
    usable = _has_decompiled_sources(out)
    state = "partial" if dec.get("gap") or not usable else "done"
    if not usable:
        reason = "没有产生可查看的源码"
        gaps.append(reason)
    elif dec.get("gap"):
        reason = dec["gap"].get("detail")
    else:
        reason = None
    store.stage(task_id, "decompile", state, reason)
    return dec


def decompile_only(runtime, task_id: str, job, out: Path) -> dict:
    """按需异步执行 JADX 反编译，不阻塞主静态与动态流程。"""
    store = runtime.store
    task = store.get(task_id)
    if not task:
        raise ValueError("没有这个任务")
    gaps = []
    dec = _run_decompile(runtime, task_id, job, out, toolchain.describe(), gaps)
    with store.lock:
        current = store.get(task_id)
        store.patch(task_id, gaps=[g for g in current.get("gaps", []) if not _is_decompile_gap(g)] + gaps)
    payload = read_json(out / "workbench-static.json", {})
    if payload:
        payload.update(gaps=[g for g in payload.get("gaps", []) if not _is_decompile_gap(g)] + gaps,
                       decompile=dec,
                       stage_states={key: current["stages"][key] for key in ("static", "decompile")})
        write_json(out / "workbench-static.json", payload)
    return {"task_id": task_id, "decompile": dec}
