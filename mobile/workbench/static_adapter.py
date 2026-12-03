"""移动静态薄适配：复用内核与既有 supplement，保留来源和 candidate 上限。"""
from __future__ import annotations

import json
from pathlib import Path

from core.static import analysis, jadx, static_rules, toolchain
from mobile.tools.static_scan_thirdparty import supplement
from mobile.workbench.health import rules_info, tool_selection
from mobile.workbench.store import now, read_json, write_json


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


def result(store, task: dict) -> dict:
    cache = store.cache_dir(task)
    payload = read_json(cache / "workbench-static.json") if cache else None
    if payload:
        gaps = list(payload.get("gaps", []))
        if (task.get("stages", {}).get("decompile", {}).get("state") == "done"
                and any(map(_is_decompile_gap, gaps)) and _has_decompiled_sources(cache)):
            gaps = [g for g in gaps if not _is_decompile_gap(g)]
        gaps.extend(g for g in task.get("gaps", []) if _is_decompile_gap(g) and g not in gaps)
        return {**payload, "gaps": gaps, "status": task["state"], "cached": task.get("cache_hit", False)}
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
