"""五因子可解释隐私风险量化模型与正交置信度评估。

单条证据得分公式：
    item_score = data_weight × path_weight × evidence_weight × necessity_weight × value_bonus

重复命中衰减：
    同一底层事实（按 (data_type, evidence_kind) 或 (permission, evidence_kind) 分组）
    第 k 次命中的衰减系数为 1 / (1 + α·(k - 1))，其中 α = 1.0。

核心原则：
1. 不抬高任何 conclusion_level（candidate / observed / correlated 原样透传）。
2. 正交置信度（confidence）不与分数相乘；当输入严重缺失（very_low）时，
   风险档位标记为 undetermined，防止把「未采集到」误读为「安全」。
3. 每一条得分均保留完整 5 因子推导链（score_derivation），完全可审计、可解释。
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from mobile.workbench import rl_engine

# ── 1. 五因子权重表 ──────────────────────────────────────────────────────────
# 数据敏感度（参考 GB/T 35273-2020 §3.2「个人敏感信息」）
DATA_WEIGHT: dict[str, float] = {
    "sensitive_personal": 3.0,  # 泄露可危害人身/财产安全（行踪轨迹、通信记录、设备唯一标识等）
    "personal": 1.0,            # 一般个人信息
    "unknown": 2.0,             # 未标注敏感度：取中位，不假设安全
}

# 危害路径权重（清单声明 < 内存读取 < 报文携带 < 读后外发关联）
PATH_WEIGHT: dict[str, float] = {
    "manifest_permission": 0.2,     # 仅静态清单/代码候选声明，未观测到实际运行读取
    "read_event": 1.0,              # 动态观测到非空敏感数据读取
    "flow_sensitive_payload": 2.0,  # 网络流量命中敏感数据形态/明文/追踪器标签
    "read_then_egress": 3.0,        # 时间窗内同时观测到敏感读取与同类别外发流量
}

# 证据强度权重（与 conclusion_level 一一对应，不抬高结论等级）
EVIDENCE_WEIGHT: dict[str, float] = {
    "candidate": 0.5,
    "observed": 1.0,
    "correlated": 1.5,
}

# 无 data_type 时（如 over_permission），用权限 severity 映射为同量纲数据敏感度
PERMISSION_SEVERITY_TO_DATA_WEIGHT: dict[str, float] = {
    "info": 0.5,
    "low": 1.0,
    "medium": 1.5,
    "high": 2.0,
    "critical": 3.0,
    "unrated": 1.5,
}

# 必要性乘数（《常见类型移动互联网应用程序必要个人信息范围规定》三十九类）
NECESSITY_WEIGHT: dict[str, float] = {
    "necessary": 1.0,    # 属于该类 App 必要数据：正常行为
    "unnecessary": 1.5,  # 超出必要范围或同意前收集：越权异常加成
    "unknown": 1.0,      # 未指定 App 分类时中性计分，不臆测
}

DECAY_ALPHA: float = 1.0

# 风险档位阈值（工程默认档位；可通过 calibrate_bands 用历史样本高尾分位标定）
BANDS: tuple[tuple[float, str, str], ...] = (
    (60.0, "critical", "多项敏感信息存在高强度读取或可关联外发证据"),
    (rl_engine.HIGH_THRESHOLD, "high", "存在敏感信息外发、明文传输或同意前收集等高风险证据"),
    (8.0, "medium", "存在多项敏感数据访问或可疑外连路径"),
    (2.0, "low", "存在少量低证据强度候选或轻微敏感访问"),
    (0.0, "info", "未发现明显敏感收集，或仅停留在清单声明层面"),
)

BAND_ZH: dict[str, str] = {
    "critical": "严重风险",
    "high": "高风险",
    "medium": "中风险",
    "low": "低风险",
    "info": "提示级",
    "undetermined": "证据不足（待补采）",
}

CONFIDENCE_BANDS: tuple[tuple[float, str, str], ...] = (
    (0.85, "high", "静态、动态与流量等关键观测齐备，覆盖面较广"),
    (0.60, "medium", "核心输入齐备，但运行时观测覆盖面有限"),
    (0.30, "low", "部分观测输入缺失，当前分值仅代表已观测片段"),
    (0.00, "very_low", "多项关键观测缺失，分数不足以独立支撑风险判定"),
)

CONFIDENCE_ZH: dict[str, str] = {
    "high": "高置信",
    "medium": "中置信",
    "low": "低置信",
    "very_low": "极低置信",
}

# 将动态采集中的简称归一化到 rules_mobile.db 的 sensitive_data_types.data_type_key
_DATA_TYPE_ALIASES: dict[str, str] = {
    "location": "precise_location",
    "gps": "precise_location",
    "fine_location": "precise_location",
    "coarse_location": "coarse_location",
    "device_id": "android_id",
    "device_info": "android_id",
    "oaid": "advertising_id",
    "gaid": "advertising_id",
    "ad_tracker": "advertising_id",
    "analytics": "usage_stats",
    "wifi_scan": "wifi_ssid_bssid",
    "wifi": "wifi_ssid_bssid",
    "bluetooth": "bluetooth_info",
    "camera": "media_images",
    "microphone": "notification_content",
    "storage": "media_images",
    "phone": "phone_number",
}

_FALLBACK_ZH: dict[str, str] = {
    "precise_location": "精确定位（行踪轨迹）",
    "coarse_location": "粗略定位",
    "android_id": "Android ID / 设备标识",
    "advertising_id": "广告/追踪标识符",
    "usage_stats": "应用使用与统计行为",
    "wifi_ssid_bssid": "WiFi 网络标识",
    "bluetooth_info": "蓝牙设备信息",
    "media_images": "相册/相机媒体",
    "contacts": "通讯录",
    "calendar": "日历",
    "call_log": "通话记录",
    "sms": "短信",
    "clipboard": "剪贴板内容",
    "imei": "IMEI 设备识别码",
    "imsi": "IMSI 识别码",
    "phone_number": "本机电话号码",
    "cleartext_network": "明文 HTTP 网络传输",
}

_FLOW_TAG_TO_DATA_TYPE: dict[str, str] = {
    "location": "precise_location",
    "地图定位": "precise_location",
    "device_id": "android_id",
    "imei": "imei",
    "imsi": "imsi",
    "oaid": "advertising_id",
    "gaid": "advertising_id",
    "广告追踪": "advertising_id",
    "ad_tracker": "advertising_id",
    "统计分析": "usage_stats",
    "analytics": "usage_stats",
    "contacts": "contacts",
    "sms": "sms",
    "clipboard": "clipboard",
    "wifi": "wifi_ssid_bssid",
}


# ── 2. 规则库敏感度与必要数据加载 ────────────────────────────────────────────
def load_sensitivity(rules_db: Path | None) -> tuple[dict[str, str], dict[str, str]]:
    """从 rules_mobile.db 读取 ({data_type_key: sensitivity}, {data_type_key: name_zh})。"""
    if not rules_db or not Path(rules_db).is_file():
        return {}, dict(_FALLBACK_ZH)
    conn = sqlite3.connect(str(rules_db))
    try:
        rows = conn.execute(
            "SELECT data_type_key, sensitivity, name_zh FROM sensitive_data_types"
        ).fetchall()
    except sqlite3.Error:
        return {}, dict(_FALLBACK_ZH)
    finally:
        conn.close()
    sens = {r[0]: r[1] for r in rows if r[0]}
    names = dict(_FALLBACK_ZH)
    for key, _, zh in rows:
        if key and zh:
            names[key] = zh
    return sens, names


def load_necessary_data(
    rules_db: Path | None,
    category_key: str | None,
    android_version: str = "36",
) -> set[str] | None:
    """从 app_categories 加载该类 App 必要数据集合；未知返回 None（中性不启用）。"""
    if not category_key or not rules_db or not Path(rules_db).is_file():
        return None
    conn = sqlite3.connect(str(rules_db))
    try:
        row = conn.execute(
            "SELECT necessary_data_json FROM app_categories "
            "WHERE category_key=? AND android_version=?",
            (category_key, str(android_version)),
        ).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    if not row:
        return None
    items = json.loads(row[0] or "[]")
    keys = {it.get("data_type_key") for it in items if isinstance(it, dict) and it.get("data_type_key")}
    return keys or None


# ── 3. 五因子单条打分与衰减聚合 ──────────────────────────────────────────────
def _data_weight(sensitivity: str | None) -> tuple[float, str]:
    sens = sensitivity or "unknown"
    w = DATA_WEIGHT.get(sens)
    if w is None:
        return DATA_WEIGHT["unknown"], f"未知敏感度 {sens!r}，按 unknown 计"
    return w, f"sensitivity={sens}"


def _path_weight(evidence_kind: str | None) -> tuple[float, str]:
    w = PATH_WEIGHT.get(evidence_kind or "")
    if w is None:
        return 1.0, f"未登记路径 {evidence_kind!r}，按 read_event 计"
    return w, f"evidence_kind={evidence_kind}"


def _evidence_weight(conclusion_level: str | None) -> tuple[float, str]:
    if conclusion_level == "policy_violation":
        raise ValueError("评分引擎不接受 policy_violation 结论等级")
    w = EVIDENCE_WEIGHT.get(conclusion_level or "")
    if w is None:
        return 1.0, f"未登记证据等级 {conclusion_level!r}，按 observed 计"
    return w, f"conclusion_level={conclusion_level}"


def _necessity_weight(
    data_type_key: str | None,
    necessary_data: set[str] | None,
    override: str | None = None,
) -> tuple[float, str]:
    if override == "unnecessary":
        return NECESSITY_WEIGHT["unnecessary"], "同意前收集属于明确非必要越权行为"
    if necessary_data is None or not data_type_key:
        return NECESSITY_WEIGHT["unknown"], "未指定 App 分类必要数据，按中性计"
    if data_type_key in necessary_data:
        return NECESSITY_WEIGHT["necessary"], f"{data_type_key} 属于该类 App 必要数据"
    return NECESSITY_WEIGHT["unnecessary"], f"{data_type_key} 超出该类 App 必要数据范围"


def score_finding(
    finding: dict,
    *,
    data_sensitivity: dict[str, str] | None = None,
    data_names: dict[str, str] | None = None,
    necessary_data: set[str] | None = None,
    weights: dict | None = None,
) -> dict:
    """对单条标准化发现计算五因子得分，保留完整可追溯 derivation。"""
    sens_map = data_sensitivity or {}
    name_map = data_names or _FALLBACK_ZH
    dt = finding.get("data_type")

    if dt:
        dw, dw_why = _data_weight(sens_map.get(dt))
    else:
        sev = str(finding.get("severity") or "").lower()
        if sev in PERMISSION_SEVERITY_TO_DATA_WEIGHT:
            dw = PERMISSION_SEVERITY_TO_DATA_WEIGHT[sev]
            dw_why = f"无具体数据类别，按权限等级 severity={sev} 替代"
        else:
            dw = PERMISSION_SEVERITY_TO_DATA_WEIGHT["unrated"]
            dw_why = f"无数据类别且 severity={sev!r}，按 unrated 计"

    pw, pw_why = _path_weight(finding.get("evidence_kind"))
    ew, ew_why = _evidence_weight(finding.get("conclusion_level"))
    nw, nw_why = _necessity_weight(dt, necessary_data, finding.get("necessity_override"))

    bonus = 1.0
    bonus_why = "非关联类结论，无值级加成"
    if finding.get("evidence_kind") == "read_then_egress":
        basis = finding.get("content_match_basis")
        if basis == "value_hash_in_payload":
            form = finding.get("value_match_form")
            if form == "raw":
                bonus = 1.3
                bonus_why = "值级命中（原值哈希匹配）"
            else:
                bonus = 1.2
                bonus_why = f"值级命中（{form or '摘要'} 形态）"
        elif basis == "shape_tag":
            bonus = 0.7
            bonus_why = "时间窗与敏感形态标签对齐（非值级原文命中）"

    if weights:
        dw *= weights["sensitivity"]
        pw *= weights["path"]
        ew *= weights["evidence"]
        nw *= weights["necessity"]
        bonus *= weights["value_bonus"]
    score = dw * pw * ew * nw * bonus
    return {
        "rule_id": finding.get("rule_id"),
        "rule_type": finding.get("rule_type"),
        "title": finding.get("title"),
        "data_type": dt,
        "data_type_zh": finding.get("data_type_zh") or (name_map.get(dt) if dt else None),
        "permission": finding.get("permission"),
        "evidence_id": finding.get("evidence_id"),
        "conclusion_level": finding.get("conclusion_level"),
        "severity": finding.get("severity"),
        "evidence_kind": finding.get("evidence_kind"),
        "score": round(score, 3),
        "score_derivation": {
            "data_weight": dw, "data_why": dw_why,
            "path_weight": pw, "path_why": pw_why,
            "evidence_weight": ew, "evidence_why": ew_why,
            "necessity_weight": nw, "necessity_why": nw_why,
            "value_bonus": bonus, "value_bonus_why": bonus_why,
        },
    }


def _decay_key(item: dict) -> tuple:
    dt = item.get("data_type")
    if dt is not None:
        return ("data_type", dt, item.get("evidence_kind"))
    perm = item.get("permission") or item.get("rule_id") or "__unidentified__"
    return ("permission", perm, item.get("evidence_kind"))


def _band(score: float, bands: tuple | None = None) -> tuple[str, str]:
    for threshold, label, meaning in (bands or BANDS):
        if score >= threshold:
            return label, meaning
    return "info", BANDS[-1][2]


def _percentile(sorted_data: list[float], p: float) -> float:
    if not sorted_data:
        return 0.0
    if len(sorted_data) == 1:
        return sorted_data[0]
    k = (len(sorted_data) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(sorted_data) - 1)
    return sorted_data[lo] + (sorted_data[hi] - sorted_data[lo]) * (k - lo)


def calibrate_bands(scores: list[float], labels: list[str] | None = None) -> tuple:
    """基于历史样本分数分布的高尾分位数 [P99, P93, P80, P60] 自适应标定风险档位阈值。"""
    if labels is None:
        labels = ["critical", "high", "medium", "low", "info"]
    if len(labels) < 2:
        raise ValueError("labels 至少需要 2 个档位")
    nonzero = sorted(float(s) for s in scores if s > 0)
    if not nonzero:
        return ((0.0, labels[-1], "未发现明显敏感收集，或仅停留在清单声明层面"),)
    n_cut = len(labels) - 1
    ps = [0.99, 0.93, 0.80, 0.60] if n_cut == 4 else [i / (n_cut + 1) for i in range(n_cut, 0, -1)]
    meanings = {label: meaning for _, label, meaning in BANDS}
    cuts = [_percentile(nonzero, p) for p in ps]
    out = [(round(c, 2), labels[i], meanings.get(labels[i], labels[i])) for i, c in enumerate(cuts)]
    out.append((0.0, labels[-1], meanings.get(labels[-1], labels[-1])))
    return tuple(out)


def _confidence(coverage: dict) -> dict:
    """正交置信度 = 0.5 × 输入完整度 + 0.5 × sqrt(观测数据类别覆盖率)。"""
    present = coverage.get("inputs_present") or {}
    weights = {"reads": 1.0, "flows": 1.0, "consent": 1.0, "permissions": 0.5, "policy": 0.5}
    total_w = sum(weights.values())
    got = sum(w for k, w in weights.items() if present.get(k))
    input_completeness = got / total_w if total_w else 0.0

    dt_cov = coverage.get("data_types_coverage_pct")
    dt_cov = (dt_cov / 100.0) if isinstance(dt_cov, (int, float)) else 0.0
    dt_cov = max(0.0, min(1.0, dt_cov))
    dt_component = dt_cov ** 0.5

    score = 0.5 * input_completeness + 0.5 * dt_component
    for threshold, label, meaning in CONFIDENCE_BANDS:
        if score >= threshold:
            return {
                "score": round(score, 3),
                "level": label,
                "level_zh": CONFIDENCE_ZH.get(label, label),
                "meaning": meaning,
                "input_completeness": round(input_completeness, 3),
                "data_type_coverage": round(dt_cov, 3),
                "missing_inputs": sorted(k for k in weights if not present.get(k)),
            }
    return {
        "score": 0.0, "level": "very_low", "level_zh": CONFIDENCE_ZH["very_low"],
        "meaning": CONFIDENCE_BANDS[-1][2],
        "input_completeness": round(input_completeness, 3),
        "data_type_coverage": round(dt_cov, 3),
        "missing_inputs": sorted(k for k in weights if not present.get(k)),
    }


def aggregate(
    findings: list[dict],
    coverage: dict,
    *,
    package: str | None = None,
    app_category: str | None = None,
    data_sensitivity: dict[str, str] | None = None,
    data_names: dict[str, str] | None = None,
    necessary_data: set[str] | None = None,
    bands: tuple | None = None,
    gaps: list | None = None,
    calibration: dict | None = None,
) -> dict:
    """将标准化发现列表聚合为 App 级五因子风险画像。"""
    weights = {f["key"]: f["calibrated"] for f in calibration["factors"]} if calibration else None
    alpha = calibration["alpha_calibrated"] if calibration else DECAY_ALPHA
    scored = [
        score_finding(
            f,
            data_sensitivity=data_sensitivity,
            data_names=data_names,
            necessary_data=necessary_data, weights=weights,
        )
        for f in findings
    ]

    groups: dict[tuple, int] = {}
    total = 0.0
    for item in sorted(scored, key=lambda x: -x["score"]):
        key = _decay_key(item)
        k = groups.get(key, 0) + 1
        groups[key] = k
        factor = 1.0 / (1.0 + alpha * (k - 1))
        contributed = item["score"] * factor
        total += contributed
        item["decay_factor"] = round(factor, 4)
        item["repeat_index"] = k
        item["contributed"] = round(contributed, 3)

    band, band_meaning = _band(total, bands=bands)
    confidence = _confidence(coverage)
    if confidence["level"] == "very_low":
        band = "undetermined"
        band_meaning = "关键输入严重缺失，当前分数不足以判定风险等级——这不等于安全，应先补齐动态采集后重跑"

    # 按危害路径/维度分解，便于前端可视化展示
    dim_meta = {
        "manifest_permission": ("静态声明与候选 API", "candidate"),
        "read_event": ("动态敏感读取（Frida/AppOps）", "observed"),
        "flow_sensitive_payload": ("敏感外发与明文流量", "observed"),
        "read_then_egress": ("读后外发时序关联", "correlated"),
    }
    by_dimension: list[dict] = []
    for ek, (label_zh, default_lvl) in dim_meta.items():
        items_k = [it for it in scored if it.get("evidence_kind") == ek]
        contrib = round(sum(it["contributed"] for it in items_k), 2)
        by_dimension.append({
            "key": ek,
            "label": label_zh,
            "conclusion_level": default_lvl,
            "count": len(items_k),
            "contributed": contrib,
            "share_pct": round((contrib / total * 100.0), 1) if total > 0 else 0.0,
        })

    # 按数据类别汇总
    by_type: dict[str, dict] = {}
    order = {"candidate": 0, "observed": 1, "correlated": 2}
    for item in scored:
        k = item["data_type"] or "__permission_only__"
        slot = by_type.setdefault(k, {
            "data_type": item["data_type"],
            "data_type_zh": item["data_type_zh"] or "权限声明 / 通用规则",
            "contributed": 0.0,
            "finding_count": 0,
            "rule_types": set(),
            "max_conclusion_level": None,
        })
        slot["contributed"] += item["contributed"]
        slot["finding_count"] += 1
        if item.get("rule_type"):
            slot["rule_types"].add(item["rule_type"])
        cur = slot["max_conclusion_level"]
        if cur is None or order.get(item.get("conclusion_level") or "", 0) > order.get(cur, 0):
            slot["max_conclusion_level"] = item.get("conclusion_level")

    by_data_type = sorted(
        (
            {**v, "rule_types": sorted(v["rule_types"]), "contributed": round(v["contributed"], 2)}
            for v in by_type.values()
        ),
        key=lambda x: -x["contributed"],
    )

    # 归一化 0~100 展示刻度（仅用于仪表盘弧度，主数值仍以透明的 raw total_score 为准）
    gauge_pct = round(min(100.0, (total / 80.0) * 100.0), 1) if total > 0 else 0.0

    return {
        "model_version": "5-factor-v1.2",
        "formula": "单条分 = 数据敏感度 × 危害路径 × 证据强度 × 非必要性 × 实值加成；总分 = Σ [单条分 / (1 + α(k-1))]",
        "alpha": alpha,
        "package": package,
        "app_category": app_category,
        "total_score": round(total, 2),
        "gauge_pct": gauge_pct,
        "risk_band": band,
        "risk_band_zh": BAND_ZH.get(band, band),
        "risk_band_meaning": band_meaning,
        "confidence": confidence,
        "findings_scored": len(scored),
        "by_dimension": by_dimension,
        "by_data_type": by_data_type[:12],
        "top_items": sorted(scored, key=lambda x: -x["contributed"])[:10],
        "necessity_enabled": necessary_data is not None,
        "gaps_count": len(gaps or []),
        "caveats": [
            "五因子分值用于排序与可解释风险画像，不替代人工或法规合规定性。",
            "正交置信度不与风险分相乘；输入缺失时将档位标为「证据不足」而非低风险。",
            f"同一底层事实重复命中按 1/(1+α(k-1))（α={alpha}）衰减，避免高频循环调用虚高分数。",
        ],
    }


# ── 4. 工作台任务证据适配：static_data + bundle -> risk_assessment ───────────
def _norm_data_type(raw: str | None, api: str | None = None) -> str | None:
    if not raw:
        return None
    key = str(raw).strip().lower()
    if key == "location" and api and "coarse" in api.lower():
        return "coarse_location"
    return _DATA_TYPE_ALIASES.get(key, key)


def assess_task(
    static_data: dict | None,
    bundle: dict | None,
    *,
    rules_db: Path | None = None,
    android_version: str = "36",
    app_category: str | None = None,
) -> dict:
    """将工作台的静态扫描结果与动态证据包统一送入五因子风险量化引擎。"""
    static_data = static_data or {}
    bundle = bundle or {}
    sens_map, name_map = load_sensitivity(rules_db)
    necessary = load_necessary_data(rules_db, app_category, android_version=android_version)

    normalized: list[dict] = []
    observed_types: set[str] = set()

    # 1) 静态候选发现（全部保持 candidate 上限与 manifest_permission 路径）
    for f in static_data.get("findings") or []:
        dt = _norm_data_type(f.get("data_type") or f.get("data_type_key"))
        if dt:
            observed_types.add(dt)
        normalized.append({
            "rule_id": f.get("rule_id"),
            "rule_type": f.get("rule_type") or "static_candidate",
            "title": f.get("title") or f.get("note") or f.get("rule_id"),
            "data_type": dt,
            "permission": f.get("permission") or f.get("matched_permission") or f.get("rule_id"),
            "severity": f.get("severity") or "medium",
            "evidence_kind": "manifest_permission",
            "conclusion_level": "candidate",
            "evidence_id": f.get("finding_id"),
        })

    dyn = bundle.get("dynamic") or {}
    reads = dyn.get("reads") or []
    consent = dyn.get("consent_timeline") or []
    flows = (bundle.get("traffic") or {}).get("flows") or []
    dyn_findings = bundle.get("findings") or []

    # 2) 动态敏感读取（仅计入实际取得数据 outcome == obtained）
    obtained_reads: list[tuple[str, int | None, dict]] = []
    for r in reads:
        if r.get("outcome") != "obtained":
            continue
        dt = _norm_data_type(r.get("data_type"), r.get("api"))
        if dt:
            observed_types.add(dt)
            obtained_reads.append((dt, r.get("ts"), r))
        normalized.append({
            "rule_id": "MOB-DYN-READ",
            "rule_type": "dynamic_read",
            "title": f"动态读取 {name_map.get(dt, dt or '敏感数据')}（{r.get('api') or 'API'}）",
            "data_type": dt,
            "permission": r.get("api"),
            "severity": "high" if sens_map.get(dt or "") == "sensitive_personal" else "medium",
            "evidence_kind": "read_event",
            "conclusion_level": "observed",
            "evidence_id": r.get("evidence_id"),
        })

    # 3) 动态敏感流量与追踪器外发 + 时间窗内「读后外发」关联
    from mobile.workbench import pcap_extract

    correlated_pairs: set[tuple[str, str]] = set()
    for fl in flows:
        tags = list(fl.get("request_tags") or fl.get("sensitive_tags") or [])
        if not tags and fl.get("host"):
            tags = pcap_extract.classify_flow(fl.get("host") or "", fl.get("path") or "")
        mapped_dts = list(dict.fromkeys(
            _FLOW_TAG_TO_DATA_TYPE[t.lower() if t.isascii() else t]
            for t in tags
            if (t.lower() if t.isascii() else t) in _FLOW_TAG_TO_DATA_TYPE
        ))
        host = fl.get("host") or fl.get("dst_ip") or "未知主机"
        fl_ts = fl.get("ts")
        for dt in mapped_dts:
            observed_types.add(dt)
            # 检查 60 秒时间窗内是否存在同类别敏感读取，若命中则生成 read_then_egress（形态级）
            matched_read = None
            for r_dt, r_ts, r_obj in obtained_reads:
                if r_dt != dt:
                    continue
                if fl_ts is None or r_ts is None or (-2000 <= (fl_ts - r_ts) <= 60000):
                    matched_read = r_obj
                    break
            if matched_read is not None and (dt, host) not in correlated_pairs:
                correlated_pairs.add((dt, host))
                normalized.append({
                    "rule_id": "MOB-CORR-READ-EGRESS",
                    "rule_type": "read_then_egress",
                    "title": f"读后外发关联：{name_map.get(dt, dt)} → {host}",
                    "data_type": dt,
                    "severity": "high",
                    "evidence_kind": "read_then_egress",
                    "conclusion_level": "correlated",
                    "content_match_basis": "shape_tag",
                    "evidence_id": f"{matched_read.get('evidence_id')}→{fl.get('evidence_id')}",
                })
            else:
                normalized.append({
                    "rule_id": "MOB-DYN-SENSITIVE-FLOW",
                    "rule_type": "sensitive_egress",
                    "title": f"外连流量命中 {name_map.get(dt, dt)}（{host}）",
                    "data_type": dt,
                    "severity": "medium",
                    "evidence_kind": "flow_sensitive_payload",
                    "conclusion_level": "observed",
                    "evidence_id": fl.get("evidence_id"),
                })

    # 4) 动态规则衍生发现（同意前收集 / 明文 HTTP）
    for df in dyn_findings:
        rid = str(df.get("rule_id") or "")
        if rid == "MOB-DYN-PRE-CONSENT":
            # 尝试从标题解析数据类型
            raw_dt = (df.get("title") or "").rsplit("：", 1)[-1].strip()
            dt = _norm_data_type(raw_dt)
            if dt:
                observed_types.add(dt)
            normalized.append({
                "rule_id": rid,
                "rule_type": "pre_consent_collection",
                "title": df.get("title"),
                "data_type": dt,
                "severity": "high",
                "evidence_kind": "read_event",
                "conclusion_level": "observed",
                "necessity_override": "unnecessary",
                "evidence_id": df.get("evidence_id"),
            })
        elif rid == "MOB-DYN-CLEARTEXT-HTTP":
            normalized.append({
                "rule_id": rid,
                "rule_type": "cleartext_http",
                "title": df.get("title"),
                "data_type": None,
                "permission": "cleartext_http",
                "severity": df.get("severity") or "medium",
                "evidence_kind": "flow_sensitive_payload",
                "conclusion_level": "observed",
                "evidence_id": df.get("evidence_id"),
            })

    # 5) 构造正交置信度输入覆盖率
    has_bundle = bool(bundle and (bundle.get("bundle_version") or bundle.get("source")))
    policy = bundle.get("policy") or {}
    total_known = max(len(sens_map), 24)
    # 静态分析 + 动态采集本身覆盖了已观测的数据类型与 Frida/AppOps/PCAP 探针面
    probe_coverage = len(observed_types)
    if has_bundle:
        # 动态探针覆盖的最小基础观测类型（Frida + AppOps 监控了位置/设备ID/通讯录/剪贴板/相机/麦克风/网络）
        probe_coverage = max(probe_coverage, 6 if (reads or flows) else 3)
    coverage = {
        "inputs_present": {
            "permissions": bool(static_data.get("available")),
            "reads": has_bundle,
            "flows": has_bundle,
            "consent": bool(has_bundle and (consent or bundle.get("capture_method"))),
            "policy": bool(policy.get("available") and policy.get("text")),
        },
        "data_types_coverage_pct": round(min(100.0, probe_coverage / total_known * 100.0), 1),
    }

    pkg = (bundle.get("app") or {}).get("package") or (static_data.get("apk") or {}).get("package")
    gaps = list(static_data.get("gaps") or []) + list(bundle.get("gaps") or [])
    calibration = rl_engine.load_calibrated_weights()
    assessment = aggregate(
        normalized,
        coverage,
        package=pkg,
        app_category=app_category,
        data_sensitivity=sens_map,
        data_names=name_map,
        necessary_data=necessary,
        gaps=gaps,
        calibration=calibration,
    )
    assessment["rl_calibration"] = calibration
    return assessment
