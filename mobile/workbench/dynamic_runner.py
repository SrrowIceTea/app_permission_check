"""移动端统一动态采集、规则关联、在线 AI 研判与 PDF 报告生成编排器。"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

from mobile.ai import llm_client
from mobile.workbench import (
    frida_monitor, pcap_extract, policy_resolver, risk_model, static_adapter, ui_explorer, ui_recording, ui_steps,
)
from mobile.workbench.store import ROOT, now, read_json, write_json

APPOPS_MAP = {
    "FINE_LOCATION": "location", "COARSE_LOCATION": "location", "GPS": "location",
    "CAMERA": "camera", "RECORD_AUDIO": "microphone",
    "READ_CONTACTS": "contacts", "READ_CALENDAR": "calendar",
    "READ_CALL_LOG": "call_log", "READ_SMS": "sms",
    "READ_CLIPBOARD": "clipboard", "READ_PHONE_STATE": "device_id",
    "BLUETOOTH_SCAN": "bluetooth", "WIFI_SCAN": "wifi_scan",
}
TLS_PII_TAGS = {"device_id", "location", "phone_info", "account"}
POLICY_DISCLOSURES = {
    "location": r"位置|定位|经纬度|地理|GPS|\b(?:location|geolocation|gps)\b",
    "device_id": r"设备信息|设备型号|唯一设备|硬件序列号|IMEI|OAID|Android ID|设备.{0,3}(?:标识|识别|编号|序列号)|\b(?:IMEI|IMSI|MEID|OAID|AAID|Android[\s_-]*ID|device[\s_-]+id(?:entifiers?)?)\b",
    "installed_apps": r"(?:应用|软件|进程)(?:安装)?列表|已安装应用|\b(?:installed apps|app list)\b",
    "wifi_info": r"Wi[\s-]?Fi|无线网络|\b(?:MAC|SSID|BSSID)\b",
    "clipboard": r"剪贴板|剪切板|粘贴板|\bclipboard\b",
    "contacts": r"通讯录|联系人|\b(?:contacts|address book)\b",
    "phone_info": r"手机号|手机号码|电话|SIM|MAC|Wi-?Fi|\b(?:phone|mobile) number\b",
    "bluetooth": r"蓝牙|\bbluetooth\b",
    "account": r"账[号户]|帐[号户]|登录|用户标识|电子邮箱|邮箱|\b(?:account|email|user[\s_-]*id)\b",
    "camera": r"相机|摄像头|\bcamera\b",
    "microphone": r"麦克风|录音|\bmicrophone\b",
    "calendar": r"日历|\bcalendar\b",
    "call_log": r"通话记录|\bcall (?:history|logs?)\b",
    "sms": r"短信|\bSMS\b",
}
POLICY_TYPE_ALIASES = {"android_id": "device_id", "wifi_scan": "wifi_info"}
CROSS_BORDER_DOMAINS = (
    "googleapis.com", "google-analytics.com", "firebaseio.com", "doubleclick.net",
    "googlesyndication.com", "facebook.com", "appsflyer.com", "adjust.com",
    "amazonaws.com", "cloudfront.net", "didiglobal.com", "tiktokv.com",
    "byteoversea.com", "crashlytics.com", "sentry.io",
)
CROSS_BORDER_SUFFIXES = (".us", ".jp", ".sg", ".eu", ".uk")


def find_adb() -> str | None:
    found = shutil.which("adb") or shutil.which("adb.exe")
    if found:
        return found
    for base in (os.environ.get("ANDROID_SDK_ROOT"), os.environ.get("ANDROID_HOME"),
                 str(Path.home() / "AppData/Local/Android/Sdk")):
        if base:
            cand = Path(base) / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
            if cand.is_file():
                return str(cand)
    return None


def list_devices() -> list[dict]:
    adb = find_adb()
    if not adb:
        return []
    try:
        out = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=8).stdout
    except Exception:  # noqa: BLE001
        return []
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append({"serial": parts[0], "detail": " ".join(parts[2:])})
    devices.sort(key=lambda d: (0 if d["serial"].startswith("emulator-") else 1, d["serial"]))
    return devices


def _parse_appops(raw: str, elapsed_s: float, now_ms: int, package: str) -> list[dict]:
    rows = []
    unit = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}
    for line in raw.splitlines():
        m = re.match(r"^\s*([A-Z_]+):[^\n]*?; time=\+((?:\d+(?:ms|d|h|m|s))+)(?: ago)?(?:;|\s|$)", line)
        if not m or m[1] not in APPOPS_MAP:
            continue
        age = sum(int(n) * unit[u] for n, u in re.findall(r"(\d+)(ms|d|h|m|s)", m[2]))
        if age > elapsed_s + 5:
            continue
        rows.append({
            "evidence_id": f"APPOPS-{len(rows) + 1}",
            "api": f"Android AppOps / {m[1]}",
            "data_type": APPOPS_MAP[m[1]],
            "outcome": "obtained",
            "value_count": 1,
            "value_preview": f"系统确认访问 ({m[1]})",
            "package": package,
            "ts": int(now_ms - age * 1000),
        })
    return rows


def _adb(adb_bin: str, serial: str, *args: str, timeout: int = 30) -> str:
    proc = subprocess.run([adb_bin, "-s", serial, *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip()[-400:] or f"adb {args[0]} 失败")
    return proc.stdout.strip()


def run_dynamic(runtime, task_id: str, job, *, serial: str | None = None, duration_s: int = 35,
                explore_engine: str | None = None, skip_unconfigured: bool = False) -> dict:
    """在已连接的 Android 设备/模拟器上执行真实动态采集（Frida + PCAP + 主动 UI 探索 + AppOps）。"""
    store = runtime.store
    task = store.get(task_id)
    if not task or task.get("origin") != "uploaded_apk":
        raise ValueError("仅支持对已上传 APK 执行动态采集")
    gaps: list[str] = []

    def cleanup(label, fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            gaps.append(f"{label} 清理失败：{exc}")

    try:
        if serial is not None and (not isinstance(serial, str) or not serial.strip()):
            raise ValueError("adb_serial 必须是非空序列号")
        target_serial = serial or os.environ.get("VSCAN_ADB_SERIAL", "").strip()
        emulator = runtime.emulator
        if not target_serial and emulator is None:
            reason = "未指定授权设备序列号；请设置 VSCAN_ADB_SERIAL 或显式传入 adb_serial"
            if skip_unconfigured:
                gaps.append(reason)
                store.stage(task_id, "dynamic", "blocked", reason)
                return {"task_id": task_id, "skipped": True, "reason": reason}
            raise RuntimeError(reason)
        if not target_serial:
            target_serial = emulator.serial
            job.stage = f"等待模拟器 {target_serial} 启动完成"
            store.stage(task_id, "dynamic", "running", job.stage)
            if not emulator.wait_until_ready(timeout_s=180, is_cancelled=lambda: job.cancelled):
                raise RuntimeError("用户取消" if job.cancelled else f"指定 AVD {target_serial} 未就绪，已阻断动态采集")

        adb = find_adb()
        if not adb:
            raise RuntimeError("未找到 adb，请配置 Android SDK")
        if not any(device["serial"] == target_serial for device in list_devices()):
            raise RuntimeError(f"授权设备 {target_serial} 不在线，已阻断动态采集")

        cache = store.cache_dir(task)
        apk = (cache / "uploaded.apk") if cache else None
        if not apk or not apk.is_file():
            raise ValueError("找不到缓存的 APK 文件")
        package = task.get("apk", {}).get("package")
        if not package:
            raise ValueError("静态扫描尚未解析出包名，请先完成静态分析")

        task_dir = store.task_dir(task_id)
        session_dir = task_dir / "dynamic-session"
        session_dir.mkdir(parents=True, exist_ok=True)
        keylog_file = session_dir / "sslkeylog.log"
        keylog_file.unlink(missing_ok=True)
        store.stage(task_id, "dynamic", "running", f"正在等待设备 {target_serial} 完全就绪")
        job.stage = f"等待 {target_serial} 系统服务就绪"

        # 0. 确保 Android 系统与 PackageManager 已完成启动（防止开机中途 adb install 报找不到 package 服务）
        for _ in range(45):
            if job.cancelled:
                raise RuntimeError("用户取消")
            try:
                booted = _adb(adb, target_serial, "shell", "getprop", "sys.boot_completed", timeout=6)
                if booted == "1":
                    pm_ok = _adb(adb, target_serial, "shell", "pm", "path", "android", timeout=8)
                    if "package:" in pm_ok:
                        break
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
            time.sleep(2.0)
        else:
            raise RuntimeError(f"授权设备 {target_serial} 的系统或包管理服务未就绪，已阻断 APK 安装")

        # 1. 安装并重置应用数据
        job.stage = f"安装 APK 到 {target_serial}"
        out_inst = _adb(adb, target_serial, "install", "-r", str(apk), timeout=180)
        if "Success" not in out_inst:
            raise RuntimeError(f"APK 安装失败：{out_inst}")
        try:
            _adb(adb, target_serial, "shell", "pm", "clear", "--user", "0", package, timeout=20)
        except RuntimeError:
            pass

        resolved = _adb(adb, target_serial, "shell", "cmd", "package", "resolve-activity",
                        "--brief", "--user", "0", "-a", "android.intent.action.MAIN",
                        "-c", "android.intent.category.LAUNCHER", "-p", package, timeout=15).splitlines()
        component = resolved[-1].strip() if resolved else ""
        if not component.startswith(package + "/"):
            raise RuntimeError(f"无法解析 {package} 的启动 Activity")

        # AI 是可选能力；在启动任何采集资源前确定探索模式。
        eff_engine = (explore_engine or os.environ.get("VSCAN_EXPLORE_ENGINE") or "llm").strip().lower()
        llm_cfg = None
        if eff_engine == "llm":
            try:
                llm_cfg = _load_llm_config()
            except llm_client.ConfigError as exc:
                gaps.append(f"LLM 探索配置未就绪，已降级为启发式探索：{exc}")
                eff_engine = "heuristic"
        else:
            eff_engine = "heuristic"

        remote_pcap = f"/data/local/tmp/vscan_{task_id}.pcap"
        pid_file = f"{remote_pcap}.pid"
        pcap_active = False
        job.stage = "启动网络抓包与 Frida 监控"
        with ExitStack() as resources:
            try:
                _adb(adb, target_serial, "shell", f"rm -f {remote_pcap} {pid_file}")
                pcap_proc = subprocess.Popen(
                    [adb, "-s", target_serial, "shell",
                     f"echo $$ > {pid_file} && exec tcpdump -i any -s 0 -U -w {remote_pcap} >/dev/null 2>&1"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )

                def reap_pcap():
                    try:
                        pcap_proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pcap_proc.kill()
                        pcap_proc.wait(timeout=3)

                def stop_pcap():
                    if pcap_proc.poll() is None:
                        _adb(adb, target_serial, "shell",
                             f'if [ -s {pid_file} ]; then kill -INT "$(cat {pid_file})"; fi',
                             timeout=10)

                resources.callback(cleanup, "tcpdump 宿主进程", reap_pcap)
                resources.callback(cleanup, "tcpdump", stop_pcap)
                time.sleep(1.0)
                pcap_active = pcap_proc.poll() is None
                if not pcap_active:
                    gaps.append("tcpdump 启动失败：抓包进程已退出")
            except Exception as exc:  # noqa: BLE001
                gaps.append(f"tcpdump 启动失败：{exc}")

            frida_sess = frida_monitor.FridaSession(adb, target_serial, package)
            resources.callback(cleanup, "ADB forward", frida_sess.remove_forward)
            resources.callback(cleanup, "Frida", frida_sess.stop)
            # SSL_CTX 可能仍持有 Frida 回调，因此先停止 App。
            resources.callback(cleanup, "App", _adb, adb, target_serial, "shell", "am",
                               "force-stop", "--user", "0", package, timeout=10)
            started_mono = time.monotonic()
            _adb(adb, target_serial, "shell", "am", "start", "--user", "0", "-n", component, timeout=20)
            time.sleep(0.6)
            frida_sess.attach()

            job.stage = f"主动 UI 探索与流量触发（{duration_s}s · {'LLM辅助' if eff_engine == 'llm' else '启发式'}）"
            previous = len(frida_sess.reads), len(frida_sess.flows)
            seen_activities = {ui_explorer.foreground_info(adb, target_serial)}

            def step_reward():
                nonlocal previous
                activity = ui_explorer.foreground_info(adb, target_serial)
                new_activity = activity[0] == package and activity not in seen_activities
                seen_activities.add(activity)
                counts = len(frida_sess.reads), len(frida_sess.flows)
                reward = 3.0 * (counts[0] - previous[0]) + 2.0 * (counts[1] - previous[1]) + new_activity
                previous = counts
                return reward or -0.5

            ui_res = ui_recording.explore(
                adb, target_serial, package, component, session_dir,
                duration_s=duration_s, max_steps=16, engine=eff_engine, llm_config=llm_cfg,
                reward_fn=step_reward, bandit_path=cache / "ui_bandit.json",
            )
            elapsed = time.monotonic() - started_mono

        # 5. 采集资源已回收，拉取 AppOps 与 PCAP
        job.stage = "汇总动态证据与流量解析"
        keylog_path = None
        if frida_sess.keylog_lines:
            keylog_file.write_text("\n".join(frida_sess.keylog_lines) + "\n", encoding="utf-8")
            keylog_path = keylog_file
        gaps.extend(frida_sess.gaps)
        gaps.extend(ui_res.get("gaps", []))

        appops_reads = []
        try:
            ops_raw = _adb(adb, target_serial, "shell", "cmd", "appops", "get", "--user", "0", package, timeout=15)
            (session_dir / "appops.txt").write_text(ops_raw, encoding="utf-8")
            appops_reads = _parse_appops(ops_raw, elapsed, int(time.time() * 1000), package)
        except Exception as exc:  # noqa: BLE001
            gaps.append(f"AppOps 读取失败：{exc}")

        pcap_flows: list[dict] = []
        if pcap_active:
            try:
                local_pcap = session_dir / "capture.pcap"
                _adb(adb, target_serial, "pull", remote_pcap, str(local_pcap), timeout=30)
                _adb(adb, target_serial, "shell", f"rm -f {remote_pcap} {pid_file}", timeout=10)
                pcap_flows, _ = pcap_extract.parse_pcap(local_pcap, keylog_path=keylog_path)
            except Exception as exc:  # noqa: BLE001
                gaps.append(f"PCAP 拉取/解析失败：{exc}")

        # 6. 合并多路证据、多源隐私政策提取与条款检查，生成标准 bundle.json (v1)
        reads = frida_sess.reads + appops_reads
        consent = frida_sess.consent + ui_res["timeline"]
        flows = frida_sess.flows + pcap_flows
        cleanup("UI 步骤时序关联", ui_steps.store_observations, task_dir, ui_res.get("ui_replay_id"), reads, flows)
        notices = ui_res.get("notices", [])
        job.stage = "提取隐私政策与条款检查"
        policy_obj = policy_resolver.resolve_policy(
            apk,
            package,
            notices,
            rules_db=runtime.rules,
            version=runtime.version,
            extra_urls=_observed_policy_urls(consent, flows),
        )
        gaps.extend(policy_obj.get("gaps", []))
        policy_text = policy_obj.get("text") or ""

        # 写出原始 JSONL 以便复核与报告引用
        for fname, rows in (("privacy.jsonl", reads), ("consent.jsonl", consent), ("flows.jsonl", flows)):
            (session_dir / fname).write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8"
            )

        dyn_findings = _derive_findings(reads, consent, flows, task, policy_obj=policy_obj, gaps=gaps)
        explore_summary = ui_res.get("exploration") or {}
        capture_label = (
            "Frida + PCAP(DNS/SNI/HTTP) + AppOps + ActiveUI(LLM-Guarded)"
            if explore_summary.get("engine") == "llm"
            else "Frida + PCAP(DNS/SNI/HTTP) + AppOps + ActiveUI"
        )

        bundle = {
            "bundle_version": "1",
            "generated_at": now(),
            "source": "live_android",
            "capture_method": capture_label,
            "app": {
                "package": package,
                "name": task["name"],
                "apk_sha256": task["apk"].get("sha256"),
                "device": target_serial,
                "permissions": task["apk"].get("permissions", []),
            },
            "rules": task.get("rules", {}),
            "dynamic": {
                "reads": reads,
                "consent_timeline": consent,
                "exploration": explore_summary,
            },
            "traffic": {"flows": flows},
            "policy": policy_obj,
            "findings": dyn_findings,
            "screenshots": ui_res.get("screenshots", []),
            "gaps": gaps,
        }

        # 五因子可解释隐私风险量化与正交置信度评估
        static_data = read_json(cache / "workbench-static.json", {}) if cache else {}
        risk_assessment = risk_model.assess_task(
            static_data, bundle, rules_db=runtime.rules, android_version=runtime.version
        )
        bundle["risk_assessment"] = risk_assessment
        write_json(task_dir / "bundle.json", bundle)

        static_count = task["counts"].get("findings") or 0
        store.stage(task_id, "dynamic", "done",
                    f"采集完成：{len(reads)} 条敏感访问，{len(flows)} 条网络流，风险分 {risk_assessment['total_score']}（{risk_assessment['risk_band_zh']}）")
        store.patch(
            task_id,
            state="done",
            counts={
                "findings": static_count + len(dyn_findings),
                "reads": len(reads),
                "consent_events": len(consent),
                "flows": len(flows),
            },
            risk={
                "total_score": risk_assessment["total_score"],
                "risk_band": risk_assessment["risk_band"],
                "risk_band_zh": risk_assessment["risk_band_zh"],
                "confidence_level": risk_assessment["confidence"]["level"],
                "confidence_zh": risk_assessment["confidence"]["level_zh"],
            },
            policy_available=bool(policy_text),
        )
        return {"task_id": task_id, "reads": len(reads), "flows": len(flows),
                "findings": len(dyn_findings), "risk": risk_assessment["total_score"]}
    except Exception as exc:
        store.stage(task_id, "dynamic", "cancelled" if job.cancelled else "failed", str(exc)[:300])
        gaps.append(str(exc)[:300])
        raise
    finally:
        if gaps:
            with store.lock:
                current = store.get(task_id)
                store.patch(task_id, gaps=_merge_gaps(current.get("gaps", []), gaps))


def _merge_gaps(existing: list, extra: list) -> list:
    out, seen = [], set()
    for item in list(existing or []) + list(extra or []):
        key = json.dumps(item, sort_keys=True, ensure_ascii=False) if isinstance(item, (dict, list)) else str(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _observed_policy_urls(consent: list[dict], flows: list[dict]) -> list[str]:
    urls = [c["url"] for c in consent if c.get("signal") == "POLICY_VIEW" and c.get("url")]
    for flow in flows:
        url = flow.get("url")
        if not url:
            scheme, host = flow.get("scheme"), flow.get("host")
            if scheme not in ("http", "https") or not host:
                continue
            port = flow.get("dst_port")
            authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
            if port and port != (443 if scheme == "https" else 80):
                authority += f":{port}"
            url = f"{scheme}://{authority}{flow.get('path') or '/'}"
        if policy_resolver.is_policy_url(url):
            urls.append(url)
    return list(dict.fromkeys(urls))


def _derive_findings(reads: list[dict], consent: list[dict], flows: list[dict], task: dict,
                     policy_obj: dict | None = None, gaps: list | None = None) -> list[dict]:
    findings = []
    consent_ts = min((c["ts"] for c in consent if c.get("signal") == "CONSENT_TAP" and c.get("ts")), default=None)
    seen = set()
    for r in reads:
        if r.get("outcome") == "obtained" and consent_ts and r.get("ts") and r["ts"] < consent_ts:
            key = (r.get("api"), r.get("data_type"))
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "rule_id": "MOB-DYN-PRE-CONSENT",
                "title": f"同意隐私政策前读取敏感数据：{r.get('data_type')}",
                "severity": "high",
                "conclusion_level": "observed",
                "evidence_id": r.get("evidence_id"),
                "detail": f"API {r.get('api')} 在用户点击同意前被调用（{r.get('value_preview') or 'obtained'}）",
            })
    http_hosts = sorted({f["host"] for f in flows if f.get("scheme") == "http" and f.get("host")})
    if http_hosts:
        findings.append({
            "rule_id": "MOB-DYN-CLEARTEXT-HTTP",
            "title": f"检测到明文 HTTP 外发（{len(http_hosts)} 个主机）",
            "severity": "medium",
            "conclusion_level": "observed",
            "detail": "明文主机：" + ", ".join(http_hosts[:10]),
        })

    observed_types = {r.get("data_type") for r in reads if r.get("outcome") == "obtained"}
    cross_border_hosts = set()
    for flow in flows:
        tags = set(flow.get("request_tags") or [])
        observed_types.update(tags)
        host = (flow.get("host") or "").lower().rstrip(".")
        if host not in pcap_extract._SYSTEM_NOISE_HOSTS and (host.endswith(CROSS_BORDER_SUFFIXES) or any(
            host == domain or host.endswith("." + domain) for domain in CROSS_BORDER_DOMAINS
        )):
            cross_border_hosts.add(host)
        if flow.get("intercepted_tls") is True and (hits := TLS_PII_TAGS & tags):
            protocol = f"HTTP/{flow['http_version']}" if flow.get("http_version") else "HTTPS"
            source = flow.get("attribution") or "TLS 明文采集"
            path = (flow.get("path") or "/").split("?", 1)[0]
            findings.append({
                "rule_id": "MOB-DYN-TLS-PII-EGRESS",
                "title": "TLS 明文请求命中敏感数据字段",
                "severity": "high",
                "conclusion_level": "observed",
                "evidence_id": flow.get("evidence_id"),
                "detail": f"{protocol} / {source}；主机：{host or flow.get('dst_ip')}；路径：{path}；"
                          f"命中标签：{', '.join(sorted(hits))}",
            })

    policy_text = ((policy_obj or {}).get("text") or "").strip()
    observed_types = {POLICY_TYPE_ALIASES.get(t, t) for t in observed_types}
    cjk_count = sum("\u4e00" <= c <= "\u9fff" for c in policy_text)
    usable = len(policy_text) >= 1500 and cjk_count >= 0.15 * len(policy_text)
    if not usable and gaps is not None:
        gaps.append("政策正文不足 1500 字或中文占比不足 15%，未核验数据披露。")
    undisclosed = sorted(
        t for t, pattern in POLICY_DISCLOSURES.items()
        if usable and t in observed_types and not re.search(pattern, policy_text, re.I)
    )
    if undisclosed:
        findings.append({
            "rule_id": "MOB-DYN-POLICY-MISMATCH",
            "title": "隐私政策与实际行为披露不符",
            "severity": "high",
            "conclusion_level": "candidate",
            "detail": f"政策正文未匹配到披露关键词；涉及类型：{', '.join(undisclosed)}",
        })
    if cross_border_hosts:
        findings.append({
            "rule_id": "MOB-DYN-CROSS-BORDER",
            "title": "疑似境外/跨境数据传输",
            "severity": "high",
            "conclusion_level": "candidate",
            "detail": "命中域名：" + ", ".join(sorted(cross_border_hosts))
                      + "；命中境外或跨境关联域名。",
        })
    return findings


def _load_llm_config() -> dict:
    # 自动补齐 Windows 用户级环境变量（防止旧终端未刷新）
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                for env in ("VSCAN_LLM_API_KEY", "VSCAN_LLM_BASE_URL", "VSCAN_LLM_MODEL"):
                    if not os.environ.get(env):
                        try:
                            val, _ = winreg.QueryValueEx(key, env)
                            if val:
                                os.environ[env] = str(val)
                        except OSError:
                            pass
        except OSError:
            pass
    return llm_client.load_config(env_only=False)


def _is_complete_ai_review(text: str, finish_reason: str | None) -> tuple[bool, str | None]:
    if finish_reason == "length":
        return False, "输出被 max_tokens 截断"
    if len(text.strip()) < 400:
        return False, "输出过短"
    if any(section not in text for section in ("## 一、", "## 二、", "## 三、", "## 四、")):
        return False, "缺少必需章节"
    return True, None


def run_ai(runtime, task_id: str, job) -> dict:
    """调用在线 LLM 对当前任务的静态+动态+流量证据进行综合合规研判。"""
    store = runtime.store
    task = store.get(task_id)
    if not task:
        raise ValueError("没有这个任务")
    task_dir = store.task_dir(task_id)
    store.stage(task_id, "ai", "running", "正在调用在线模型进行合规研判")
    job.stage = "AI 在线合规研判"
    try:
        cfg = _load_llm_config()
        static_data = static_adapter.result(store, task, rules_db=runtime.rules, version=runtime.version)
        static_findings = static_data.get("findings", [])
        bundle = read_json(task_dir / "bundle.json", {})

        static_items = [
            {key: f.get(key) for key in ("rule_id", "display_title", "rule_type_zh", "severity", "permission_short")}
            for f in static_findings[:40]
        ]
        static_titles = {f["finding_id"]: f["display_title"] for f in static_findings if f.get("finding_id")}
        flows = (bundle.get("traffic") or {}).get("flows") or []
        domains = sorted({f.get("host") for f in flows if f.get("host")})[:40]
        http_flows = [f"{f.get('method')} http://{f.get('host')}{f.get('path','')}"
                      for f in flows if f.get("scheme") == "http"][:15]
        reads = [
            {"api": r.get("api"), "data_type": r.get("data_type"), "outcome": r.get("outcome"),
             "preview": r.get("value_preview")}
            for r in ((bundle.get("dynamic") or {}).get("reads") or [])[:40]
        ]
        pol = bundle.get("policy") or {}
        pol_lint = (pol.get("lint") or {}).get("checks") or []
        risk_obj = bundle.get("risk_assessment") or risk_model.assess_task(
            static_data, bundle, rules_db=runtime.rules, android_version=runtime.version
        )
        summary_input = {
            "app": task.get("apk", {}),
            "risk_quantification": {
                "total_score": risk_obj.get("total_score"),
                "risk_band": risk_obj.get("risk_band_zh"),
                "confidence": risk_obj.get("confidence"),
                "by_dimension": risk_obj.get("by_dimension"),
                "top_items": [
                    {"title": static_titles.get(it.get("evidence_id"), it.get("title")),
                     "conclusion_level": it.get("conclusion_level"),
                     "contributed": it.get("contributed")}
                    for it in (risk_obj.get("top_items") or [])[:8]
                ],
            },
            "static_findings_total": len(static_findings),
            "static_findings_sample": static_items,
            "dynamic_reads_total": len(reads),
            "dynamic_reads": reads,
            "traffic_flows_total": len(flows),
            "captured_domains": domains,
            "cleartext_http": http_flows,
            "dynamic_findings": bundle.get("findings") or [],
            "policy_source": pol.get("source_kind"),
            "policy_url": pol.get("url"),
            "policy_chars": pol.get("chars") or len(pol.get("text") or ""),
            "policy_text_excerpt": (pol.get("text") or "")[:4500],
            "policy_first_launch_notice": (pol.get("first_launch_notice") or "")[:1000],
            "policy_lint_summary": [
                {"req_id": c.get("req_id"), "title": c.get("title"), "result": c.get("result")}
                for c in pol_lint if c.get("check_kind") == "text_present"
            ],
            "policy_disclosed_types": [
                k for k, v in (pol.get("disclosure") or {}).items() if isinstance(v, dict) and v.get("found")
            ],
        }
        system_prompt = (
            "你是移动应用隐私合规审计专家，为竞赛评委和合规审计人员输出结构统一、结论直接、可直接落地的中文隐私合规研判报告。\n\n"
            "【严格写作规范】\n"
            "1. 必须严格按下方 4 节固定结构与 Markdown 格式输出，不得增删一级章节，不得使用 `#` 一级标题或 `####` 四级标题，全篇仅使用 `##` 和 `###` 两级标题，不得使用引用块（`>`）和代码块。\n"
            "2. 严禁任何防御性免责话术与套话：禁止出现「不能据此」「不足以」「无法判定」「不等于」「不证明」「不构成」「需人工复核」「仅供参考」「也不能排除」「无法确证」「待进一步核实」等字样；不要单独开设「证据边界」或「局限性说明」章节。\n"
            "3. 基于输入 JSON 里的真实数据直接给出专业判断，严禁编造输入中不存在的权限、API、域名、流量或条款；若某维度采集数为 0（如未捕获明文 HTTP 或动态读取为 0），用一句平实陈述说明本次未检出该项即可，不要反复做免责铺垫。\n"
            "4. 全文精炼在 1200–2200 字以内，表格每项一语中的，确保完整输出全部 4 节后再结束。\n\n"
            "【固定输出模板】\n"
            "## 一、总体风险结论\n"
            "（2–3 句总评：结合量化风险分值、风险等级、核心违规点和隐私政策覆盖情况，直接给出综合研判结论。）\n\n"
            "| 审计维度 | 实测结果 | 风险结论 |\n"
            "| --- | --- | --- |\n"
            "| 综合风险评分 | （分值 / 等级） | （一句话结论） |\n"
            "| 静态权限与 API | （命中条数及高危项） | （一句话结论） |\n"
            "| 动态采集与外发 | （敏感读取与外连域名数） | （一句话结论） |\n"
            "| 明文传输与隐私政策 | （明文条数 / 政策来源与字数） | （一句话结论） |\n\n"
            "## 二、静态权限与敏感 API 风险点\n"
            "（按风险高低归纳 3–5 条最核心的权限声明与敏感 API 调用风险，用无序列表 `- **风险项**：具体权限/API 与业务风险说明` 呈现。）\n\n"
            "## 三、动态行为、网络外发与隐私政策核验\n"
            "### 3.1 动态敏感读取与网络外发\n"
            "（用 2–4 条无序列表直接说明实测敏感读取、明文 HTTP、高频采集及核心外连域名特征。）\n\n"
            "### 3.2 隐私政策披露核验\n"
            "（用 2–3 条无序列表直接对照隐私政策来源、字数、条款检查结果与实际采集数据类型的覆盖情况。）\n\n"
            "## 四、合规依据对照与整改建议\n"
            "| 问题类型 | 对应法规依据 | 可执行整改措施 |\n"
            "| --- | --- | --- |\n"
            "| （3–5 行核心问题，对照《个人信息保护法》《常见类型移动互联网应用程序必要个人信息范围规定》《GB/T 35273》给出具体可落地的开发整改方案） |\n"
        )
        cfg["timeout_s"] = 240
        user_payload = json.dumps(summary_input, ensure_ascii=False)
        budgets = (24576, 32768, 32768)
        for attempt, max_tokens in enumerate(budgets, 1):
            cfg["max_tokens"] = max_tokens
            res = llm_client.chat(cfg, system=system_prompt, user=user_payload, tag="workbench-ai")
            complete, last_reason = _is_complete_ai_review(res.get("text") or "", res.get("finish_reason"))
            if complete:
                break
            if attempt < len(budgets):
                store.stage(task_id, "ai", "running", f"第 {attempt} 次研判：{last_reason}，正在重试")
        else:
            raise RuntimeError(f"AI 研判输出未完整生成：{last_reason}")
        review = {
            "state": "done",
            "generated_at": now(),
            "model": res.get("model") or cfg.get("model"),
            "text": res.get("text", ""),
            "usage": res.get("usage"),
            "elapsed_ms": res.get("elapsed_ms"),
            "request_sha256": res.get("request_sha256"),
            "finish_reason": res.get("finish_reason"),
            "prompt_version": "v2-structured",
        }
        write_json(task_dir / "ai-review.json", review)
        store.stage(task_id, "ai", "done", f"已完成在线研判（{review['model']}）")
        store.patch(task_id, ai_state="done")
        return review
    except Exception as exc:
        store.stage(task_id, "ai", "failed", str(exc)[:300])
        raise


def run_report(runtime, task_id: str, job) -> dict:
    """为当前任务生成完整中文 PDF 审计报告（report.pdf），直接在报告中心浏览。"""
    store = runtime.store
    task = store.get(task_id)
    if not task:
        raise ValueError("没有这个任务")
    task_dir = store.task_dir(task_id)
    store.stage(task_id, "report", "running", "正在生成 PDF 报告")
    job.stage = "生成 PDF 审计报告"

    try:
        from mobile.workbench import pdf_report

        cache = store.cache_dir(task)
        static_data = read_json(cache / "workbench-static.json", {}) if cache else {}
        bundle = read_json(task_dir / "bundle.json", {})
        if not bundle.get("risk_assessment"):
            bundle = {
                **bundle,
                "risk_assessment": risk_model.assess_task(
                    static_data, bundle, rules_db=runtime.rules, android_version=runtime.version
                ),
            }
        ai_review = read_json(task_dir / "ai-review.json", {})

        pdf_path = task_dir / "report.pdf"
        pdf_report.build_pdf(
            pdf_path,
            task=task,
            static_data=static_data,
            bundle=bundle,
            ai_review=ai_review,
            generated_at=now(),
        )
        size_kb = round(pdf_path.stat().st_size / 1024, 1)
        store.stage(task_id, "report", "done", f"PDF 报告已生成（{size_kb} KB）")
        return {"task_id": task_id, "report_id": f"task-{task_id}", "url": f"/api/reports/task-{task_id}/file"}
    except Exception as exc:
        store.stage(task_id, "report", "failed", str(exc)[:300])
        raise
