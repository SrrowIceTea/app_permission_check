"""五因子风险量化模型与受约束 LLM UI 探索护栏单元测试。"""
from __future__ import annotations

import json
import math
import struct
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PIL import Image

from mobile.workbench import dynamic_runner, frida_monitor, pcap_extract, pdf_report, policy_resolver, risk_model, rl_engine, ui_explorer

RULES_DB = Path(__file__).resolve().parents[1] / "rules" / "rules_mobile.db"


class TrafficCaptureTests(unittest.TestCase):
    def test_sensitive_parameter_keys_and_values(self):
        for path in ("?platform=android", "?simple=1", "?guide=abc", "?lat=&lng=", "?gps=1"):
            self.assertEqual(pcap_extract.classify_flow("", path), [])
        self.assertEqual(pcap_extract.classify_flow("", "?device_id=472106370073200&lat=39.9042"),
                         ["device_id", "location"])

    def test_frida_keylog_dedup_and_body_preview(self):
        sess = frida_monitor.FridaSession("adb", "emulator-5580", "com.example.demo")

        def emit(kind, **data):
            sess._on_message({"type": "send", "payload": {"kind": kind, "data": data}}, None)

        line = "CLIENT_RANDOM 0011 2233"
        for value in (line, line, " "):
            emit("keylog", line=value)
        self.assertEqual(sess.keylog_lines, [line])

        url = "https://example.com/upload"
        body = '{"imei":"123"}' + " " * 512 + "email"
        emit("flow", url=url, ts=1000, attribution="Frida / java.net.URL")
        self.assertFalse(sess.flows[0]["intercepted_tls"])
        self.assertEqual(sess.flows[0]["attribution"], "Frida / java.net.URL")
        emit("flow", url=url, ts=1100, method="POST", body_preview=body,
             http_version="1.1", attribution="Frida / Native SSL_write")
        emit("flow", url=url, ts=1200, status_code=201)
        flow, = sess.flows
        self.assertTrue(flow["intercepted_tls"])
        self.assertEqual(flow["body_preview"], body[:512])
        self.assertEqual(flow["request_tags"], ["device_id"])
        self.assertEqual((flow["method"], flow["status_code"]), ("POST", 201))
        self.assertEqual((flow["http_version"], flow["attribution"]), ("1.1", "Frida / Native SSL_write"))

    def test_raw_http_pcap_excludes_system_host_on_shared_ip(self):
        packets = []
        for host in ("digitalassetlinks.googleapis.com", "api.example.cn"):
            ip = bytes.fromhex("450000000000000040060000c0000201c0000202")
            tcp = struct.pack("!HH", 50000, 80) + bytes(8) + b"\x50" + bytes(7)
            packet = ip + tcp + f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
            packets.append(struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "raw.pcap"
            path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101) + b"".join(packets))
            flow, = pcap_extract.parse_pcap(path)[0]
            self.assertEqual((flow["host"], flow["packets"]), ("api.example.cn", 1))

    def test_keylog_pcap_http2_http3_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "capture.pcap"
            keylog = Path(tmp) / "sslkeylog.log"
            keylog.write_text("CLIENT_RANDOM 0011 2233\n", encoding="utf-8")
            ip = bytes.fromhex("4500001c0000000040110000c0000201c0000202")
            packet = ip + struct.pack("!HHHH", 50000, 443, 8, 0)
            pcap.write_bytes(
                struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
                + struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet
            )
            body = '{"phone":"123"}'
            stdout = "\n".join("\t".join(row) for row in (
                ("2", "192.0.2.2", "", "443", "", "h1.example", "POST", "/send",
                 "", "", "", "", "", "", body.encode().hex(":")),
                ("2.125", "192.0.2.2", "", "443", "", "", "", "",
                 "h2.example", "POST", "/send?imei=123", "", "", "", ""),
                ("3.250", "", "2001:db8::2", "", "8443", "", "", "", "", "", "",
                 "h3.example:8443", "GET", "/geo?gps=39", ""),
                ("4", "192.0.2.2", "", "443", "", "DigitalAssetLinks.googleapis.com.:443", "GET", "/",
                 "", "", "", "", "", "", ""),
                ("4", "", "2001:db8::2", "", "8443", "", "", "", "", "", "", "", "", "", ""),
            ))
            with patch.object(pcap_extract, "_find_tshark", return_value="tshark"), patch.object(
                pcap_extract.subprocess, "run"
            ) as run:
                run.return_value.stdout = stdout
                flows, _ = pcap_extract.parse_pcap(pcap, keylog_path=keylog)
                self.assertIn(f"tls.keylog_file:{keylog}", run.call_args.args[0])
                self.assertIn("(http.request || http2.headers.path || http3.headers.path || http3) && (tls || quic || http3)",
                              run.call_args.args[0])

            raw, h1, h2, h3 = flows
            self.assertEqual([row["evidence_id"] for row in flows], ["PCAP-1", "PCAP-2", "PCAP-3", "PCAP-4"])
            self.assertEqual(h1["body_preview"], body)
            self.assertEqual(pcap_extract._body_preview(body + " " * 512), (body + " " * 512)[:512])
            for row, expected in (
                (h1, ("1.1", "POST", "h1.example", "192.0.2.2", 443, 2000, ["phone_info"])),
                (h2, ("2", "POST", "h2.example", "192.0.2.2", 443, 2125, ["device_id"])),
                (h3, ("3", "GET", "h3.example", "2001:db8::2", 8443, 3250, ["location"])),
            ):
                self.assertEqual(tuple(row[k] for k in (
                    "http_version", "method", "host", "dst_ip", "dst_port", "ts", "request_tags"
                )), expected)
                self.assertTrue(row["intercepted_tls"])
                self.assertEqual(row["attribution"], "tshark + TLS Keylog")

            with patch.object(pcap_extract, "_find_tshark", return_value=None), patch.object(
                pcap_extract.subprocess, "run"
            ) as run:
                self.assertEqual(pcap_extract.parse_pcap(pcap, keylog_path=keylog), ([raw], {}))
                run.assert_not_called()


class DynamicFindingsTests(unittest.TestCase):
    def test_tls_pii_egress_requires_interception_and_sensitive_tag(self):
        tls = {"evidence_id": "PCAP-1", "intercepted_tls": True, "http_version": "3",
               "attribution": "tshark + TLS Keylog", "host": "api.example.cn", "path": "/upload",
               "request_tags": ["device_id", "统计埋点"]}
        flows = [tls, {**tls, "intercepted_tls": False}, {**tls, "request_tags": ["统计埋点"]}]
        finding, = [f for f in dynamic_runner._derive_findings([], [], flows, {})
                    if f["rule_id"] == "MOB-DYN-TLS-PII-EGRESS"]
        self.assertEqual((finding["evidence_id"], finding["severity"]), ("PCAP-1", "high"))
        for text in ("HTTP/3", "tshark + TLS Keylog", "api.example.cn", "/upload", "device_id"):
            self.assertIn(text, finding["detail"])

    def test_policy_mismatch_compares_obtained_reads_and_flow_tags(self):
        reads = [{"outcome": "obtained", "data_type": "android_id"},
                 {"outcome": "denied", "data_type": "contacts"}]
        flows = [{"request_tags": ["location", "统计埋点"]}]
        policy = "隐私条款说明" * 250
        for text, missing in ((policy + "收集 Android ID", "location"), (policy, "device_id, location")):
            finding, = dynamic_runner._derive_findings(reads, [], flows, {}, {"text": text})
            self.assertEqual((finding["rule_id"], finding["severity"]), ("MOB-DYN-POLICY-MISMATCH", "high"))
            self.assertTrue(finding["detail"].endswith(missing))
            self.assertNotIn("contacts", finding["detail"])
        self.assertEqual(dynamic_runner._derive_findings(
            reads, [], flows, {}, {"text": policy + "收集设备型号和地理信息"}), [])

        for text in ("定位", "x" * 1500):
            gaps = []
            self.assertEqual(dynamic_runner._derive_findings(reads, [], flows, {}, {"text": text}, gaps), [])
            self.assertEqual(len(gaps), 1)

    def test_preconsent_dedup_and_noise(self):
        read = {"api": "Location.getLatitude", "data_type": "location", "outcome": "obtained", "ts": 1}
        findings = dynamic_runner._derive_findings([read, read], [{"signal": "CONSENT_TAP", "ts": 2}],
                                                   [{"host": "digitalassetlinks.googleapis.com"}], {})
        self.assertEqual([f["rule_id"] for f in findings], ["MOB-DYN-PRE-CONSENT"])

    def test_cross_border_matches_domain_boundaries_and_country_suffix(self):
        flows = [{"host": host} for host in (
            "API.GoogleApis.Com.", "api.googleapis.com", "sdk.example.sg",
            "notgoogleapis.com", "googleapis.com.example.cn",
        )]
        finding, = dynamic_runner._derive_findings([], [], flows, {})
        self.assertEqual((finding["rule_id"], finding["severity"]), ("MOB-DYN-CROSS-BORDER", "high"))
        self.assertTrue(finding["detail"].startswith("命中域名：api.googleapis.com, sdk.example.sg；"))

    def test_runtime_policy_urls_are_fetched_in_order_without_duplicates(self):
        view = "https://static.example.cn/privacy.html"
        flow = "https://cdn.example.cn:8443/user-agreement"
        extra = dynamic_runner._observed_policy_urls(
            [{"signal": "POLICY_VIEW", "url": view}],
            [{"scheme": "https", "host": "cdn.example.cn", "dst_port": 8443, "path": "/user-agreement"}],
        )
        self.assertEqual(extra, [view, flow])
        self.assertGreater(policy_resolver._score_candidate(view, set()), 0)
        self.assertLess(policy_resolver._score_candidate("https://cdn.example.cn/home", set()), 0)
        with patch.object(policy_resolver, "discover_apk_policy_urls", return_value=[view, "https://apk.example.cn/privacy"]), \
             patch.object(policy_resolver.policy_fetch, "fetch_url", return_value={"ok": False}) as fetch:
            policy = policy_resolver.resolve_policy(Path("absent.apk"), "com.demo", extra_urls=extra)
        self.assertEqual(policy["discovered_urls"], [view, flow, "https://apk.example.cn/privacy"])
        self.assertEqual([call.args[0] for call in fetch.call_args_list], policy["discovered_urls"])


class LearningTests(unittest.TestCase):
    def test_bandit_update_and_persistence(self):
        b = rl_engine.BanditUIController()
        arm = b.classify_arm({"label": "附近地图"})
        self.assertEqual(arm, "location_service")
        b.update(arm, 3)
        self.assertAlmostEqual(b.ucb_bonus(arm), 3 + 1.2 * math.sqrt(math.log(2) / 2))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bandit.json"
            b.save(path)
            self.assertEqual(b.load(path).summary(), b.summary())

    def test_reward_calibration_and_assessment(self):
        row = dict.fromkeys((k for k, _, _ in rl_engine.FACTOR_SPECS), 1.0)
        samples = [{"label": label, "findings_factors": [
            dict(row, sensitivity=score, dim="read_event", data_type="location")]}
                   for label, score in [(1, 24), (0, 10)]]
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            rl_engine, "DEFAULT_CALIBRATION_PATH", Path(tmp) / "weights.json"
        ):
            bundle = {"dynamic": {"reads": [{"outcome": "obtained", "data_type": "location"}] * 2}}
            baseline = risk_model.assess_task({}, bundle)
            self.assertFalse(baseline["rl_calibration"]["enabled"])
            result = rl_engine.train_reward_calibration(samples, rl_engine.DEFAULT_CALIBRATION_PATH)
            assessed = risk_model.assess_task({}, bundle)
            self.assertEqual(assessed["rl_calibration"], result)
            self.assertEqual(len(result["factors"]), 5)
            self.assertEqual(result["alpha_calibrated"], assessed["alpha"])
            self.assertGreater(assessed["total_score"], baseline["total_score"])
            self.assertGreater(result["metrics"]["reward_after"], result["metrics"]["reward_before"])


class RiskModelTests(unittest.TestCase):
    def test_five_factor_exact_derivation_and_decay(self):
        sens, names = risk_model.load_sensitivity(RULES_DB)
        self.assertEqual(sens.get("precise_location"), "sensitive_personal")
        self.assertEqual(sens.get("coarse_location"), "personal")

        # 两条相同 (precise_location, read_event) 命中：第 1 次 3.0，第 2 次 3.0 * 1/(1+1) = 1.5 -> 总计 4.5
        findings = [
            {
                "rule_id": "MOB-DYN-READ", "rule_type": "dynamic_read",
                "title": "定位读取 1", "data_type": "precise_location",
                "evidence_kind": "read_event", "conclusion_level": "observed",
            },
            {
                "rule_id": "MOB-DYN-READ", "rule_type": "dynamic_read",
                "title": "定位读取 2", "data_type": "precise_location",
                "evidence_kind": "read_event", "conclusion_level": "observed",
            },
        ]
        cov = {
            "inputs_present": {"reads": True, "flows": True, "consent": True, "permissions": True, "policy": True},
            "data_types_coverage_pct": 25.0,
        }
        res = risk_model.aggregate(findings, cov, data_sensitivity=sens, data_names=names)
        self.assertAlmostEqual(res["total_score"], 4.5, places=2)
        self.assertEqual(res["risk_band"], "low")
        self.assertEqual(res["confidence"]["level"], "medium")
        self.assertEqual(res["top_items"][0]["decay_factor"], 1.0)
        self.assertEqual(res["top_items"][1]["decay_factor"], 0.5)

    def test_orthogonal_confidence_very_low_forces_undetermined(self):
        cov = {
            "inputs_present": {"reads": False, "flows": False, "consent": False, "permissions": False, "policy": False},
            "data_types_coverage_pct": 0.0,
        }
        res = risk_model.aggregate([], cov)
        self.assertEqual(res["confidence"]["level"], "very_low")
        self.assertEqual(res["risk_band"], "undetermined")

    def test_assess_task_read_then_egress_correlation_and_pdf(self):
        static_data = {
            "available": True,
            "apk": {"package": "com.example.demo"},
            "findings": [
                {"rule_id": "MOB-PERM-001", "rule_type": "over_permission",
                 "title": "申请精确定位权限", "severity": "high", "permission": "ACCESS_FINE_LOCATION"},
            ],
        }
        bundle = {
            "bundle_version": "1",
            "source": "live_android",
            "capture_method": "Frida + PCAP + ActiveUI",
            "app": {"package": "com.example.demo"},
            "dynamic": {
                "reads": [
                    {"evidence_id": "FRIDA-1", "api": "LocationManager.getLastKnownLocation",
                     "data_type": "location", "outcome": "obtained", "ts": 10000},
                ],
                "consent_timeline": [
                    {"evidence_id": "UI-1", "action": "consent", "label": "同意", "ts": 20000},
                ],
            },
            "traffic": {
                "flows": [
                    {"evidence_id": "FRIDA-NET-1", "scheme": "https", "host": "maps.example.com",
                     "path": "/loc", "request_tags": ["location"], "ts": 15000},
                ],
            },
            "findings": [
                {"rule_id": "MOB-DYN-PRE-CONSENT", "title": "同意隐私政策前读取敏感数据：location",
                 "severity": "high", "conclusion_level": "observed", "evidence_id": "FRIDA-1"},
            ],
            "policy": {"available": True, "text": "本应用收集位置信息用于导航服务。" * 10},
        }
        risk = risk_model.assess_task(static_data, bundle, rules_db=RULES_DB)
        # 应命中读后外发时序关联 (correlated) 且分数进入中/高风险
        dim_map = {d["key"]: d for d in risk["by_dimension"]}
        self.assertEqual(dim_map["read_then_egress"]["count"], 1)
        self.assertGreater(risk["total_score"], 10.0)
        self.assertIn(risk["risk_band"], ("medium", "high", "critical"))

        # 生成含五因子风险表的 PDF 并验证可读
        with tempfile.TemporaryDirectory() as tmp:
            pdf_out = Path(tmp) / "report.pdf"
            bundle["risk_assessment"] = risk
            pdf_report.build_pdf(
                pdf_out,
                task={"name": "demo.apk", "apk": {"package": "com.example.demo", "sha256": "abc"}},
                static_data=static_data,
                bundle=bundle,
                ai_review={"state": "done", "model": "test-model", "text": "## 总结\n- [测试链接](https://example.org/?q=\"x\"&k='y')"},
                generated_at="2026-11-29T23:50:00",
            )
            self.assertTrue(pdf_out.is_file())
            self.assertGreater(pdf_out.stat().st_size, 1500)

    def test_calibrate_bands_monotonic(self):
        bands = risk_model.calibrate_bands([0.0, 1.2, 3.4, 8.5, 14.0, 22.0, 48.0, 90.0])
        thresholds = [b[0] for b in bands]
        self.assertEqual(thresholds, sorted(thresholds, reverse=True))
        self.assertEqual(bands[-1][1], "info")


class GuardedLlmExplorerTests(unittest.TestCase):
    SAMPLE_XML = (
        '<hierarchy rotation="0">'
        '  <node index="0" text="附近地图" resource-id="com.demo:id/tab_map" class="android.widget.Button"'
        '        package="com.demo" clickable="true" scrollable="false" enabled="true" bounds="[10,1500][350,1620]" />'
        '  <node index="1" text="立即支付 99元" resource-id="com.demo:id/btn_pay" class="android.widget.Button"'
        '        package="com.demo" clickable="true" scrollable="false" enabled="true" bounds="[400,1500][750,1620]" />'
        '  <node index="2" text="正文列表" resource-id="com.demo:id/list" class="android.widget.ListView"'
        '        package="com.demo" clickable="false" scrollable="true" enabled="true" bounds="[0,200][1080,1450]" />'
        '</hierarchy>'
    )

    def test_last_exploration_step_receives_reward(self):
        with tempfile.TemporaryDirectory() as tmp, (
            patch.object(ui_explorer, "_adb", return_value=b"")
        ), patch.object(ui_explorer, "screen_size", return_value=(1080, 1920)), patch.object(
            ui_explorer, "foreground_info", return_value=("com.demo", ".Main")
        ), patch.object(ui_explorer, "dump_ui", return_value=self.SAMPLE_XML), patch.object(
            ui_explorer, "time", SimpleNamespace(time=time.time, monotonic=time.monotonic, sleep=lambda _: None)
        ):
            out = ui_explorer.explore_app("adb", "serial", "com.demo", ".Main", Path(tmp),
                                          engine="heuristic", max_steps=1, reward_fn=lambda: 6.0)
            summary = out["exploration"]["rl_bandit"]
            self.assertEqual(summary["total"], 1)
            self.assertEqual(summary["arms"]["location_service"]["reward"], 6.0)

    def test_save_annotated_step_draws_red_frame(self):
        raw = BytesIO()
        Image.new("RGB", (120, 100), "white").save(raw, format="PNG")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "step_01.png"
            self.assertFalse(ui_explorer._save_annotated_step(b"not a PNG", out, 1, None))
            self.assertFalse(out.exists())
            self.assertTrue(ui_explorer._save_annotated_step(raw.getvalue(), out, 1, (10, 10, 100, 80)))
            with Image.open(out) as frame:
                self.assertEqual(frame.format, "PNG")
                self.assertEqual(frame.getpixel((50, 80)), (239, 68, 68))
                self.assertEqual(frame.getpixel((50, 76)), (239, 68, 68))
                self.assertEqual(frame.getpixel((50, 75)), (255, 255, 255))

    def test_validate_accepts_safe_click_and_rejects_danger_and_oob(self):
        nodes = ui_explorer.parse_nodes(self.SAMPLE_XML)
        cands = ui_explorer.build_llm_candidates(nodes, "com.demo", set())
        self.assertEqual(len(cands), 3)
        safe_id = next(c["id"] for c in cands if c["label"] == "附近地图")
        pay_id = next(c["id"] for c in cands if "支付" in c["label"])

        # 合法点击通过
        act, node = ui_explorer.validate_llm_action(
            json.dumps({"action": "click", "node_id": safe_id, "direction": "", "reason": "触发地图定位"}),
            cands,
        )
        self.assertEqual(act["action"], "click")
        self.assertEqual(node["label"], "附近地图")

        # 危险支付控件被硬拒绝
        with self.assertRaises(ValueError):
            ui_explorer.validate_llm_action(
                {"action": "click", "node_id": pay_id, "direction": "", "reason": "尝试付款"},
                cands,
            )

        # 越界 node_id 被拒绝
        with self.assertRaises(ValueError):
            ui_explorer.validate_llm_action(
                {"action": "click", "node_id": 9999, "direction": "", "reason": "幻觉坐标"},
                cands,
            )

    def test_decide_with_llm_graceful_degradation_on_error(self):
        nodes = ui_explorer.parse_nodes(self.SAMPLE_XML)

        def broken_caller(_sys, _usr):
            raise TimeoutError("simulated timeout")

        res, meta = ui_explorer.decide_with_llm(
            nodes, "com.demo", "com.demo/.MainActivity", set(), [], llm_caller=broken_caller
        )
        self.assertIsNone(res)
        self.assertTrue(meta["degraded"])
        self.assertIn("TimeoutError", meta["reason"])


if __name__ == "__main__":
    unittest.main()
