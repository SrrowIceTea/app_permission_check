"""纯离线适配回归；外部分析工具均 mock，所有产物放临时目录。"""
from __future__ import annotations

import copy
import json
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from mobile.workbench import evidence_adapter, health, policy_resolver, static_adapter, ui_replays
from mobile.workbench.runtime import Runtime
from mobile.workbench.store import ROOT, Store, write_json

RULES = ROOT / "mobile" / "rules" / "rules_mobile.db"
MISSING = {"aapt2": None, "dexdump": None, "jadx": None, "java": None}


def bundle() -> dict:
    return {"bundle_version": "1", "app": {"package": "com.example.authorized"},
            "rules": {"version": "36", "regulations": []},
            "dynamic": {"reads": [{"evidence_id": "R1", "data_type": "clipboard", "outcome": "ok"}],
                        "consent_timeline": [], "hook_health": {}},
            "traffic": {"flows": []}, "policy": {"available": False},
            "findings": [], "gaps": []}


def apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("AndroidManifest.xml", b"test manifest, not an installable APK")
        out.writestr("classes.dex", b"mocked dex facts only")
    return path


def wait(runtime, job_id: str):
    end = time.monotonic() + 4
    while time.monotonic() < end:
        job = runtime.job(job_id)
        if job["state"] in ("done", "failed", "cancelled"):
            return job
        time.sleep(0.02)
    raise AssertionError("测试任务未结束")


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_import_preserves_origin_and_counts_without_ai(self):
        result = evidence_adapter.import_bundle(self.store, bundle())
        task = result["task"]
        self.assertEqual(task["origin"], "imported_bundle")
        self.assertEqual(task["counts"]["reads"], 1)
        self.assertEqual(task["ai_state"], "not_run")
        evidence = evidence_adapter.result(self.store, task)
        self.assertEqual(evidence["bundle"], {**bundle(), "source": "imported"})
        self.assertEqual(evidence["ai"]["stages"], {})
        self.assertIn("没有执行设备采集", task["stages"]["dynamic"]["reason"])
        self.assertTrue(any("未提供 APK 摘要" in g for g in task["gaps"]))

    def test_legacy_storyboard_resolves_fallback_screenshots(self):
        task = evidence_adapter.import_bundle(self.store, bundle())["task"]
        directory = self.store.task_dir(task["id"])
        session = directory / "dynamic-session"
        session.mkdir()
        filenames = ["launch.png", "notice.png", "explore.png"]
        for name in filenames:
            Image.new("RGB", (1, 1)).save(session / name)
        rows = [{"ts": 3000, "action": "explore", "screenshot": "step_03.png"},
                {"ts": 1000, "action": "tap"}, {"ts": 2000, "action": "consent"}]
        (session / "exploration.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

        storyboard, = ui_replays.catalog(self.store)
        self.assertEqual(storyboard["id"], "storyboard")
        self.assertEqual(storyboard["started_at"], "1970-01-01T00:00:01+00:00")
        self.assertEqual([step["file"] for step in storyboard["steps"]], filenames)
        for step in storyboard["steps"]:
            name = step["file"]
            self.assertEqual(step["url"], f"/api/tasks/{task['id']}/artifact/{name}")
            path = ui_replays.step_path(directory, storyboard["id"], name)
            self.assertEqual(path, session / name)
            self.assertTrue(path.is_file())

    def test_duplicate_evidence_ids_are_rejected(self):
        value = bundle()
        value["traffic"]["flows"] = [{"evidence_id": "R1"}]
        with self.assertRaisesRegex(ValueError, "重复"):
            evidence_adapter.import_bundle(self.store, value)
        self.assertEqual(self.store.list(), [])

    def test_untrusted_validation_cannot_accept_fabrication(self):
        stages = {"stage1": {"stage": "policy_extract", "declared_collection": [],
                             "requirement_answers": []},
                  "stage2": {"stage": "consistency", "per_data_type": []},
                  "stage3": {"stage": "assessment", "overall_risk": "high", "items": [
                      {"conclusion": "suspected_noncompliant", "severity": "high", "confidence": "high",
                       "needs_human_review": True, "evidence_refs": ["FABRICATED"]}]}}
        value = {"bundle": bundle(), "ai": {"stages": stages,
                                             "validation": {"stage3": {"ok": True}}}}
        task = evidence_adapter.import_bundle(self.store, value)["task"]
        result = evidence_adapter.result(self.store, task)["ai"]
        self.assertEqual(result["state"], "imported_rejected")
        self.assertFalse(result["validation"]["stage3"]["ok"])
        self.assertNotIn("stage3", result["stages"])
        self.assertFalse(result["calls_verified"])
        raw = json.loads((self.store.task_dir(task["id"]) / "ai-import-raw.json").read_text(encoding="utf-8"))
        self.assertEqual(raw["stages"]["stage3"], stages["stage3"])

    def test_later_stage_needs_validated_predecessor(self):
        value = {"bundle": bundle(), "ai": {"stage2": {"stage": "consistency"}}}
        task = evidence_adapter.import_bundle(self.store, value)["task"]
        result = evidence_adapter.result(self.store, task)["ai"]
        self.assertEqual(result["state"], "imported_rejected")
        self.assertEqual(result["stages"], {})

    def test_bad_shapes_and_versions_are_rejected(self):
        for path, wrong in (("bundle_version", "2"), ("policy", []), ("findings", {})):
            value = bundle()
            value[path] = wrong
            with self.subTest(path=path), self.assertRaises(ValueError):
                evidence_adapter.import_bundle(self.store, value)

    def test_declared_counts_do_not_replace_observed_counts(self):
        value = bundle()
        value["counts"] = {"reads": 9999}
        task = evidence_adapter.import_bundle(self.store, value)["task"]
        self.assertEqual(task["counts"]["reads"], 1)
        self.assertTrue(any("计数" in g for g in task["gaps"]))

    def test_ids_are_not_filesystem_paths(self):
        with self.assertRaises(ValueError):
            self.store.get("../private")


class StaticTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.rules = self.root / "rules.db"
        shutil.copyfile(RULES, self.rules)
        self.runtime = Runtime(self.root / "state", self.rules, "36")
        self.apk = apk(self.root / "fixture.apk")

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_tools_are_blocked_not_empty_success(self):
        with patch("core.static.toolchain.describe", return_value=MISSING):
            result = self.runtime.upload(self.apk, "fixture.apk")
            job = wait(self.runtime, result["job_id"])
        task = self.runtime.store.get(result["task_id"])
        self.assertEqual(job["state"], "failed")
        self.assertEqual(task["state"], "blocked")
        self.assertIsNone(task["counts"]["findings"])
        self.assertFalse(static_adapter.result(self.runtime.store, task)["available"])

    def test_rule_hash_is_part_of_cache_identity(self):
        with patch("core.static.toolchain.describe", return_value=MISSING):
            first = self.runtime.upload(self.apk, "a.apk")
            wait(self.runtime, first["job_id"])
            with closing(sqlite3.connect(self.rules)) as conn:
                conn.execute("UPDATE risk_rules SET title=title || ' fixture' WHERE rule_id="
                             "(SELECT rule_id FROM risk_rules LIMIT 1)")
                conn.commit()
            second = self.runtime.upload(self.apk, "b.apk")
            wait(self.runtime, second["job_id"])
        a = self.runtime.store.get(first["task_id"])
        b = self.runtime.store.get(second["task_id"])
        self.assertEqual(a["apk"]["sha256"], b["apk"]["sha256"])
        self.assertNotEqual(a["cache_key"], b["cache_key"])

    def test_mobile_supplement_with_basis_and_candidate_cap(self):
        with closing(sqlite3.connect(self.rules)) as conn:
            cls, method, desc = conn.execute(
                "SELECT class_name,method_name,jvm_descriptor FROM dangerous_apis"
                " WHERE data_type_key IS NOT NULL LIMIT 1").fetchone()

        def scan(apk_path, rules, version, out, **_kw):
            gaps = [{"kind": "dex_dump_failed", "dex": "classes2.dex"}]
            write_json(out / "dexfacts.json", {"method_refs": [f"{cls}.{method}{desc}"], "gaps": gaps})
            return {"findings": [], "rules_evaluated": 193, "apk": {"package": "com.test"},
                    "unhandled_rule_types": ["no_consent_read"], "apk_gaps": [], "dex_gaps": gaps}

        tools = {"aapt2": "mock", "dexdump": "mock", "jadx": None, "java": None}
        with patch("core.static.toolchain.describe", return_value=tools), \
                patch("core.static.analysis.scan_static", side_effect=scan):
            value = self.runtime.upload(self.apk, "fixture.apk", auto_pipeline=False)
            self.assertEqual(wait(self.runtime, value["job_id"])["state"], "done")
        task = self.runtime.store.get(value["task_id"])
        result = static_adapter.result(self.runtime.store, task)
        self.assertEqual(task["state"], "partial")
        self.assertIn({"kind": "dex_dump_failed", "dex": "classes2.dex"}, result["gaps"])
        self.assertEqual(task["stages"]["decompile"]["state"], "not_requested")
        self.assertTrue(result["supplement_findings"])
        self.assertLess(result["rules_evaluated"], result["rules_loaded"])
        for finding in result["supplement_findings"]:
            self.assertEqual(finding["conclusion_level"], "candidate")
            self.assertTrue(finding["basis_refs"])
            self.assertEqual(finding["finding_source"], "mobile_supplement")

    def test_decompile_tools_becoming_ready_do_not_reuse_blocked_cache(self):
        def scan(apk_path, rules, version, out, **_kw):
            write_json(out / "dexfacts.json", {"method_refs": [], "gaps": []})
            return {"findings": [], "apk": {"package": "com.test"}}

        missing = {"aapt2": "mock-aapt2", "dexdump": "mock-dexdump", "jadx": None, "java": None}
        ready = {**missing, "jadx": "mock-jadx-all.jar", "java": "mock-java"}
        with patch("core.static.toolchain.describe", return_value=missing), \
                patch("core.static.analysis.scan_static", side_effect=scan):
            first = self.runtime.upload(self.apk, "before.apk", decompile_source=True, auto_pipeline=False)
            self.assertEqual(wait(self.runtime, first["job_id"])["state"], "done")
        old = self.runtime.store.get(first["task_id"])
        self.assertEqual(old["state"], "partial")
        self.assertIsNone(old["tool_selection"]["jadx"])
        self.assertTrue(self.runtime.cache.has(old["cache_key"]))
        def decompile(_apk, out, _job, **_kwargs):
            from core.static import jadx

            (out / "sources").mkdir()
            (out / "sources" / "Test.java").write_text("class Test {}", encoding="utf-8")
            jadx.write_tree(out)
            return {"classes_written": 1}

        with patch("core.static.toolchain.describe", return_value=ready), \
                patch("core.static.analysis.scan_static", side_effect=scan) as scanned, \
                patch("core.static.analysis.decompile", side_effect=decompile) as decompiled:
            second = self.runtime.upload(self.apk, "after.apk", decompile_source=True, auto_pipeline=False)
            self.assertFalse(second["cached"])
            self.assertEqual(wait(self.runtime, second["job_id"])["state"], "done")
        new = self.runtime.store.get(second["task_id"])
        self.assertNotEqual(old["cache_key"], new["cache_key"])
        self.assertEqual(old["apk"]["sha256"], new["apk"]["sha256"])
        self.assertEqual(new["tool_selection"]["jadx"], ready["jadx"])
        self.assertEqual(new["state"], "done")
        self.assertEqual(new["stages"]["decompile"]["state"], "done")
        scanned.assert_called_once()
        decompiled.assert_called_once()

    def test_rejects_non_apk_without_queueing(self):
        path = self.root / "not-apk"
        path.write_text("not an apk")
        with self.assertRaises(ValueError):
            self.runtime.upload(path, "evil.apk")
        self.assertEqual(self.runtime.store.list(), [])

    def test_restart_marks_running_task_interrupted(self):
        task = self.runtime.store.create(mode="static", origin="uploaded_apk", name="x", apk={}, rules={})
        self.runtime.store.stage(task["id"], "static", "running")
        self.runtime.store.patch(task["id"], state="running", job_id="prior-job")
        resumed = Runtime(self.root / "state", self.rules, "36")
        self.assertEqual(resumed.store.get(task["id"])["state"], "failed")
        self.assertEqual(resumed.job("prior-job")["state"], "failed")

    def test_same_apk_uploaded_while_running_has_distinct_task_binding(self):
        started, release = threading.Event(), threading.Event()

        def scan(apk_path, rules, version, out, **_kw):
            started.set()
            if not release.wait(3):
                raise RuntimeError("测试未放行")
            write_json(out / "dexfacts.json", {"method_refs": [], "gaps": []})
            return {"findings": [], "rules_evaluated": 193, "apk": {"package": "com.test"}}

        tools = {"aapt2": "mock", "dexdump": "mock", "jadx": None, "java": None}
        with patch("core.static.toolchain.describe", return_value=tools), \
                patch("core.static.analysis.scan_static", side_effect=scan):
            first = self.runtime.upload(self.apk, "first.apk", auto_pipeline=False)
            self.assertTrue(started.wait(2))
            try:
                second = self.runtime.upload(self.apk, "second.apk", auto_pipeline=False)
                self.assertNotEqual(first["job_id"], second["job_id"])
                self.assertNotEqual(first["task_id"], second["task_id"])
                self.assertEqual(self.runtime.job(second["job_id"])["state"], "queued")
            finally:
                release.set()
            for value in (first, second):
                job = wait(self.runtime, value["job_id"])
                self.assertEqual(job["state"], "done")
                self.assertEqual(job["task_id"], value["task_id"])
                self.assertEqual(self.runtime.store.get(value["task_id"])["state"], "done")
        self.assertTrue(self.runtime.store.get(second["task_id"])["cache_hit"])


    def test_static_result_enriches_legacy_findings(self):
        store, task = self.runtime.store, {"cache_key": "0" * 24 + "--" + "a" * 64, "state": "done"}
        permission = {"rule_id": "MOB-P003", "note": "建议人工复核",
                      "basis_refs": [{"doc": "method", "title": "认定方法", "clause": "C4.1",
                                      "path": "C:/private/basis.json", "sha256": "abc"}]}
        api = {"rule_id": "MOB-R001", "note": "不等于运行时行为",
               "matched_apis": [{"class_name": "android.telephony.TelephonyManager", "method_name": "getImei"}]}
        cache = store.cache_dir(task) / "workbench-static.json"
        write_json(cache, {"findings": [permission, api], "core_findings": [permission], "supplement_findings": [api]})

        payload = static_adapter.result(store, task, rules_db=RULES, version="36")
        p, r = payload["findings"]
        self.assertEqual(payload["core_findings"] + payload["supplement_findings"], [p, r])
        self.assertEqual((p["display_title"], p["rule_type_zh"]), ("申请精确定位权限", "清单权限复核"))
        self.assertEqual(p["summary"], "清单声明 android.permission.ACCESS_FINE_LOCATION（精确定位；属行踪轨迹类敏感个人信息）")
        self.assertEqual(p["basis_refs"], [{"doc": "method", "title": "认定方法", "clause": "C4.1"}])
        self.assertEqual(r["display_title"], f'{r["data_type_zh"]} · 敏感 API 读取')
        self.assertEqual(r["rule_type_zh"], "敏感 API 读取")
        self.assertEqual(r["summary"], "DEX 命中 TelephonyManager.getImei 敏感 API 调用")
        self.assertTrue(r["basis_refs"])
        self.assertEqual(json.loads(cache.read_text(encoding="utf-8"))["findings"], [permission, api])

    def test_locate_finding_sources_matches_permission_and_apis(self):
        store = self.runtime.store
        task = {"cache_key": "0" * 24 + "--" + "b" * 64, "state": "done", "apk": {"package": "com.test"}}
        cache = store.cache_dir(task)
        write_json(cache / "workbench-static.json", {"findings": [
            {"finding_id": "permission", "rule_id": "MOB-P003"},
            {"finding_id": "api", "rule_id": "MOB-R001",
             "matched_apis": [{"class_name": "android.telephony.TelephonyManager", "method_name": "getImei"}]},
        ]})
        relative = "com/test/Main.java"
        source = cache / "sources" / relative
        source.parent.mkdir(parents=True)
        source.write_text('class Main {\n String perm = "ACCESS_FINE_LOCATION";\n'
                          ' void run() { wifi.getBSSID(); tm.getImei(); }\n}\n', encoding="utf-8")

        permission = static_adapter.locate_finding_sources(store, task, "permission", rules_db=RULES, version="36")
        api = static_adapter.locate_finding_sources(store, task, "MOB-R001", rules_db=RULES, version="36")
        self.assertEqual([(m["path"], m["line"], m["token"]) for m in permission["matches"]],
                         [(relative, 2, "ACCESS_FINE_LOCATION"), (relative, 3, "getBSSID")])
        self.assertTrue(api["available"])
        self.assertEqual([(m["path"], m["line"], m["token"], m["in_app_pkg"]) for m in api["matches"]],
                         [(relative, 3, "getImei", True)])


class HealthTest(unittest.TestCase):
    def test_health_reports_real_capabilities(self):
        with patch("core.static.toolchain.describe", return_value=MISSING), \
                patch("mobile.workbench.dynamic_runner.list_devices", return_value=[]):
            result = health.describe(RULES, "36")
        self.assertFalse(result["capabilities"]["static"]["available"])
        self.assertEqual(result["device"]["state"], "offline")
        self.assertIn(result["ai"]["state"], ("ready", "unconfigured"))


class PolicyResolverTest(unittest.TestCase):
    CN = "我们收集和使用您的个人信息，并采取措施保护您的隐私。" * 20
    EN = ("LibChecker does not collect any personal information. "
          "This Privacy Policy describes how the app handles your data. ") * 5

    def test_validates_document_type_and_product(self):
        validate = policy_resolver._is_valid_privacy_policy
        for title, package in (
            ("儿童个人信息保护政策", "com.demo"),
            ("火车票服务协议", "com.MobileTicket"),
            ("Open Source Notices", "com.demo"),
            ("第三方信息共享清单", "com.demo"),
            ("淘宝App-共享清单", "com.taobao.taobao"),
            ("个人信息保护政策摘要", "ctrip.android.view"),
            ("抖音权限申请与使用情况说明", "com.ss.android.ugc.aweme.mobile"),
            ("Service Terms", "com.tencent.mm"),
            ("百度隐私权保护声明", "com.baidu.BaiduMap"),
            ("MobTech SDK 隐私政策", "com.demo"),
            ("抖音隐私政策", "com.dragon.read"),
            ("抖音隐私政策", "com.ss.android.article.news"),
            ("淘宝网隐私政策", "com.taobao.idlefish"),
        ):
            with self.subTest(title=title, package=package):
                self.assertFalse(validate(self.CN, title, None, package)[0])
        for text in ("隐私提示：我们会收集个人信息。", "x" * 500,
                     "{" + self.CN, self.CN + "&pozionSpace",
                     "友盟 SDK 隐私政策\n" + self.CN):
            self.assertFalse(validate(text, None, None, "com.demo")[0])
        self.assertEqual(validate(self.EN, "LibChecker Privacy Policy", None,
                                  "com.absinthe.libchecker"), (True, None))
        self.assertTrue(validate(self.CN, "MobTech SDK 隐私政策", None, "com.mob.demo")[0])
        self.assertTrue(validate(self.CN + "第三方 SDK 包括友盟。", "应用隐私政策",
                                 None, "com.demo")[0])

    def test_official_structured_policy_does_not_promote_arbitrary_json(self):
        raw = json.dumps({"code": 0, "result": {"productName": "快手",
                          "agreementTypeName": "隐私政策", "text": f"<p>{self.CN}</p>"}}).encode()
        extract = policy_resolver._extract_online_policy
        url = policy_resolver.OFFICIAL_POLICY_URLS["com.smile.gifmaker"][0]
        result = extract(raw, "application/json", url, "com.smile.gifmaker")
        self.assertEqual(result["title"], "快手隐私政策")
        self.assertIn(self.CN.replace("，", ","), result["text"])
        self.assertEqual(extract(raw, "application/json", url, "com.demo")["status"], "non_policy_json")
        self.assertEqual(extract(raw, "application/json", url + "&x=1",
                                 "com.smile.gifmaker")["status"], "non_policy_json")
        url = policy_resolver.OFFICIAL_POLICY_URLS["com.shizhuang.duapp"][0]
        doc = {"type": "doc", "content": [{"type": "paragraph", "content": [
            {"type": "text", "text": text}]} for text in ("隐私权政策", "得物" + self.CN)]}
        response = json.dumps({"code": 200, "data": {"content": json.dumps(doc)}}).encode()
        result = extract(response, "application/json", url, "com.shizhuang.duapp")
        self.assertEqual(result["title"], "隐私权政策")
        self.assertIn(self.CN.replace("，", ","), result["text"])
        for pkg, title, doc in (
            ("com.sdu.didi.psnger", "滴滴出行个人信息处理规则",
             {"title": "滴滴出行", "scenes": {"layers": [{"props": {"richTextVal": f"<p>{self.CN}</p>"}}]}}),
            ("com.tencent.qqmusic", "QQ音乐隐私保护指引",
             {"code": 0, "data": {"name": "QQ音乐隐私保护指引",
                                  "sections": [{"content": f"<p>{self.CN}</p>"}]}}),
        ):
            with self.subTest(pkg=pkg):
                url = policy_resolver.OFFICIAL_POLICY_URLS[pkg][0]
                result = extract(json.dumps(doc).encode(), "application/json", url, pkg)
                self.assertEqual(result["title"], title)
                self.assertIn(self.CN.replace("，", ","), result["text"])

    def test_apk_popup_discovers_escaped_html_url_without_using_json_as_body(self):
        url = "https://kyfw.12306.cn/otn/gonggao/PrivacyPolicy.html"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "popup.apk"
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("assets/PrivacyPolicyPopUp.json", json.dumps({
                    "message": f'<a href="{url}">隐私政策</a>' + self.CN,
                }, ensure_ascii=False).replace("/", r"\/"))
                zf.writestr("assets/protocol.txt", "用户协议\n" + "服务条款内容。" * 100)
            self.assertEqual(policy_resolver.discover_apk_policy_urls(path, "com.MobileTicket"), [url])
            resolved = policy_resolver.resolve_policy(path, "com.MobileTicket", fetch_online=False)
            self.assertFalse(resolved["available"])

    def test_rejected_sources_fall_through_to_official_then_ui(self):
        runtime, apk, official = (f"https://{name}.example.cn/privacy" for name in ("ui", "apk", "official"))
        package = "com.demo"
        child = f"<title>儿童隐私政策</title><p>{self.CN}</p>"
        asset = {"entry": "assets/child.html", "extract": {
            "title": "儿童隐私政策", "text": self.CN, "status": "ok",
        }}
        pages = {
            runtime: '{"menu":["privacy policy"]}',
            apk: child,
            official: f"<title>应用隐私政策</title><p>{self.CN}</p>",
        }
        with patch.dict(policy_resolver.OFFICIAL_POLICY_URLS, {package: [official]}), \
             patch.object(policy_resolver, "discover_apk_policy_urls", return_value=[apk]), \
             patch.object(policy_resolver.policy_fetch, "extract_from_apk", return_value=[asset]), \
             patch.object(policy_resolver.policy_fetch, "fetch_url", side_effect=lambda url, **kw: {
                 "ok": True, "bytes": pages[url].encode(), "content_type": "text/html",
             }) as fetch:
            policy = policy_resolver.resolve_policy(Path("demo.apk"), package, ["隐私提示"],
                                                    extra_urls=[runtime])
            self.assertEqual([call.args[0] for call in fetch.call_args_list], [runtime, apk, official])
            self.assertEqual((policy["source_kind"], policy["url"], policy["first_launch_notice"]),
                             ("official_url", official, "隐私提示"))
            self.assertEqual(len(policy["gaps"]), 3)
            pages[official] = child
            policy = policy_resolver.resolve_policy(Path("demo.apk"), package, ["隐私提示"],
                                                    extra_urls=[runtime])
            self.assertEqual((policy["source_kind"], policy["text"]), ("UIAutomator", "隐私提示"))



class AIReviewTest(unittest.TestCase):
    def test_chat_returns_finish_reason(self):
        from mobile.ai import llm_client

        cfg = {"base_url": "https://example.test/v1", "api_key": "test", "model": "test"}
        with patch.object(llm_client.urllib.request, "urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = (
                b'{"choices":[{"message":{"content":"partial"},"finish_reason":"length"}]}'
            )
            result = llm_client.chat(cfg, system="review", user="{}", tag="test")
        self.assertEqual(result["finish_reason"], "length")

    def test_run_ai_retries_incomplete_review_before_saving(self):
        from types import SimpleNamespace
        from mobile.workbench import dynamic_runner

        partial = "## 一、总评\n" + "正文。" * 140 + "\n## 二、静态\n## 三、动态"
        complete = partial + "\n## 四、整改"
        for first_reply in ({"text": complete, "finish_reason": "length"},
                            {"text": partial, "finish_reason": "stop"}):
            with self.subTest(finish_reason=first_reply["finish_reason"]), tempfile.TemporaryDirectory() as tmp:
                store = Store(Path(tmp))
                task_id = store.create(mode="static", origin="upload", name="test", apk={}, rules={})["id"]
                runtime = SimpleNamespace(store=store, rules=RULES, version="36")
                budgets = []
                replies = iter((first_reply, {"text": complete, "finish_reason": "stop"}))

                def chat(cfg, **kwargs):
                    budgets.append((cfg["max_tokens"], cfg["timeout_s"]))
                    return next(replies)

                with patch.object(dynamic_runner, "_load_llm_config", return_value={"model": "test"}), \
                     patch.object(dynamic_runner.llm_client, "chat", side_effect=chat):
                    review = dynamic_runner.run_ai(runtime, task_id, SimpleNamespace())
                self.assertEqual(budgets, [(24576, 240), (32768, 240)])
                saved = json.loads((store.task_dir(task_id) / "ai-review.json").read_text(encoding="utf-8"))
                self.assertEqual(saved, review)
                self.assertEqual((saved["state"], saved["text"], saved["finish_reason"], saved["prompt_version"]),
                                 ("done", complete, "stop", "v2-structured"))
                self.assertEqual(store.get(task_id)["stages"]["ai"]["state"], "done")

if __name__ == "__main__":
    unittest.main()
