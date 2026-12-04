"""本机 HTTP 集成回归；临时目录/随机端口，不启动设备、采集器或 AI。"""
from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from mobile.workbench.runtime import Runtime
from mobile.workbench.server import create_server
from mobile.workbench.store import ROOT, write_json
from mobile.workbench.test_adapters import bundle


class HttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        web = root / "web"
        web.mkdir()
        (web / "app.html").write_text("<h1>Mobile test</h1>", encoding="utf-8")
        self.runtime = Runtime(root / "state", ROOT / "mobile/rules/rules_mobile.db", "36")
        self.server = create_server(self.runtime, 0, web)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.tmp.cleanup()

    def request(self, method, path, payload=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode() if payload is not None else None
        hdr = {"Content-Type": "application/json"} if body is not None else {}
        hdr.update(headers or {})
        conn.request(method, path, body=body, headers=hdr)
        response = conn.getresponse()
        status, content, raw = response.status, response.getheader("Content-Type"), response.read()
        conn.close()
        return status, json.loads(raw) if content and content.startswith("application/json") else raw, content

    def test_health_tasks_and_same_origin_frontend(self):
        with patch("core.static.toolchain.describe", return_value={}), \
                patch("mobile.workbench.dynamic_runner.list_devices", return_value=[]):
            code, body, _ = self.request("GET", "/api/health")
        self.assertEqual(code, 200, body)
        self.assertEqual(body["platform"], "mobile")
        code, body, _ = self.request("GET", "/api/tasks")
        self.assertEqual(body, {"tasks": [], "count": 0})
        code, body, content = self.request("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn(b"Mobile test", body)
        self.assertIn("text/html", content)

    def test_evidence_import_and_detail_contract(self):
        code, result, _ = self.request("POST", "/api/evidence/import", bundle())
        self.assertEqual(code, 201)
        tid = result["task_id"]
        self.assertNotIn("cache_key", result["task"])
        code, task, _ = self.request("GET", f"/api/tasks/{tid}")
        self.assertEqual(task["mode"], "evidence_import")
        code, evidence, _ = self.request("GET", f"/api/tasks/{tid}/evidence")
        self.assertTrue(evidence["available"])
        self.assertEqual(evidence["ai"]["state"], "not_run")
        code, static, _ = self.request("GET", f"/api/tasks/{tid}/static")
        self.assertFalse(static["available"])
        code, tree, _ = self.request("GET", f"/api/tasks/{tid}/tree")
        self.assertFalse(tree["available"])
        code, _, _ = self.request("GET", f"/api/tasks/{tid}/source?path=../../private")
        self.assertEqual(code, 404)

    def test_snapshots_are_not_latest_task_outputs(self):
        code, body, _ = self.request("GET", "/api/reports")
        self.assertEqual(code, 200)
        self.assertEqual(body["count"], 0)
        self.assertEqual(body["reports"], [])

    def test_invalid_paths_and_unknown_routes_are_clear_errors(self):
        for path, expected in (("/%2e%2e/private.txt", 400), ("/api/missing", 404),
                               ("/api/tasks/not-id", 400), ("/api/jobs/missing", 404),
                               ("/api/reports/missing/file", 404)):
            with self.subTest(path=path):
                code, body, _ = self.request("GET", path)
                self.assertEqual(code, expected)
                self.assertIn("error", body)

    def test_bad_input_and_size_are_bounded(self):
        code, _, _ = self.request("POST", "/api/evidence/import", {})
        self.assertEqual(code, 400)
        code, _, _ = self.request("POST", "/api/evidence/import", bundle(),
                                 {"Content-Type": "text/plain"})
        self.assertEqual(code, 415)
        code, _, _ = self.request("POST", "/api/apk", headers={"Content-Length": str(513 << 20)})
        self.assertEqual(code, 413)

    def test_ui_preview_and_replay_frame_evidence(self):
        preview = "/api/emulator/preview"
        self.assertEqual(self.request("GET", preview)[0], 403)
        with patch.object(self.runtime.emulator_preview, "frame", return_value=("live", "emulator-5580", b"jpeg")):
            self.assertEqual(self.request("GET", preview, headers={"X-VScan-Preview": "1"}),
                             (200, b"jpeg", "image/jpeg"))
        task = self.runtime.store.create(mode="audit", origin="uploaded_apk", name="Fixture", apk={}, rules={})
        tid = task["id"]
        directory = self.runtime.store.task_dir(tid)
        run = "0123456789abcdef"
        folder = directory / "ui-replays" / run
        video = b"example mp4 binary"
        write_json(folder / "recording.json",
                   {"size": len(video), "started_at": "2026-12-03T00:00:00Z", "source_sha256": "fixture"})
        (folder / "video.mp4").write_bytes(video)
        _, catalog, _ = self.request("GET", "/api/ui-replays")
        item = catalog["runs"][0]
        self.assertEqual((item["task_id"], item["id"]), (tid, run))
        self.assertEqual(self.request("GET", item["video_url"], headers={"Range": "bytes=3-7"}),
                         (206, video[3:8], "video/mp4"))
        self.assertEqual(self.request("GET", item["video_url"], headers={"Range": "bytes=250-"})[:2],
                         (416, b""))
        image = io.BytesIO()
        Image.new("RGB", (20, 30)).save(image, "PNG")
        url = f"/api/tasks/{tid}/ui-replays/{run}/frames?time_ms=2000"
        headers = {"Content-Type": "image/png", "X-VScan-UI-Evidence": "1"}
        self.assertEqual(self.request("POST", url, b"invalid", headers)[0], 400)
        code, frame, _ = self.request("POST", url, image.getvalue(), headers)
        self.assertEqual(code, 201)
        self.assertEqual(frame["time_ms"], 2000)
        self.assertEqual(self.request("POST", url, image.getvalue(), headers)[1], frame)
        _, evidence, _ = self.request("GET", f"/api/tasks/{tid}/evidence")
        self.assertEqual(evidence["ui_frames"], [frame])
        self.assertEqual(self.request("GET", frame["url"]), (200, image.getvalue(), "image/png"))

    def test_legacy_storyboard_can_save_a_step(self):
        task = self.runtime.store.create(mode="audit", origin="uploaded_apk", name="Earlier fixture", apk={}, rules={})
        tid = task["id"]
        session = self.runtime.store.task_dir(tid) / "dynamic-session"
        session.mkdir()
        Image.new("RGB", (20, 30)).save(session / "step_03.png")
        (session / "exploration.jsonl").write_text(
            '{"screenshot":"step_03.png","label":"打开首页"}\n', encoding="utf-8")
        _, catalog, _ = self.request("GET", "/api/ui-replays")
        item = catalog["runs"][0]
        self.assertEqual(item["kind"], "storyboard")
        self.assertEqual(item["steps"][0]["title"], "打开首页")
        path = f"/api/tasks/{tid}/ui-replays/storyboard/frames?step=step_03.png"
        code, frame, _ = self.request("POST", path, b"", {"X-VScan-UI-Evidence": "1"})
        self.assertEqual(code, 201)
        self.assertEqual((frame["kind"], frame["step"]), ("storyboard", "step_03.png"))

    def test_archived_steps_link_selected_controls_and_saved_evidence(self):
        from mobile.workbench import ui_steps

        task = self.runtime.store.create(mode="audit", origin="uploaded_apk", name="UI fixture", apk={}, rules={})
        tid = task["id"]
        directory = self.runtime.store.task_dir(tid)
        session = directory / "dynamic-session"
        session.mkdir()
        Image.new("RGB", (20, 30)).save(session / "step_01.png")
        row = {"step": 1, "ts": 1000, "screenshot": "step_01.png", "action": "explore",
               "decision_source": "llm", "label": "打开首页", "activity": "fixture/.Home",
               "control": {"id": 2, "label": "打开首页", "rid": "home"}}
        (session / "exploration.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
        timeline = [{"evidence_id": "UI-1", "ts": 1000, "screenshot": "step_01.png"},
                    {"evidence_id": "UI-2", "ts": 7600, "action": "monkey"}]
        steps = ui_steps.recorded_steps(session, timeline, since=900)
        run_id = "aabbccdd00112233"
        archive = directory / "ui-replays" / run_id
        ui_steps.archive(session, archive, steps, "2026-12-03T00:00:00Z", 900)
        ui_steps.store_observations(directory, run_id,
            [{"ts": 1200, "data_type": "定位", "evidence_id": "READ-1"}], [])
        (session / "step_01.png").unlink()
        _, catalog, _ = self.request("GET", "/api/ui-replays")
        run = catalog["runs"][0]
        first, second = run["steps"]
        self.assertEqual((first["scene"], first["decision_source"], first["control"]["rid"]),
                         ("控件点击", "llm", "home"))
        self.assertEqual((first["time_ms"], first["evidence_id"], second["action"]), (100, "UI-1", "monkey"))
        self.assertEqual(first["observations"]["reads"], [{"label": "定位", "evidence_id": "READ-1"}])
        self.assertEqual(self.request("GET", first["url"])[0], 200)
        path = f"/api/tasks/{tid}/ui-replays/{run_id}/frames?step=step_01.png"
        code, frame, _ = self.request("POST", path, b"", {"X-VScan-UI-Evidence": "1"})
        self.assertEqual((code, frame["run_id"], frame["step"]), (201, run_id, "step_01.png"))

    def test_rejects_external_browser_origin_and_host(self):
        code, _, _ = self.request("POST", "/api/evidence/import", bundle(),
                                 {"Origin": "https://external.example"})
        self.assertEqual(code, 403)
        code, _, _ = self.request("GET", "/api/health", headers={"Host": "external.example"})
        self.assertEqual(code, 403)

    def test_json_errors_do_not_dispatch_an_action(self):
        task = self.runtime.store.create(mode="audit", origin="uploaded_apk", name="demo", apk={}, rules={})
        url = f"/api/tasks/{task['id']}/dynamic"
        with patch.object(self.runtime, "start_dynamic") as start:
            for raw in (b"{", b"[]", b"null", b'"serial"', b"  ", b"\xff"):
                with self.subTest(raw=raw):
                    code, body, _ = self.request("POST", url, raw)
                    self.assertEqual((code, body["code"]), (400, "invalid_input"))
            code, body, _ = self.request("POST", url, headers={"Content-Length": "65537"})
            self.assertEqual((code, body["code"]), (413, "payload_too_large"))
            start.assert_not_called()
        with patch.object(self.runtime, "start_dynamic", return_value={}) as start:
            self.assertEqual(self.request("POST", url, {"adb_serial": "authorized"})[0], 202)
            self.assertEqual(start.call_args.kwargs["serial"], "authorized")

    def test_tasks_list_tolerates_malformed_risk_for_one_task(self):
        valid = self.runtime.import_evidence(bundle())["task_id"]
        bad = self.runtime.import_evidence(bundle())["task_id"]
        self.runtime.store.patch(bad, created_at={"invalid": True})
        write_json(self.runtime.store.task_dir(bad) / "bundle.json",
                   {**bundle(), "risk_assessment": {"confidence": []}})
        code, body, _ = self.request("GET", "/api/tasks")
        self.assertEqual(code, 200)
        tasks = {task["id"]: task for task in body["tasks"]}
        self.assertIsNone(tasks[bad]["risk"])
        self.assertIn("total_score", tasks[valid]["risk"])

    def test_cancel_unknown_job_does_not_claim_success(self):
        code, body, _ = self.request("POST", "/api/jobs/unknown/cancel")
        self.assertEqual(code, 200)
        self.assertFalse(body["cancelled"])


if __name__ == "__main__":
    unittest.main()
