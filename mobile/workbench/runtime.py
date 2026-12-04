"""工作台运行对象：复用串行静态任务队列，不调用设备或 AI 流水线。"""
from __future__ import annotations

import hashlib
import json
import shutil
import threading
import zipfile
from pathlib import Path

from core.static import jadx, jobs, toolchain
from mobile.workbench import dynamic_runner, evidence_adapter, health, static_adapter
from mobile.workbench.emulator_preview import EmulatorPreview
from mobile.workbench.store import Store


class Runtime:
    def __init__(self, storage: Path, rules: Path, version: str, threads: int = 4, emulator=None):
        self.store = Store(storage)
        self.rules, self.version, self.threads = rules.resolve(), version, threads
        self.emulator = emulator
        self.emulator_preview = EmulatorPreview(emulator)
        self.cache = jobs.Cache(self.store.cache)
        self.registry = jobs.Registry(self.cache)
        self._dec_guard = threading.Lock()
        self._dec_locks: dict[str, threading.Lock] = {}
        for task in self.store.list():
            stages = task["stages"]
            dec_st = (stages.get("decompile") or {}).get("state")
            if dec_st in ("queued", "running"):
                cdir = self.store.cache_dir(task)
                if cdir and (cdir / "sources").is_dir() and any((cdir / "sources").rglob("*.java")):
                    tree = jadx.write_tree(cdir)
                    stages["decompile"] = {"state": "partial", "reason": f"服务重启前已反编译 {len(tree)} 个源文件，可直接浏览"}
                    self.store.patch(task["id"], stages=stages)
            if task["state"] in ("queued", "running"):
                for name, value in stages.items():
                    if value["state"] in ("queued", "running"):
                        stages[name] = {"state": "failed", "reason": "服务重启，任务已中断"}
                self.store.patch(task["id"], state="failed", stages=stages,
                                 gaps=task.get("gaps", []) + ["服务重启，任务已中断，请重新提交"])

    def upload(self, path: Path, name: str, *, decompile_source: bool = False,
               auto_pipeline: bool = True) -> dict:
        try:
            with zipfile.ZipFile(path) as apk:
                if "AndroidManifest.xml" not in apk.namelist():
                    raise ValueError("ZIP 中没有 AndroidManifest.xml，不是可识别的 APK")
        except zipfile.BadZipFile as exc:
            raise ValueError("上传文件不是有效 APK/ZIP") from exc
        rules = health.rules_info(self.rules, self.version)
        if not rules["available"]:
            raise ValueError(rules.get("reason") or "移动规则库未就绪")
        digest = jobs.sha256_file(path)
        selected = health.tool_selection(toolchain.describe())
        profile = {"platform": "mobile", "version": self.version,
                   "rules_sha256": rules["db_sha256"], "adapter_version": "3",
                   "tool_selection": selected}
        fingerprint = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()[:24]
        cache_key = fingerprint + "--" + digest
        cached = self.cache.has(cache_key)
        out = self.cache.dir_for(cache_key)
        out.mkdir(parents=True, exist_ok=True)
        stored = out / "uploaded.apk"
        if not stored.exists():
            shutil.copyfile(path, stored)
        task = self.store.create(mode="audit", origin="uploaded_apk", name=name,
                                 apk={"name": name, "sha256": digest, "package": None}, rules=rules)
        self.store.patch(task["id"], cache_key=cache_key, cache_hit=cached, tool_selection=selected)
        self.store.stage(task["id"], "static", "queued")
        if auto_pipeline:
            for st in ("decompile", "dynamic", "ai", "report"):
                self.store.stage(task["id"], st, "queued")
        job = self.registry.submit(
            cache_key, name,
            lambda job, out: self._run_upload(task["id"], job, out,
                                              decompile_source=decompile_source,
                                              auto_pipeline=auto_pipeline))
        self.store.patch(task["id"], job_id=job.id)
        return {"task_id": task["id"], "job_id": job.id, "job": job.id,
                "digest": digest, "cached": cached}

    def _decompile_lock(self, key: str) -> threading.Lock:
        with self._dec_guard:
            lock = self._dec_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._dec_locks[key] = lock
            return lock

    def _bg_decompile(self, task_id: str, out: Path) -> None:
        class _SilentJob:
            stage = "后台反编译源码"
            done = 0
            total = 0
            cancelled = False
        try:
            self._decompile(task_id, _SilentJob(), out)
        except Exception as exc:  # noqa: BLE001
            self.store.stage(task_id, "decompile", "failed", str(exc)[:240])

    def _run_upload(self, task_id: str, job, out: Path, *,
                    decompile_source: bool, auto_pipeline: bool) -> dict:
        result = static_adapter.work(self, task_id, job, out, decompile_source=decompile_source)
        if not auto_pipeline or job.cancelled:
            return result
        task = self.store.get(task_id)
        if not task or task["stages"]["static"]["state"] != "done":
            return result
        # 自动在独立后台线程执行 JADX 反编译（全自动且不阻塞动态采集与 AI 研判）
        if not decompile_source and task["stages"]["decompile"]["state"] not in ("done", "running"):
            self.store.stage(task_id, "decompile", "running", "后台自动反编译中")
            threading.Thread(target=self._bg_decompile, args=(task_id, out), daemon=True).start()
        self.store.patch(task_id, state="running")
        try:
            if job.cancelled:
                self.store.stage(task_id, "dynamic", "cancelled", "用户取消")
            else:
                try:
                    job.done, job.total = 1, 4
                    result["dynamic"] = dynamic_runner.run_dynamic(self, task_id, job, skip_unconfigured=True)
                except Exception as exc:  # noqa: BLE001
                    result["dynamic_error"] = str(exc)

            # 阶段 3：自动执行在线大模型合规研判
            if not job.cancelled:
                try:
                    job.done, job.total = 2, 4
                    result["ai"] = dynamic_runner.run_ai(self, task_id, job)
                except Exception as exc:  # noqa: BLE001
                    result["ai_error"] = str(exc)

            # 阶段 4：自动生成本轮 PDF 审计报告
            if not job.cancelled:
                try:
                    job.done, job.total = 3, 4
                    result["report"] = dynamic_runner.run_report(self, task_id, job)
                except Exception as exc:  # noqa: BLE001
                    result["report_error"] = str(exc)

            job.done, job.total = 4, 4
            self.store.patch(task_id, state="cancelled" if job.cancelled else "done")
            return result
        except Exception:
            self.store.patch(task_id, state="partial")
            raise

    def _decompile(self, task_id: str, job, out: Path) -> dict:
        with self._decompile_lock(out.name):
            return static_adapter.decompile_only(self, task_id, job, out)

    def start_decompile(self, task_id: str) -> dict:
        task = self.store.get(task_id)
        if not task or task.get("origin") != "uploaded_apk":
            raise ValueError("仅上传的 APK 任务支持源码反编译")
        cache_key = task.get("cache_key")
        if not cache_key:
            raise ValueError("任务缺少缓存目录")
        self.store.stage(task_id, "decompile", "queued")
        job = self.registry.submit(
            cache_key, f"decompile:{task['name']}",
            lambda job, out: self._decompile(task_id, job, out))
        self.store.patch(task_id, job_id=job.id)
        return {"task_id": task_id, "job_id": job.id}

    def start_dynamic(self, task_id: str, *, serial: str | None = None, duration_s: int = 35,
                      explore_engine: str | None = None) -> dict:
        task = self.store.get(task_id)
        if not task or task.get("origin") != "uploaded_apk":
            raise ValueError("仅上传的 APK 任务支持动态采集")
        self.store.stage(task_id, "dynamic", "queued")
        job = self.registry.submit(
            f"dyn-{task_id}", f"dynamic:{task['name']}",
            lambda job, _out: dynamic_runner.run_dynamic(
                self, task_id, job, serial=serial, duration_s=duration_s, explore_engine=explore_engine))
        self.store.patch(task_id, job_id=job.id)
        return {"task_id": task_id, "job_id": job.id}

    def start_ai(self, task_id: str) -> dict:
        task = self.store.get(task_id)
        if not task:
            raise ValueError("没有这个任务")
        self.store.stage(task_id, "ai", "queued")
        job = self.registry.submit(
            f"ai-{task_id}", f"ai:{task['name']}",
            lambda job, _out: dynamic_runner.run_ai(self, task_id, job))
        self.store.patch(task_id, job_id=job.id)
        return {"task_id": task_id, "job_id": job.id}

    def start_report(self, task_id: str) -> dict:
        task = self.store.get(task_id)
        if not task:
            raise ValueError("没有这个任务")
        self.store.stage(task_id, "report", "queued")
        job = self.registry.submit(
            f"rep-{task_id}", f"report:{task['name']}",
            lambda job, _out: dynamic_runner.run_report(self, task_id, job))
        self.store.patch(task_id, job_id=job.id)
        return {"task_id": task_id, "job_id": job.id}

    def start_full_audit(self, task_id: str, *, serial: str | None = None, duration_s: int = 35,
                         explore_engine: str | None = None) -> dict:
        task = self.store.get(task_id)
        if not task or task.get("origin") != "uploaded_apk":
            raise ValueError("仅上传的 APK 任务支持一键全流程审计")
        for st in ("dynamic", "ai", "report"):
            self.store.stage(task_id, st, "queued")

        def _pipeline(job, _out):
            out = {"task_id": task_id}
            try:
                out["dynamic"] = dynamic_runner.run_dynamic(
                    self, task_id, job, serial=serial, duration_s=duration_s,
                    explore_engine=explore_engine, skip_unconfigured=True)
            except Exception as exc:  # noqa: BLE001
                out["dynamic_error"] = str(exc)
            if not job.cancelled:
                try:
                    out["ai"] = dynamic_runner.run_ai(self, task_id, job)
                except Exception as exc:  # noqa: BLE001
                    out["ai_error"] = str(exc)
            if not job.cancelled:
                try:
                    out["report"] = dynamic_runner.run_report(self, task_id, job)
                except Exception as exc:  # noqa: BLE001
                    out["report_error"] = str(exc)
            return out

        job = self.registry.submit(f"full-{task_id}", f"full:{task['name']}", _pipeline)
        self.store.patch(task_id, job_id=job.id)
        return {"task_id": task_id, "job_id": job.id}

    def job(self, job_id: str) -> dict | None:
        task = self.store.for_job(job_id)
        job = self.registry.get(job_id)
        if job:
            data = job.as_dict()
            data.update(task_id=task["id"] if task else None,
                        digest=task["apk"].get("sha256") if task else None)
            return data
        if task:
            state = task["state"]
            job_state = "done" if state in ("done", "partial") else (
                "cancelled" if state == "cancelled" else "failed")
            return {"id": job_id, "task_id": task["id"], "state": job_state, "task_state": state,
                    "stage": "", "percent": None, "done": 0, "total": 0,
                    "error": "服务重启，本轮任务已中断" if state in ("queued", "running") else None,
                    "result": {"task_id": task["id"]}, "cancelled": state == "cancelled"}
        return None

    def cancel(self, job_id: str) -> bool:
        task = self.store.for_job(job_id)
        job = self.registry.get(job_id)
        queued = job is not None and job.state == "queued"
        ok = self.registry.cancel(job_id)
        if ok and task:
            self.store.patch(task["id"], cancellation_requested=True)
            if queued:
                self.store.stage(task["id"], "static", "cancelled", "用户取消队列任务")
                self.store.patch(task["id"], state="cancelled")
        return ok

    def import_evidence(self, payload: dict) -> dict:
        return evidence_adapter.import_bundle(self.store, payload)
