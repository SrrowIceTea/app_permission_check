"""自包含 Frida 17 运行时监控：基于 frida-java-bridge 打包产物捕获敏感 API 读取、权限/政策时序与应用内 HTTP/HTTPS 明文请求（含路径与响应码）。"""
from __future__ import annotations

import hashlib
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from mobile.workbench import pcap_extract

BUNDLE_PATH = Path(__file__).with_name("frida_agent.bundle.js")


def _ensure_frida_server(adb_bin: str, serial: str, port: int = 27043) -> tuple[int | None, str]:
    def run(*args, timeout=15):
        return subprocess.run(
            [adb_bin, "-s", serial, *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    ps = run("shell", "ps -A | grep frida-server").stdout
    if "frida-server" not in ps:
        chk = run("shell", "ls /data/local/tmp/frida-server").returncode
        if chk != 0:
            return None, "设备 /data/local/tmp/frida-server 不存在"
        run("shell", "chmod 755 /data/local/tmp/frida-server")
        run("shell", f"/data/local/tmp/frida-server -l 127.0.0.1:{port} >/data/local/tmp/vscan-frida.log 2>&1 </dev/null &")
        time.sleep(1.5)
    fwd = run("forward", "tcp:0", f"tcp:{port}")
    if fwd.returncode != 0:
        return None, f"adb forward 失败：{fwd.stderr.strip()}"
    return int(fwd.stdout.strip()), "ready"


class FridaSession:
    def __init__(self, adb_bin: str, serial: str, package: str, port: int = 27043):
        self.adb_bin = adb_bin
        self.serial = serial
        self.package = package
        self.port = port
        self._forward_port: int | None = None
        self.reads: list[dict] = []
        self.consent: list[dict] = []
        self.flows: list[dict] = []
        self.keylog_lines: list[str] = []
        self._keylog_seen: set[str] = set()
        self.gaps: list[str] = []
        self.armed = False
        self._lock = threading.Lock()
        self._flow_idx: dict[tuple[str, str], int] = {}
        self._session = None
        self._script = None

    def _on_message(self, message, _data):
        mtype = message.get("type")
        if mtype == "error":
            desc = message.get("description") or str(message)
            with self._lock:
                msg = f"Frida 脚本异常：{desc[:180]}"
                if msg not in self.gaps:
                    self.gaps.append(msg)
            return
        if mtype != "send":
            return
        payload = message.get("payload") or {}
        kind = payload.get("kind")
        data = payload.get("data") or {}
        with self._lock:
            if kind == "status" and data.get("state") == "armed":
                self.armed = True
            elif kind == "error":
                msg = f"Frida 运行提示：{str(data.get('message') or '')[:160]}"
                if msg not in self.gaps:
                    self.gaps.append(msg)
            elif kind == "read":
                raw = data.pop("raw_value", "")
                if raw:
                    data["value_hash"] = hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]
                data["evidence_id"] = f"FRIDA-R-{len(self.reads) + 1}"
                data["package"] = self.package
                self.reads.append(data)
            elif kind == "consent":
                data["evidence_id"] = f"FRIDA-C-{len(self.consent) + 1}"
                data["package"] = self.package
                self.consent.append(data)
            elif kind == "keylog":
                line = (data.get("line") or "").strip()
                if line and line not in self._keylog_seen:
                    self._keylog_seen.add(line)
                    self.keylog_lines.append(line)
            elif kind == "flow":
                url = data.get("url") or ""
                try:
                    sp = urlsplit(url)
                    host, port = (sp.hostname or "").lower(), sp.port
                except ValueError:
                    return
                if not host:
                    return
                path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
                method = data.get("method") or "GET"
                status_code = data.get("status_code")
                ts = data.get("ts") or int(time.time() * 1000)
                body_preview = (data.get("body_preview") or "")[:512]
                attribution = data.get("attribution") or "Frida"
                intercepted_tls = sp.scheme == "https" and (
                    bool(body_preview) or attribution == "Frida / Native SSL_write"
                )
                tags = pcap_extract.classify_flow(host, path, f"{url} {body_preview}")
                key = (host, path)
                # 若同一 URL 先由 openConnection 触发、随后 getResponseCode/OkHttp 补齐响应码，合并为同一条证据
                prev_i = self._flow_idx.get(key)
                if prev_i is not None and abs(ts - self.flows[prev_i]["ts"]) <= 5000:
                    prev = self.flows[prev_i]
                    if status_code is not None:
                        prev["status_code"] = status_code
                    if method and method != "GET" and prev["method"] == "GET":
                        prev["method"] = method
                    if data.get("http_version"):
                        prev["http_version"] = data["http_version"]
                    if intercepted_tls or (not prev["intercepted_tls"] and data.get("attribution")
                                           and "URL" in prev["attribution"]):
                        prev["attribution"] = attribution
                    prev["intercepted_tls"] |= intercepted_tls
                    if body_preview:
                        prev["body_preview"] = body_preview
                    for t in tags:
                        if t not in prev["request_tags"]:
                            prev["request_tags"].append(t)
                    return
                item = {
                    "evidence_id": f"FRIDA-F-{len(self.flows) + 1}",
                    "scheme": sp.scheme or "https",
                    "host": host,
                    "dst_port": port or (443 if (sp.scheme or "https") == "https" else 80),
                    "path": path[:280],
                    "method": method,
                    "status_code": status_code,
                    "ts": ts,
                    "intercepted_tls": intercepted_tls,
                    "attribution": attribution,
                    "request_tags": tags,
                }
                if body_preview:
                    item["body_preview"] = body_preview
                if data.get("http_version"):
                    item["http_version"] = data["http_version"]
                self._flow_idx[key] = len(self.flows)
                self.flows.append(item)

    def attach(self) -> bool:
        try:
            import frida
        except ImportError:
            self.gaps.append("宿主 Python 未安装 frida，已降级为 PCAP + AppOps 采集")
            return False
        if not BUNDLE_PATH.is_file():
            self.gaps.append(f"缺少已打包的 Frida 17 脚本 {BUNDLE_PATH.name}，已降级为 PCAP + AppOps 采集")
            return False
        self._forward_port, reason = _ensure_frida_server(self.adb_bin, self.serial, self.port)
        if self._forward_port is None:
            self.gaps.append(f"Frida 未就绪（{reason}），已降级为 PCAP + AppOps 采集")
            return False
        try:
            device = frida.get_device_manager().add_remote_device(f"127.0.0.1:{self._forward_port}")
            # 通过 adb pidof 精确获取包名对应 PID（frida enumerate_processes 在安卓上返回的是应用显示名而非包名）
            pid = None
            for _ in range(16):
                out = subprocess.run(
                    [self.adb_bin, "-s", self.serial, "shell", "pidof", self.package],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8,
                ).stdout.strip()
                if out:
                    try:
                        pid = int(out.split()[0])
                        break
                    except ValueError:
                        pass
                for proc in device.enumerate_processes():
                    if proc.name == self.package or self.package in proc.name:
                        pid = proc.pid
                        break
                if pid:
                    break
                time.sleep(0.35)
            if not pid:
                self.gaps.append("未找到目标应用进程，Frida 跳过附加（继续 PCAP + AppOps）")
                return False
            self._session = device.attach(pid)
            self._script = self._session.create_script(BUNDLE_PATH.read_text(encoding="utf-8"))
            self._script.on("message", self._on_message)
            self._script.load()
            return True
        except Exception as exc:  # noqa: BLE001
            self.gaps.append(f"Frida 附加失败（目标可能有反调试）：{str(exc)[:180]}")
            return False

    def stop(self) -> None:
        for obj, method in ((self._script, "unload"), (self._session, "detach")):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:  # noqa: BLE001
                    pass
        self._script = None
        self._session = None

    def remove_forward(self) -> None:
        if self._forward_port is not None:
            subprocess.run([self.adb_bin, "-s", self.serial, "forward", "--remove",
                            f"tcp:{self._forward_port}"],
                           capture_output=True, check=True, timeout=10)
            self._forward_port = None
