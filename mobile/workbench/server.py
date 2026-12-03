#!/usr/bin/env python3
"""移动端本地审计工作台。仅用于授权测试；不 Root、不装 CA、不自动联网调用 AI。

运行：python mobile/workbench/server.py --port 8770 [--sdk SDK目录] [--jadx jadx目录]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from mobile.workbench import emulator_ctl, routes  # noqa: E402
from mobile.workbench.runtime import Runtime  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    server_version = "VScanner-Mobile/1"

    def log_message(self, fmt, *args):
        pass

    def json(self, value, code: int = 200) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def file(self, path: Path | None, mime: str, *, download_name: str | None = None) -> None:
        if path is None or not path.is_file():
            return self.json({"error": "文件不存在", "code": "file_not_found"}, 404)
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(path.stat().st_size))
        self.send_header("X-Content-Type-Options", "nosniff")
        if download_name:
            safe_name = download_name.replace('"', "").replace("\r", "").replace("\n", "")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        self.end_headers()
        with path.open("rb") as handle:
            while block := handle.read(1 << 20):
                self.wfile.write(block)

    def _local_request(self) -> bool:
        try:
            host = urlsplit("http://" + self.headers.get("Host", ""))
            if host.hostname not in ("127.0.0.1", "localhost", "::1"):
                self._reject_origin("仅接受本机请求", "invalid_host")
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlsplit(origin)
                if (parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost")
                        or parsed.port != self.server.server_port):
                    self._reject_origin("请从本工作台页面访问", "invalid_origin")
                    return False
            return True
        except ValueError:
            self._reject_origin("请求来源无效", "invalid_origin")
            return False

    def _reject_origin(self, message: str, code: str) -> None:
        # Windows 上未读的小 POST 内容会在关闭连接时使客户端读不到 403。
        # 只丢弃有界的小请求，绝不为拒绝请求读取任意长度的上传。
        if self.command == "POST":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if 0 < length <= routes.MAX_JSON_BYTES:
                    self.connection.settimeout(2)
                    self.rfile.read(length)
            except (ValueError, OSError):
                pass
        self.json({"error": message, "code": code}, 403)

    def _dispatch(self, action) -> None:
        if not self._local_request():
            return
        try:
            action(self)
        except (ValueError, KeyError) as exc:
            self.json({"error": str(exc), "code": "invalid_input"}, 400)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except TimeoutError:
            self.json({"error": "请求读取超时", "code": "request_timeout"}, 408)
        except Exception as exc:  # noqa: BLE001
            self.json({"error": f"{type(exc).__name__}: {exc}", "code": "server_error"}, 500)

    def do_GET(self):  # noqa: N802
        self._dispatch(routes.get)

    def do_DELETE(self):  # noqa: N802
        self._dispatch(routes.delete)

    def do_POST(self):  # noqa: N802
        self._dispatch(routes.post)


def create_server(runtime: Runtime, port: int = 8770,
                  frontend: Path = ROOT / "frontend") -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.runtime = runtime
    server.frontend = frontend
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8770)
    parser.add_argument("--storage", type=Path, default=ROOT / "output" / "mobile-workbench")
    parser.add_argument("--rules", type=Path, default=ROOT / "mobile" / "rules" / "rules_mobile.db")
    parser.add_argument("--version", default="36")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--sdk", type=Path, help="覆盖 ANDROID_SDK_ROOT")
    parser.add_argument("--jadx", type=Path, help="覆盖 VSCAN_JADX")
    parser.add_argument("--java-home", type=Path, help="覆盖 JAVA_HOME")
    parser.add_argument("--avd", default="VScanner_Root_API30", help="自动启动的 AVD 名称")
    parser.add_argument("--emu-port", type=int, default=5580, help="模拟器端口（默认 5580）")
    parser.add_argument("--no-emulator", action="store_true", help="不自动启动模拟器；未指定 VSCAN_ADB_SERIAL 时跳过自动动态采集")
    args = parser.parse_args()
    for value, key in ((args.sdk, "ANDROID_SDK_ROOT"), (args.jadx, "VSCAN_JADX"),
                       (args.java_home, "JAVA_HOME")):
        if value:
            os.environ[key] = str(value.resolve())
    emu = None if args.no_emulator else emulator_ctl.EmulatorLifecycle(args.avd, args.emu_port)
    if emu:
        emu.start_async()
    runtime = Runtime(args.storage, args.rules, args.version, args.threads, emulator=emu)
    server = create_server(runtime, args.port)
    print(f"移动审计工作台：http://127.0.0.1:{server.server_port}/app.html", flush=True)
    print("已启用：静态扫描 | 自动后台反编译 | 仅对指定 AVD 或授权序列号进行动态采集 | 在线 AI 研判 | 自动 PDF 报告。", flush=True)
    print("按 Ctrl+C 停止服务并自动关闭本次启动的模拟器。", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if emu:
            emu.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
