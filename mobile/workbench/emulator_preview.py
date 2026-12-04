"""只读本地模拟器预览。仅用于授权测试，帧只在内存短暂缓存。"""
from __future__ import annotations

import io
import os
import re
import subprocess
import threading
import time

from PIL import Image

from mobile.workbench.dynamic_runner import find_adb, list_devices

EMULATOR_SERIAL = re.compile(r"emulator-[0-9]+")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class EmulatorPreview:
    def __init__(self, emulator):
        self.emulator = emulator
        self._lock = threading.Lock()
        self._expires = 0.0
        self._result = ("offline", None, None)

    def _device(self):
        serials = [d["serial"] for d in list_devices() if EMULATOR_SERIAL.fullmatch(d["serial"])]
        preferred = getattr(self.emulator, "serial", None) or os.environ.get("VSCAN_ADB_SERIAL")
        if preferred in serials:
            return preferred
        return serials[0] if len(serials) == 1 else None

    def frame(self):
        with self._lock:
            if time.monotonic() >= self._expires:
                self._result = self._capture()
                self._expires = time.monotonic() + (0.6 if self._result[2] else 2.5)
            return self._result

    def _capture(self):
        adb = find_adb()
        serial = self._device() if adb else None
        if serial is None:
            return ("booting" if getattr(self.emulator, "booting", False) else "offline", None, None)
        try:
            result = subprocess.run(
                [adb, "-s", serial, "exec-out", "screencap", "-p"],
                capture_output=True, timeout=5, check=True,
            )
            png = result.stdout
            if not png.startswith(PNG_SIGNATURE) or len(png) > 16 * 1024 * 1024:
                raise ValueError("invalid screenshot")
            with Image.open(io.BytesIO(png)) as frame:
                frame.thumbnail((720, 900))
                jpeg = io.BytesIO()
                frame.convert("RGB").save(jpeg, "JPEG", quality=78)
            return ("live", serial, jpeg.getvalue())
        except (OSError, subprocess.SubprocessError, ValueError, Image.DecompressionBombError):
            return ("unavailable", serial, None)


def serve(handler):
    if handler.headers.get("X-VScan-Preview") != "1":
        return handler.json({"error": "请从工作台打开模拟器预览", "code": "preview_header_required"}, 403)
    state, serial, jpeg = handler.server.runtime.emulator_preview.frame()
    if jpeg is None:
        return handler.json({"state": state, "serial": serial})
    handler.send_response(200)
    handler.send_header("Content-Type", "image/jpeg")
    handler.send_header("Content-Length", str(len(jpeg)))
    handler.send_header("X-Emulator-Serial", serial)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Cross-Origin-Resource-Policy", "same-origin")
    handler.end_headers()
    handler.wfile.write(jpeg)
