"""随工作台服务自动拉起与退出清理 Android 模拟器（支持 Ctrl+C 与窗口关闭自动回收）。"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from mobile.workbench.dynamic_runner import find_adb, list_devices


def find_emulator() -> str | None:
    found = shutil.which("emulator") or shutil.which("emulator.exe")
    if found:
        return found
    for base in (os.environ.get("ANDROID_SDK_ROOT"), os.environ.get("ANDROID_HOME"),
                 str(Path.home() / "AppData/Local/Android/Sdk")):
        if base:
            cand = Path(base) / "emulator" / ("emulator.exe" if os.name == "nt" else "emulator")
            if cand.is_file():
                return str(cand)
    return None


def list_avds(emu_bin: str) -> list[str]:
    try:
        out = subprocess.run([emu_bin, "-list-avds"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=10).stdout
        return [line.strip() for line in out.splitlines() if line.strip() and not line.startswith("INFO")]
    except Exception:  # noqa: BLE001
        return []


def _attach_kill_job(proc: subprocess.Popen):
    """Windows 下将模拟器进程绑定到 KILL_ON_JOB_CLOSE，防止直接关窗口遗留僵尸模拟器。"""
    if os.name != "nt":
        return None
    try:
        import ctypes as C
        from ctypes import wintypes as W

        class Basic(C.Structure):
            _fields_ = [
                ("ProcessTime", C.c_longlong), ("JobTime", C.c_longlong), ("LimitFlags", W.DWORD),
                ("MinWS", C.c_size_t), ("MaxWS", C.c_size_t), ("Active", W.DWORD),
                ("Affinity", C.c_size_t), ("Priority", W.DWORD), ("Scheduling", W.DWORD),
            ]

        class Extended(C.Structure):
            _fields_ = [("Basic", Basic), ("Io", C.c_uint64 * 6), ("Memory", C.c_size_t * 4)]

        k = C.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = W.HANDLE
        k.SetInformationJobObject.argtypes = [W.HANDLE, C.c_int, W.LPVOID, W.DWORD]
        k.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]
        k.CloseHandle.argtypes = [W.HANDLE]

        job = k.CreateJobObjectW(None, None)
        if not job:
            return None
        info = Extended()
        info.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k.SetInformationJobObject(job, 9, C.byref(info), C.sizeof(info)):
            k.CloseHandle(job)
            return None
        if not k.AssignProcessToJobObject(job, int(proc._handle)):
            k.CloseHandle(job)
            return None
        return job
    except Exception:  # noqa: BLE001
        return None


class EmulatorLifecycle:
    def __init__(self, avd: str = "VScanner_Root_API30", port: int = 5580):
        self.avd = avd
        self.port = port
        self.serial = f"emulator-{port}"
        self.adb = find_adb()
        self.emu = find_emulator()
        self.proc: subprocess.Popen | None = None
        self._job = None
        self._stop = threading.Event()
        self.ready_event = threading.Event()
        self.booting = False
        self.ready = False
        self._owned = False

    def start_async(self) -> None:
        if not self.adb or not self.emu:
            print("[模拟器] 未找到 adb 或 emulator，跳过自动启动（仍可正常静态扫描）。", flush=True)
            self.ready_event.set()
            return
        # 先启动 adb 服务（不绑入 Job，避免退出时误杀全局 adb）
        try:
            subprocess.run([self.adb, "start-server"], capture_output=True, timeout=15)
        except Exception:  # noqa: BLE001
            pass

        online = {d["serial"] for d in list_devices()}
        if self.serial in online:
            if not self._matches_avd():
                print(f"[模拟器] {self.serial} 与指定 AVD {self.avd} 不匹配。", flush=True)
                self.ready_event.set()
                return
            print(f"[模拟器] 检测到指定 AVD {self.serial}，等待就绪。", flush=True)
        else:
            if self.avd not in list_avds(self.emu):
                print(f"[模拟器] 未找到指定 AVD {self.avd}，跳过自动启动。", flush=True)
                self.ready_event.set()
                return
            print(f"[模拟器] 正在后台启动 {self.avd} ({self.serial})，Ctrl+C 将一并关闭…", flush=True)
            cmd = [self.emu, "-avd", self.avd, "-port", str(self.port), "-no-audio", "-no-boot-anim"]
            try:
                self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError as exc:
                print(f"[模拟器] 启动失败：{exc}", flush=True)
                self.ready_event.set()
                return
            self._owned = True
            self._job = _attach_kill_job(self.proc)
        self.booting = True
        threading.Thread(target=self._wait_ready, daemon=True).start()

    def _matches_avd(self) -> bool:
        try:
            res = subprocess.run([self.adb, "-s", self.serial, "emu", "avd", "name"],
                                 capture_output=True, text=True, timeout=5)
            return res.returncode == 0 and (res.stdout.splitlines() or [""])[0].strip() == self.avd
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _wait_ready(self) -> None:
        assert self.adb is not None
        try:
            for _ in range(90):
                if self._stop.is_set() or (self.proc and self.proc.poll() is not None):
                    return
                try:
                    res = subprocess.run([self.adb, "-s", self.serial, "shell", "getprop", "sys.boot_completed"],
                                         capture_output=True, text=True, timeout=5)
                    if res.returncode == 0 and res.stdout.strip() == "1":
                        break
                except Exception:  # noqa: BLE001
                    pass
                self._stop.wait(2.0)
            else:
                if not self._stop.is_set():
                    print(f"[模拟器] {self.serial} 启动超时，请检查模拟器窗口。", flush=True)
                return

            if self._stop.is_set() or not self._matches_avd():
                return
            try:
                uid = subprocess.run([self.adb, "-s", self.serial, "shell", "id", "-u"],
                                     capture_output=True, text=True, timeout=6).stdout.strip()
                if uid != "0":
                    subprocess.run([self.adb, "-s", self.serial, "root"], capture_output=True, timeout=15)
                    time.sleep(2.0)
                    subprocess.run([self.adb, "-s", self.serial, "wait-for-device"], capture_output=True, timeout=20)
            except Exception:  # noqa: BLE001
                pass
            self.ready = True
            print(f"[模拟器] {self.serial} 已就绪，可自动执行动态抓包采集。", flush=True)
        finally:
            self.booting = False
            self.ready_event.set()

    def wait_until_ready(self, timeout_s: int = 180, is_cancelled=None) -> bool:
        """阻塞等待正在启动的模拟器完全开机就绪，支持随时取消。"""
        deadline = time.monotonic() + timeout_s
        while not self.ready_event.is_set():
            if is_cancelled and is_cancelled():
                return False
            if self._stop.is_set() or time.monotonic() >= deadline:
                return False
            self.ready_event.wait(timeout=1.0)
        return self.ready and not self._stop.is_set() and self._matches_avd()

    def stop(self) -> None:
        self._stop.set()
        self.booting = False
        self.ready_event.set()
        if not self._owned:
            return
        print(f"\n[模拟器] 正在关闭本次启动的 {self.serial}…", flush=True)
        if self.adb and self._matches_avd():
            try:
                subprocess.run([self.adb, "-s", self.serial, "emu", "kill"],
                               capture_output=True, timeout=8)
            except Exception:  # noqa: BLE001
                pass
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        if self._job and os.name == "nt":
            try:
                import ctypes as C
                C.WinDLL("kernel32").CloseHandle(self._job)
            except Exception:  # noqa: BLE001
                pass
            self._job = None
        self._owned = False
        print(f"[模拟器] {self.serial} 已关闭。", flush=True)
