# 移动隐私审计工作台后端（`mobile/workbench`）

面向已授权移动应用测试的统一同源 Web 后端，负责串联静态扫描、后台自动反编译、模拟器生命周期、动态采集抓包、在线 AI 研判与 PDF 报告生成。

## 启动

```powershell
python mobile/workbench/server.py --port 8770
# 可选参数：--avd VScanner_Root_API30 --emu-port 5580 --no-emulator --sdk <SDK路径> --jadx <JADX路径> --java-home <JDK路径>
```

浏览器访问 `http://127.0.0.1:8770/app.html`。
启动时自动检测在线设备，若无在线设备则后台拉起指定 AVD 并自动 `adb root`；按 `Ctrl+C` 或关闭窗口时自动关闭本次拉起的模拟器。运行产物保存在 `output/mobile-workbench/`（可用 `--storage` 覆盖）。

## 核心流水线

- **上传 APK 自动全链路（`auto_pipeline=True`）**：
  1. **静态扫描（`static_adapter.py`）**：复用 `core/static`（`aapt2` + `dexdump`）与 `MOB-*` 补充扫描，默认秒级完成，不阻塞全量反编译。
  2. **动态采集（`dynamic_runner.py`）**：自动装包清数据 → `ui_explorer.py` 自动处理隐私弹窗/广告/系统权限并主动点击滑动 → `frida_monitor.py`（自动拉起 `frida-server` 并通过 `pidof` 精确附加）+ 全包 `tcpdump`（`pcap_extract.py` 解析 DNS / TLS SNI / HTTP 明文，兼容 Fake-IP）+ `AppOps` + 截图留证。
  3. **在线 AI 研判（`dynamic_runner.run_ai`）**：读取 `VSCAN_LLM_*` 环境变量或 `mobile/ai/config.local.json`，提交静态、动态、流量域名与隐私提示生成结构化中文合规评估。
  4. **PDF 报告生成（`dynamic_runner.run_report`）**：基于 `reportlab` 生成 `report.pdf`，直接进入报告中心预览与下载。
- **后台自动反编译（`static_adapter.decompile_only`）**：上传 APK 静态扫描完成后自动在独立后台线程运行 JADX（默认 `-Xmx3g`，可用 `VSCAN_JADX_XMX` 调整），缓存上限 8 GiB，不阻塞主流程。

## HTTP API

| 请求 | 说明 |
| --- | --- |
| `GET /api/health` | 工具链、规则库、在线设备与大模型配置就绪状态 |
| `GET /api/devices` | 当前在线 ADB 设备/模拟器列表 |
| `GET /api/tasks` | 任务列表 `{tasks:[], count}` |
| `POST /api/apk?name=…` | 上传 APK（≤ 512 MiB）→ `202 {task_id, job_id, digest, cached}`，默认自动执行全链路（`&auto=0` 仅静态，`&decompile=1` 同步反编译） |
| `DELETE /api/tasks/{id}` | 删除已结束的任务目录 |
| `GET /api/jobs/{id}` | 后台任务阶段、进度与结果 |
| `POST /api/jobs/{id}/cancel` | 取消队列或运行中的任务 |
| `GET /api/tasks/{id}` | 任务详情与各阶段状态 |
| `GET /api/tasks/{id}/static` | 静态规则命中、覆盖与缺口 |
| `POST /api/tasks/{id}/decompile` | 按需异步启动 JADX 反编译 |
| `POST /api/tasks/{id}/dynamic` | 手动重新运行动态采集（可选 JSON `{serial, duration_s}`） |
| `POST /api/tasks/{id}/ai` | 手动重新运行在线 AI 研判 |
| `POST /api/tasks/{id}/report` | 手动重新生成 PDF 报告 |
| `POST /api/tasks/{id}/full-audit` | 重新串联执行动态 + AI + PDF 全流程 |
| `GET /api/tasks/{id}/tree` | 已反编译源码文件树 |
| `GET /api/tasks/{id}/source?path=…` | 受限源码内容读取 |
| `POST /api/evidence/import` | 导入离线 `bundle_version=1` JSON（≤ 16 MiB） |
| `GET /api/tasks/{id}/evidence` | 动态证据、现场附件列表与在线 AI 研判结果 |
| `GET /api/tasks/{id}/artifact/{name}` | 获取采集截图（`*.png`）、`capture.pcap`、`appops.txt` 等附件 |
| `GET /api/reports` | 当前工作空间已生成的任务 PDF 报告目录 |
| `GET /api/reports/{id}/file` | 下载/预览指定任务 PDF |

## 回归测试

```powershell
python -B -m unittest discover -s mobile/workbench -p 'test_*.py'
```
