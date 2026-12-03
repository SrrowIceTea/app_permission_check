# V-scaner · 移动应用隐私合规智能化评估平台

**V-scaner** 是面向 Android 移动应用的隐私数据泄露智能化检测与可解释合规评估平台，支持上传 APK 全自动完成「**静态规则扫描 + JADX 源码反编译 → 免改包 Frida 17 + BoringSSL Keylog + tshark 实机 TLS/HTTP2/HTTP3 解密 → 受约束 LLM / RL UCB1 主动 UI 探索（红框步进故事板）→ 三源隐私政策提取 → 强化学习五因子可解释风险量化 → 在线大模型合规研判 → 中文 PDF 审计报告**」全流程。

---

## 一、核心特性

- **静态规则与源码溯源**：基于 `aapt2` / `dexdump` 匹配 `mobile/rules/rules_mobile.db`（193 条 `MOB-*` 移动端规则），支持 JADX 自动反编译生成可搜索、带语法高亮的 Java 源码目录树。
- **免改包动态采集与加密流量实解**：无需修改或重签 APK、无需安装 MITM 代理证书；通过 Frida 17 捕获敏感 API 读取实值与调用栈、OkHttp3 与 Native `SSL_write` 明文请求体，并钩取 BoringSSL/Conscrypt/Cronet TLS 密钥导出 `sslkeylog.log`，结合 `tshark` 离线解密 HTTP/1.1、HTTP/2、HTTP/3 流量。
- **受约束 LLM + RL UCB1 主动 UI 探索**：确定性优先处理隐私弹窗与系统权限，业务界面由大模型与 UCB1 强化学习控制器协同决策，自动屏蔽支付/注销/卸载等高危控件，生成红框标注的步进交互故事板并与 5 秒窗口内触发的敏感读取和外联域名自动关联。
- **三源隐私政策提取与核验**：按「APK 内置资源 → DEX/CDN 官方链接 → 运行时 WebView」三级自动抓取隐私政策正文，执行条款检查与实际行为披露比对。
- **强化学习五因子可解释量化**：基于五因子公式（数据敏感度 × 危害路径 × 证据强度 × 非必要性 × 实值加成 + 重复命中衰减）输出逐条可审计的风险分，分离计算正交置信度，并通过奖励引导坐标搜索（`mobile/workbench/rl_engine.py`）在 `[0.75, 1.35]` 区间动态校准五因子权重。
- **在线 AI 合规研判与 PDF 报告中心**：集成 OpenAI 兼容大模型生成结构化中文合规评估报告，自动导出可预览、可下载的中文 PDF 审计报告。

---

## 二、环境依赖与安装（Windows / PowerShell）

本平台不写死本机用户名或盘符路径，所有工具链按「命令行参数 → 环境变量 → 默认目录 / 注册表 / `PATH`」自动发现。

### 1. Python 依赖（必需，推荐 Python 3.11+）

```powershell
pip install frida reportlab pillow pypdf requests
```

> `mobile/workbench/frida_agent.bundle.js` 已随仓库预编译打包（内置 `frida-java-bridge`），运行环境无需安装 Node.js；仅在修改 `mobile/hooks/workbench_agent.js` 后才需重新编译。

### 2. JDK 17+ 与 JADX（源码反编译）

- 安装 **JDK 17+** 并配置 `JAVA_HOME`（或将 `java.exe` 加入 `PATH`）；
- 下载 **JADX 1.5.3**，解压至 `%LOCALAPPDATA%\Programs\VScanner\jadx-1.5.3\`（含 `lib\jadx-*-all.jar`），或设置环境变量 `VSCAN_JADX=<JADX目录>`；
- 可选设置 JADX 堆内存上限（默认 `3g`，遇超大商业包 OOM 时自动降级 `--decompilation-mode simple` 重试）：
  ```powershell
  $env:VSCAN_JADX_XMX = "4g"
  ```

### 3. Android SDK 与 Root 模拟器（动态分析）

- 安装 Android SDK（包含 `platform-tools`、`build-tools`、`emulator`），配置 `ANDROID_SDK_ROOT`（安装在默认路径 `%LOCALAPPDATA%\Android\Sdk` 可自动识别）；
- 创建支持 `adb root` 的 **Google APIs（非 Google Play）** 镜像 AVD（推荐 **Android 11 / API 30 x86_64**，自带 ARM/ARM64 指令转译，可直接运行国内主流商业 APK）；
- 下载与宿主机 `frida` 同版本（`python -c "import frida; print(frida.__version__)"`）的 `frida-server-*-android-x86_64` 并推送至模拟器：
  ```powershell
  adb root
  adb push frida-server /data/local/tmp/frida-server
  adb shell chmod 755 /data/local/tmp/frida-server
  ```
  *(未部署 `frida-server` 时将自动降级为 PCAP + AppOps 采集。)*

### 4. Wireshark / `tshark`（TLS / HTTP/2 / HTTP/3 离线解密）

- 安装 **Wireshark 4.x**（包含 `tshark.exe`）；
- 平台自动通过 `PATH`、Windows 注册表及默认路径定位 `tshark.exe`；若安装在自定义路径，可显式配置：
  ```powershell
  [Environment]::SetEnvironmentVariable("VSCAN_TSHARK_BIN", "E:\你的路径\Wireshark\tshark.exe", "User")
  ```
  *(未安装 `tshark` 时自动回退纯 Python PCAP + Frida 解析。)*

---

## 三、AI 大模型配置教程

平台支持任意 **OpenAI 兼容 Chat Completions 接口**（DeepSeek、通义千问、硅基流动、中转网关或本地 Ollama），用于在线合规研判与受约束 LLM 主动 UI 探索。**请勿将个人 API Key 提交到代码仓库。**

### 方式一：配置系统环境变量（推荐）

在 PowerShell 中写入用户级环境变量（重开终端后永久生效）：

```powershell
[Environment]::SetEnvironmentVariable("VSCAN_LLM_API_KEY",  "sk-你的API密钥", "User")
[Environment]::SetEnvironmentVariable("VSCAN_LLM_BASE_URL", "https://api.deepseek.com/v1", "User")
[Environment]::SetEnvironmentVariable("VSCAN_LLM_MODEL",    "deepseek-chat", "User")
```

若仅需在当前终端临时生效：

```powershell
$env:VSCAN_LLM_API_KEY  = "sk-你的API密钥"
$env:VSCAN_LLM_BASE_URL = "https://api.deepseek.com/v1"
$env:VSCAN_LLM_MODEL    = "deepseek-chat"
```

### 方式二：本地配置文件（不修改系统环境变量）

在 `mobile/ai/` 目录下新建 **`mobile/ai/config.local.json`**（已被 `.gitignore` 忽略）：

```json
{
  "api_key": "sk-你的API密钥",
  "base_url": "https://api.deepseek.com/v1",
  "model": "deepseek-chat"
}
```

### 常用模型服务商参数参考

| 服务商 | `VSCAN_LLM_BASE_URL` | 推荐 `VSCAN_LLM_MODEL` |
|---|---|---|
| DeepSeek 官方 | `https://api.deepseek.com/v1` | `deepseek-chat` |
| 阿里云百炼（通义千问） | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| 硅基流动 | `https://api.siliconflow.cn/v1` | `Qwen/Qwen2.5-72B-Instruct` |
| 本地 Ollama | `http://127.0.0.1:11434/v1` | `qwen2.5:14b`（`api_key` 填 `ollama`） |

### 验证配置与切换探索引擎

启动服务后访问 `http://127.0.0.1:8770/app.html`，在「01 任务总览」右侧查看 **AI 合规研判** 状态是否为「就绪」，或执行：

```powershell
Invoke-RestMethod http://127.0.0.1:8770/api/health | Select-Object -ExpandProperty ai
```

UI 探索默认使用受约束 LLM + RL UCB1 模式（`VSCAN_EXPLORE_ENGINE=llm`，单步 8s 超时、连续失败 2 次自动熔断回退启发式）；如需纯离线启发式探索：

```powershell
$env:VSCAN_EXPLORE_ENGINE = "heuristic"
```

---

## 四、启动与运行

```powershell
# 标准启动（自动连接或拉起已配置的 Android Root 模拟器，退出时自动回收）
python mobile/workbench/server.py --port 8770

# 不启动模拟器模式（仅静态分析、浏览历史任务与源码、在线 AI 研判与报告导出）
python mobile/workbench/server.py --port 8770 --no-emulator

# 常用可选参数
# --avd <AVD名> --emu-port 5580 --sdk <SDK目录> --jadx <JADX目录> --java-home <JDK目录>
```

启动后在浏览器访问 **`http://127.0.0.1:8770/app.html`**，支持任意页面拖入 `.apk` 文件触发全流程审计：
1. **01 任务总览**：环境健康检查、APK 上传、历史审计任务管理
2. **02 风险量化**：五因子可解释评分、正交置信度、RL 五因子权重校准明细
3. **03 静态发现**：MOB 规则命中列表、JADX 源码目录树与 Java 语法高亮浏览
4. **04 动态证据**：AI 红框步进故事板、Frida 敏感 API 读取、`tshark` 实解加密流量与原始取证下载
5. **05 政策与研判**：三源隐私政策正文、条款检查与在线 AI 结构化合规研判
6. **06 报告中心**：中文 PDF 审计报告在线预览与下载

---

## 五、项目目录结构

- `core/`：共享静态分析内核（`aapt2`、`dexdump`、`jadx.py`、规则匹配引擎）。
- `mobile/rules/`：193 条 `MOB-*` 移动端隐私规则库与法规条款依据。
- `mobile/hooks/`：Frida 17 Hook 源码（`workbench_agent.js`，含敏感 API、OkHttp3 请求体、Native `SSL_write` 与 BoringSSL/QUIC Keylog）。
- `mobile/workbench/`：统一同源 Web 后端（`server.py`、`routes.py`、`runtime.py`、`static_adapter.py`、`dynamic_runner.py`、`frida_monitor.py`、`frida_agent.bundle.js`、`pcap_extract.py`、`policy_resolver.py`、`ui_explorer.py`、`rl_engine.py`、`rl_weights.json`、`risk_model.py`、`pdf_report.py`、`emulator_ctl.py`）。
- `frontend/`：零构建黑白双色工作台（支持深/浅色主题切换、RL 权重面板、红框故事板与 IDE 高亮源码树）。
- `PPT_TEST_SHOWCASE.md`：项目实测成果、分环节标杆案例与竞品对比说明文档。

---

## 六、测试验证

```powershell
python -B -m unittest mobile.workbench.test_risk_and_explore mobile.workbench.test_adapters mobile.workbench.test_http -q
node frontend/test_evidence_model.mjs
python -B mobile/tools/run_mobile_checks.py
```
