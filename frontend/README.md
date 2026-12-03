# Permission Lab · 前端工作台

移动端隐私合规审计平台的零构建原生前端，与 `mobile/workbench/server.py` 同源托管，无 CDN、远程字体或打包工具依赖。

## 启动与访问

```powershell
python mobile/workbench/server.py --port 8770
```

浏览器打开 `http://127.0.0.1:8770/app.html`。

## 界面与交互特性

- **纯黑白高对比双色系统**：遵循 Vercel Geist 与 Apple HIG 黑白单色规范，默认深色模式（纯黑 `#000000` + 炭灰层次 + 纯白主按钮），顶栏配备 iOS 风格物理滑块一键切换浅色模式（柔和灰白 `#fafafa` + 纯黑主按钮），偏好保存在 `localStorage`。
- **全局拖拽上传浮层**：在任意页面将 `.apk` 安装包（或 `.json` 证据包）拖入浏览器窗口，即弹出毛玻璃释放浮层，松手自动启动全链路检测。
- **一体化样本切换器**：顶栏样本菜单支持随时切换历史任务，并在下拉列表内直接删除已完成样本。
- **五大视图**：
  1. **任务总览**：上传 APK / 导入证据包、实时环境与设备状态、后台进度条与历史任务管理。
  2. **静态发现**：单行摘要指标、MOB 规则检索与风险筛选、详情与法规依据、后台自动反编译 JADX 源码树浏览。
  3. **动态证据**：现场截图缩略图与弹窗放大（Lightbox）、PCAP/AppOps 附件下载、iOS 滑动分段控件切换「敏感读取 / 交互时序 / 网络流量 / 采集状态」及外连域名汇总。
  4. **政策与研判**：展示动态提取或导入的隐私政策文本，以及在线大模型生成的 Markdown 富排版合规研判报告。
  5. **报告中心**：集中预览与下载各任务自动生成的中文 PDF 审计报告。

## 前端结构

- `app.html`：单页同源壳与自定义 SVG Logo / 全局拖拽浮层。
- `app.css` + `css/{tokens,layout,components,views}.css`：设计变量与模块化样式。
- `app.js` + `js/{api,state,ui,tasks,static,source,evidence,evidence-model,policy-ai,reports}.js`：视图与交互模块；全部动态数据以安全 DOM 节点渲染。
- `test_evidence_model.mjs`：前端证据展示逻辑断言（`node frontend/test_evidence_model.mjs`）。

后端 API 契约详见 `mobile/workbench/README.md`。
