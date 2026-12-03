"""中文合规审计 PDF 报告生成器（完整支持 Markdown 表格、标题、列表、引用与行内富文本排版）。"""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_REGISTERED_FONT: tuple[str, str] | None = None

_SEV_LABELS = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}
_AI_LABELS = {"done": "已完成", "running": "运行中", "failed": "失败", "not_run": "未运行"}


def _ensure_fonts() -> tuple[str, str]:
    global _REGISTERED_FONT
    if _REGISTERED_FONT is not None:
        return _REGISTERED_FONT
    fonts_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    candidates = (
        ("MSYH", str(fonts_dir / "msyh.ttc"), str(fonts_dir / "msyhbd.ttc"), 0),
        ("Deng", str(fonts_dir / "Deng.ttf"), str(fonts_dir / "Dengb.ttf"), None),
        ("SimHei", str(fonts_dir / "simhei.ttf"), str(fonts_dir / "simhei.ttf"), None),
    )
    for name, reg_path, bold_path, subidx in candidates:
        if not Path(reg_path).is_file():
            continue
        try:
            kwargs = {"subfontIndex": subidx} if subidx is not None else {}
            pdfmetrics.registerFont(TTFont(name, reg_path, **kwargs))
            bold_name = name
            if bold_path and Path(bold_path).is_file() and bold_path != reg_path:
                bold_name = f"{name}-Bold"
                pdfmetrics.registerFont(TTFont(bold_name, bold_path, **kwargs))
            pdfmetrics.registerFontFamily(
                name, normal=name, bold=bold_name, italic=name, boldItalic=bold_name
            )
            _REGISTERED_FONT = (name, bold_name)
            return _REGISTERED_FONT
        except Exception:  # noqa: BLE001
            continue
    _REGISTERED_FONT = ("Helvetica", "Helvetica-Bold")
    return _REGISTERED_FONT


def _xml_esc(text) -> str:
    return (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _inline_md_to_rl(text: str) -> str:
    """将行内 Markdown（`code`、**bold**、*italic*、[label](url)）安全转为 ReportLab XML。"""
    s = _xml_esc(text)
    tokens: list[str] = []

    def _hold(html: str) -> str:
        idx = len(tokens)
        tokens.append(html)
        return f"\x00T{idx}\x00"

    # 1. 先保护行内代码，防止内部下划线或星号被误解析
    s = re.sub(
        r"`([^`]+)`",
        lambda m: _hold(f'<font backColor="#f1f5f9" color="#111827"> {m.group(1)} </font>'),
        s,
    )
    # 2. Markdown 链接 [文本](https://...)
    def link(match):
        href = match.group(2).replace('"', "&quot;").replace("'", "&#39;")
        return _hold(f'<link href="{href}" color="#2563eb">{match.group(1)}</link>')

    s = re.sub(
        r"\[([^\]]+)\]\((https?://[^)\s]+)\)",
        link,
        s,
    )
    # 3. 粗体 **...** / __...__
    s = re.sub(r"\*\*([^*]+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"__([^_]+?)__", r"<b>\1</b>", s)
    # 4. 斜体 *...*（避免误伤数学乘号或孤立星号）
    s = re.sub(r"(?<!\*)\*([^*\s][^*]*?)\*(?!\*)", r"<i>\1</i>", s)
    for idx, html in enumerate(tokens):
        s = s.replace(f"\x00T{idx}\x00", html)
    return s


def _split_md_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith(r"\|"):
        s = s[:-1]
    cells = re.split(r"(?<!\\)\|", s)
    return [c.replace(r"\|", "|").strip() for c in cells]


def _is_table_sep(line: str) -> bool:
    s = line.strip()
    if "|" not in s:
        return False
    cells = _split_md_row(s)
    return bool(cells) and all(re.match(r"^:?-{2,}:?$", c.strip()) for c in cells)


def _visual_len(text: str) -> float:
    clean = re.sub(r"[`*_]", "", text)
    return sum(1.8 if ord(ch) > 127 else 1.0 for ch in clean)


def _compute_col_widths(rows: list[list[str]], total_width: float) -> list[float]:
    ncols = max(len(r) for r in rows)
    weights = [8.0] * ncols
    for r_idx, row in enumerate(rows):
        for c_idx in range(min(ncols, len(row))):
            w = _visual_len(row[c_idx])
            # 表头给基础权重，正文中位数/上限防止单行过长拉歪比例
            capped = min(w, 60.0 if r_idx > 0 else 28.0)
            if capped > weights[c_idx]:
                weights[c_idx] = capped
    min_w = max(52.0, total_width * 0.14)
    total_wt = sum(weights) or 1.0
    widths = [max(min_w, total_width * (w / total_wt)) for w in weights]
    scale = total_width / sum(widths)
    return [w * scale for w in widths]


def _build_styled_table(
    headers: list[str],
    body_rows: list[list[str]],
    *,
    usable_width: float,
    head_style: ParagraphStyle,
    cell_style: ParagraphStyle,
    col_widths: list[float] | None = None,
) -> Table:
    ncols = len(headers)
    norm_rows = [headers]
    for r in body_rows:
        padded = (r + [""] * ncols)[:ncols]
        norm_rows.append(padded)
    widths = col_widths or _compute_col_widths(norm_rows, usable_width)
    data = [[Paragraph(_inline_md_to_rl(h), head_style) for h in headers]]
    for r in norm_rows[1:]:
        data.append([Paragraph(_inline_md_to_rl(c), cell_style) for c in r])
    tbl = Table(data, colWidths=widths, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18181b")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
        ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#e4e4e7")),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, colors.HexColor("#18181b")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
    ]))
    return tbl


def markdown_to_flowables(text: str, styles: dict[str, ParagraphStyle], usable_width: float) -> list:
    """将完整 GFM Markdown 转为真正的 ReportLab 段落、标题、列表、引用、代码块与表格。"""
    lines = str(text or "").replace("\r\n", "\n").split("\n")
    flow: list = []
    i, n = 0, len(lines)

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue

        # 1. 围栏代码块 ```
        if stripped.startswith("```"):
            code_lines = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            code_html = "<br/>".join(_xml_esc(cl) or "&nbsp;" for cl in code_lines)
            box = Table([[Paragraph(code_html, styles["code"])]], colWidths=[usable_width])
            box.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f4f4f5")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#e4e4e7")),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ]))
            flow.extend([Spacer(1, 4), box, Spacer(1, 6)])
            continue

        # 2. 分隔线 --- / *** / ___
        if re.match(r"^(?:---+|\*\*\*+|___+)$", stripped):
            flow.extend([
                Spacer(1, 4),
                HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#d4d4d8")),
                Spacer(1, 6),
            ])
            i += 1
            continue

        # 3. 标题 #..####
        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            style_key = "md_h2" if lvl <= 2 else ("md_h3" if lvl == 3 else "md_h4")
            flow.append(Paragraph(_inline_md_to_rl(hm.group(2).strip()), styles[style_key]))
            i += 1
            continue

        # 4. GFM 表格（当前行含 | 且下一行是 |---| 分隔行）
        if "|" in stripped and i + 1 < n and _is_table_sep(lines[i + 1]):
            headers = _split_md_row(stripped)
            i += 2
            body_rows: list[list[str]] = []
            while i < n:
                row_s = lines[i].strip()
                if not row_s or "|" not in row_s or _is_table_sep(row_s):
                    break
                body_rows.append(_split_md_row(row_s))
                i += 1
            if headers:
                flow.extend([
                    Spacer(1, 4),
                    _build_styled_table(
                        headers,
                        body_rows,
                        usable_width=usable_width,
                        head_style=styles["th"],
                        cell_style=styles["td"],
                    ),
                    Spacer(1, 8),
                ])
            continue

        # 5. 引用块 > ...
        if stripped.startswith(">"):
            q_lines = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            q_html = "<br/>".join(_inline_md_to_rl(ql) for ql in q_lines)
            q_box = Table([[Paragraph(q_html, styles["quote"])]], colWidths=[usable_width])
            q_box.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, colors.HexColor("#52525b")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ]))
            flow.extend([Spacer(1, 3), q_box, Spacer(1, 6)])
            continue

        # 6. 无序列表 - / * / •
        um = re.match(r"^(\s*)[-*•]\s+(.+)$", raw)
        if um:
            indent_lvl = min(len(um.group(1)) // 2, 2)
            st = styles["li_sub"] if indent_lvl > 0 else styles["li"]
            bullet = "◦" if indent_lvl > 0 else "•"
            flow.append(Paragraph(f"{bullet}  {_inline_md_to_rl(um.group(2).strip())}", st))
            i += 1
            continue

        # 7. 有序列表 1. / 1)
        om = re.match(r"^(\s*)(\d+[.)])\s+(.+)$", raw)
        if om:
            indent_lvl = min(len(om.group(1)) // 2, 2)
            st = styles["li_sub"] if indent_lvl > 0 else styles["li"]
            flow.append(Paragraph(f"<b>{_xml_esc(om.group(2))}</b>  {_inline_md_to_rl(om.group(3).strip())}", st))
            i += 1
            continue

        # 8. 普通段落（合并连续的非特殊文本行）
        para_lines = [stripped]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith(("#", ">", "```"))
                or re.match(r"^(?:---+|\*\*\*+|___+)$", nxt)
                or re.match(r"^[-*•]\s+", nxt)
                or re.match(r"^\d+[.)]\s+", nxt)
                or ("|" in nxt and i + 1 < n and _is_table_sep(lines[i + 1]))
            ):
                break
            para_lines.append(nxt)
            i += 1
        flow.append(Paragraph(_inline_md_to_rl(" ".join(para_lines)), styles["body"]))

    return flow


def _draw_footer(canvas, doc, font_name: str) -> None:
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#e4e4e7"))
    canvas.setLineWidth(0.5)
    canvas.line(doc.leftMargin, 28, A4[0] - doc.rightMargin, 28)
    canvas.setFont(font_name, 8)
    canvas.setFillColor(colors.HexColor("#71717a"))
    canvas.drawString(doc.leftMargin, 16, "V-scaner · 移动应用隐私合规审计报告")
    canvas.drawRightString(A4[0] - doc.rightMargin, 16, f"第 {doc.page} 页")
    canvas.restoreState()


def build_pdf(
    pdf_path: Path,
    *,
    task: dict,
    static_data: dict,
    bundle: dict,
    ai_review: dict,
    generated_at: str,
) -> Path:
    """生成排版清晰、无原始 Markdown 符号的中文 PDF 审计报告。"""
    font_reg, font_bold = _ensure_fonts()
    margin = 40
    usable_w = A4[0] - margin * 2
    base = getSampleStyleSheet()

    def _sty(name: str, **kw) -> ParagraphStyle:
        defaults = dict(
            parent=base["Normal"],
            fontName=font_reg,
            wordWrap="CJK",
            textColor=colors.HexColor("#18181b"),
        )
        defaults.update(kw)
        return ParagraphStyle(name, **defaults)

    styles = {
        "title": _sty("Title", fontName=font_bold, fontSize=18, leading=25, spaceAfter=6),
        "meta": _sty("Meta", fontSize=8.8, leading=13.5, textColor=colors.HexColor("#52525b"), spaceAfter=2),
        "h2": _sty("SecH2", fontName=font_bold, fontSize=12.5, leading=18, spaceBefore=14, spaceAfter=6, keepWithNext=True),
        "md_h2": _sty("MdH2", fontName=font_bold, fontSize=11.5, leading=16.5, spaceBefore=10, spaceAfter=5, keepWithNext=True),
        "md_h3": _sty("MdH3", fontName=font_bold, fontSize=10.5, leading=15.5, spaceBefore=8, spaceAfter=4, keepWithNext=True),
        "md_h4": _sty("MdH4", fontName=font_bold, fontSize=9.8, leading=14.5, spaceBefore=6, spaceAfter=3, keepWithNext=True),
        "body": _sty("Body", fontSize=9.3, leading=15, spaceAfter=5),
        "li": _sty("Li", fontSize=9.2, leading=14.5, leftIndent=14, firstLineIndent=-10, spaceAfter=3.5),
        "li_sub": _sty("LiSub", fontSize=9.0, leading=14, leftIndent=26, firstLineIndent=-10, spaceAfter=3),
        "quote": _sty("Quote", fontSize=9.0, leading=14, textColor=colors.HexColor("#3f3f46")),
        "code": _sty("Code", fontSize=8.4, leading=12.5, textColor=colors.HexColor("#18181b")),
        "th": _sty("Th", fontName=font_bold, fontSize=8.8, leading=13, textColor=colors.white),
        "td": _sty("Td", fontSize=8.6, leading=13.2, textColor=colors.HexColor("#27272a")),
    }

    apk = task.get("apk") or {}
    story: list = [
        Paragraph("移动应用隐私合规审计报告", styles["title"]),
        Paragraph(
            f"<b>样本名称：</b>{_xml_esc(task.get('name'))} &nbsp;&nbsp;｜&nbsp;&nbsp; "
            f"<b>包名：</b>{_xml_esc(apk.get('package') or '未识别')}",
            styles["meta"],
        ),
        Spacer(1, 8),
    ]

    static_findings = static_data.get("findings") or []
    reads = (bundle.get("dynamic") or {}).get("reads") or []
    flows = (bundle.get("traffic") or {}).get("flows") or []
    dyn_findings = bundle.get("findings") or []
    ai_state = _AI_LABELS.get(ai_review.get("state") or "not_run", ai_review.get("state") or "未运行")

    # 概览 KPI 表格
    risk = bundle.get("risk_assessment") or {}
    risk_band_zh = risk.get("risk_band_zh") or "—"
    risk_score_str = f"{risk['total_score']} ({risk_band_zh})" if risk.get("total_score") is not None else "—"
    kpi = Table(
        [
            ["五因子风险分", "静态候选规则", "动态敏感访问", "捕获网络流", "AI 研判状态"],
            [risk_score_str, str(len(static_findings)), str(len(reads)), str(len(flows)), ai_state],
        ],
        colWidths=[usable_w / 5] * 5,
    )
    kpi.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), font_bold),
        ("FONTNAME", (0, 1), (-1, 1), font_bold),
        ("FONTSIZE", (0, 0), (-1, 0), 8.8),
        ("FONTSIZE", (0, 1), (-1, 1), 10.5),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18181b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#fafafa")),
        ("TEXTCOLOR", (0, 1), (-1, 1), colors.HexColor("#18181b")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e4e4e7")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([kpi, Spacer(1, 10)])

    # 风险量化评估与正交置信度
    sec_no = 0
    _CN_NUM = ("", "一", "二", "三", "四", "五", "六")

    def _sec(title: str) -> Paragraph:
        nonlocal sec_no
        sec_no += 1
        prefix = _CN_NUM[sec_no] if sec_no < len(_CN_NUM) else str(sec_no)
        return Paragraph(f"{prefix}、{title}", styles["h2"])

    if risk:
        conf = risk.get("confidence") or {}
        story.append(_sec("五因子可解释隐私风险量化与置信度"))
        story.append(Paragraph(
            f"<b>量化总分：</b>{risk.get('total_score', 0)} &nbsp;｜&nbsp; "
            f"<b>风险档位：</b>{_xml_esc(risk_band_zh)}（{_xml_esc(risk.get('risk_band_meaning') or '—')}）<br/>"
            f"<b>正交置信度：</b>{round((conf.get('score') or 0) * 100)}%（{_xml_esc(conf.get('level_zh') or conf.get('level') or '—')}，"
            f"输入完整度 {round((conf.get('input_completeness') or 0) * 100)}%，"
            f"观测覆盖率 {round((conf.get('data_type_coverage') or 0) * 100)}%）<br/>"
            f"<b>评分公式：</b>{_xml_esc(risk.get('formula') or '')}",
            styles["body"],
        ))
        dims = risk.get("by_dimension") or []
        if dims:
            d_rows = [
                [
                    str(d.get("label") or d.get("key")),
                    str(d.get("conclusion_level") or "—"),
                    str(d.get("count") or 0),
                    str(d.get("contributed") or 0),
                    f"{d.get('share_pct', 0)}%",
                ]
                for d in dims
            ]
            story.append(_build_styled_table(
                ["风险维度", "结论上限", "命中条数", "衰减后贡献分", "占比"],
                d_rows,
                usable_width=usable_w,
                head_style=styles["th"],
                cell_style=styles["td"],
                col_widths=[usable_w - 260, 72, 58, 76, 54],
            ))
            story.append(Spacer(1, 6))
        top_items = risk.get("top_items") or []
        if top_items:
            t_rows = []
            for it in top_items[:8]:
                drv = it.get("score_derivation") or {}
                factors = (
                    f"敏感{drv.get('data_weight', 1)} × 路径{drv.get('path_weight', 1)} × "
                    f"证据{drv.get('evidence_weight', 1)} × 必要{drv.get('necessity_weight', 1)} × "
                    f"实值{drv.get('value_bonus', 1)} × 衰减{it.get('decay_factor', 1)}"
                )
                t_rows.append([
                    str(it.get("title") or it.get("rule_id") or "—"),
                    str(it.get("conclusion_level") or "—"),
                    factors,
                    str(it.get("contributed") or 0),
                ])
            story.append(_build_styled_table(
                ["高贡献证据项（Top 8）", "证据等级", "五因子与衰减推导", "贡献分"],
                t_rows,
                usable_width=usable_w,
                head_style=styles["th"],
                cell_style=styles["td"],
                col_widths=[usable_w - 252, 62, 138, 52],
            ))
            story.append(Spacer(1, 6))

    # 静态规则发现（结构化表格）
    story.append(_sec("静态规则发现（Top 30）"))
    if static_findings:
        s_rows = [
            [
                _SEV_LABELS.get(str(f.get("severity") or "").lower(), str(f.get("severity") or "—")),
                str(f.get("rule_id") or "—"),
                str(f.get("title") or f.get("note") or f.get("rule_type") or "—"),
            ]
            for f in static_findings[:30]
        ]
        story.append(
            _build_styled_table(
                ["风险", "规则编号", "发现描述"],
                s_rows,
                usable_width=usable_w,
                head_style=styles["th"],
                cell_style=styles["td"],
                col_widths=[44, 146, usable_w - 190],
            )
        )
    else:
        story.append(Paragraph("暂无静态候选发现。", styles["body"]))

    # 动态敏感访问与网络外发
    story.append(_sec("动态敏感访问与网络外发"))
    domains = sorted({f.get("host") for f in flows if f.get("host")})
    story.append(Paragraph(
        f"<b>捕获外连主机/域名（共 {len(domains)} 个）：</b>{_xml_esc('、'.join(domains[:30]) or '无')}",
        styles["body"],
    ))
    if reads:
        r_rows = [
            [
                str(r.get("data_type") or "—"),
                str(r.get("api") or "—"),
                str(r.get("outcome") or "—"),
                str(r.get("value_preview") or "—"),
            ]
            for r in reads[:25]
        ]
        story.extend([
            Spacer(1, 3),
            _build_styled_table(
                ["数据类型", "敏感 API / 通道", "状态", "调用摘要"],
                r_rows,
                usable_width=usable_w,
                head_style=styles["th"],
                cell_style=styles["td"],
                col_widths=[74, 156, 62, usable_w - 292],
            ),
            Spacer(1, 6),
        ])
    else:
        story.append(Paragraph("动态运行期间未记录到敏感 API 读取事件。", styles["body"]))

    if dyn_findings:
        for df in dyn_findings:
            story.append(Paragraph(
                f"• <b>[动态发现] {_xml_esc(df.get('title'))}：</b>{_xml_esc(df.get('detail'))}",
                styles["li"],
            ))

    # 隐私政策提取与合规检查
    pol = bundle.get("policy") or {}
    story.append(_sec("隐私政策提取与条款检查"))
    if pol.get("available") and pol.get("text"):
        src_map = {
            "apk_asset": "APK 内置政策文件",
            "apk_url": "APK 内嵌官方政策链接",
            "UIAutomator": "首启隐私弹窗（UIAutomator）",
        }
        src_lbl = src_map.get(pol.get("source_kind"), pol.get("source_kind") or "未知")
        chars = pol.get("chars") or len(pol.get("text") or "")
        info_line = f"<b>来源：</b>{_xml_esc(src_lbl)} &nbsp;｜&nbsp; <b>正文长度：</b>{chars} 字"
        if pol.get("url"):
            info_line += f"<br/><b>链接：</b>{_xml_esc(pol['url'])}"
        story.append(Paragraph(info_line, styles["body"]))
        checks = [c for c in ((pol.get("lint") or {}).get("checks") or []) if c.get("check_kind") == "text_present"]
        if checks:
            c_rows = [
                [
                    str(c.get("req_id") or "—"),
                    str(c.get("title") or "—"),
                    "命中" if c.get("result") == "proxy_met" else "未命中",
                ]
                for c in checks
            ]
            story.append(_build_styled_table(
                ["条款", "确定性检查项", "结果"],
                c_rows,
                usable_width=usable_w,
                head_style=styles["th"],
                cell_style=styles["td"],
                col_widths=[64, usable_w - 134, 70],
            ))
            story.append(Spacer(1, 6))
    else:
        story.append(Paragraph("经检查 APK 内置资源、内嵌政策 URL 及首启界面，未发现可读隐私政策文本。", styles["body"]))

    # AI 合规研判结论（完整 Markdown 排版渲染）
    story.append(_sec("AI 合规研判结论"))
    if ai_review.get("text"):
        story.append(Paragraph(f"<b>研判模型：</b>{_xml_esc(ai_review.get('model') or '—')}", styles["meta"]))
        story.append(Spacer(1, 4))
        story.extend(markdown_to_flowables(ai_review["text"], styles, usable_w))
    else:
        story.append(Paragraph("尚未执行在线 AI 合规研判。", styles["body"]))

    with tempfile.NamedTemporaryFile(dir=pdf_path.parent, prefix=pdf_path.name + ".",
                                     suffix=".tmp", delete=False) as handle:
        temp_path = Path(handle.name)
    try:
        doc = SimpleDocTemplate(
            str(temp_path),
            pagesize=A4,
            leftMargin=margin,
            rightMargin=margin,
            topMargin=margin,
            bottomMargin=44,
        )
        doc.build(
            story,
            onFirstPage=lambda c, d: _draw_footer(c, d, font_reg),
            onLaterPages=lambda c, d: _draw_footer(c, d, font_reg),
        )
        with temp_path.open("rb") as handle:
            if handle.read(5) != b"%PDF-":
                raise ValueError("生成的文件不是有效 PDF")
            handle.seek(-min(temp_path.stat().st_size, 1024), os.SEEK_END)
            if not handle.read().rstrip().endswith(b"%%EOF"):
                raise ValueError("生成的 PDF 未完整写入")
        os.replace(temp_path, pdf_path)
    finally:
        temp_path.unlink(missing_ok=True)
    return pdf_path
