"""隐私政策发现与验收：APK 内置 → 运行时链接 → APK 链接 → 官方链接 → 首启弹窗。"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import zipfile
from html import unescape
from pathlib import Path

from mobile.policy import policy_extract, policy_fetch, policy_lint

_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{8,260}", re.I)
_PRIV_URL_RE = re.compile(
    r"privacy|yinsi|zhengce|datenschutz|confidentialit|mentions-legales|"
    r"privacy[-_]?policy|user[-_]?agreement|legal[-_/]agreement|terms[-_/]privacy",
    re.I,
)
_RUNTIME_POLICY_RE = re.compile(r"privacy|policy|agreement|yinsi|xieyi|zhengce|隐私|政策", re.I)
_NOISE_DOMAINS = (
    "schemas.android.com", "www.w3.org", "w3.org", "www.apache.org", "apache.org",
    "creativecommons.org", "www.gnu.org", "gnu.org", "logback.qos.ch",
    "policies.google.com", "www.google.com", "developers.google.com", "support.google.com",
    "android.com", "developer.android.com", "mozilla.org", "www.mozilla.org",
    "opensource.org", "spdx.org", "example.com", "localhost", "127.0.0.1",
)
_NOISE_PATH_RE = re.compile(
    r"/auth/|adoptout|optout|policy_conf|batch/modify|feedback/privacy|"
    r"\.(?:png|jpg|jpeg|gif|svg|css|js|woff2?|ttf|ico|zip|apk|xml|json)(?:$|\?)|"
    r"github\.com/(?:google|android|kotlin|square|jetbrains|androidx)/",
    re.I,
)
MAX_POLICY_CANDIDATES = 10
POLICY_FETCH_BUDGET_S = 25
_SCAN_EXTS = (".dex", ".arsc", ".html", ".htm", ".txt", ".md", ".xml", ".js", ".json")
_PACKAGE_ALIASES = {
    "com.ss.android.ugc.aweme.mobile": "com.ss.android.ugc.aweme",
    "com.peopletech.peopleplus": "cn.people.news",
}
_POLICY_PRODUCT_MARKERS = {
    "com.tencent.mm": ("微信", "wechat", "weixin"),
    "com.baidu.baidumap": ("百度地图", "baidu maps"),
    "com.tencent.qqmusic": ("qq音乐", "qq music", "qqmusic"),
    "com.ss.android.article.news": ("今日头条", "toutiao"),
    "com.taobao.idlefish": ("闲鱼", "goofish"),
    "cn.people.news": ("人民网+", "人民网＋"),
}
_KUAISHOU_POLICY = (
    "https://privacy.kuaishou.com/is-law-privacy/api/open/privacy/info"
    "?productCode=kuaishou_app&fileType=8&languageCode=zh_cn&privacyVersion=2026-11-23"
)
_DEWU_POLICY = (
    "https://agreement.dewu.com/ee/api/ee-agreement/service/agreement/content"
    "?encrypt_no=11E8G4DAG1DDA&from=openapi"
)
_DIDI_POLICY = "https://img-hxy021.didistatic.com/static/baichuan_policy/op-json-fWJ01kDa8.json"
_QQ_MUSIC_POLICY = (
    "https://privacy.qq.com/document_ext_api/product-doc/detail?id=0b0dc16a0f004a35b77b7fd48a0b125b"
)

# 官方政策入口；与样本中发现的链接使用同一正文验收。
OFFICIAL_POLICY_URLS: dict[str, list[str]] = {
    "com.smile.gifmaker": [_KUAISHOU_POLICY],
    "com.xunmeng.pinduoduo": ["https://mobile.yangkeduo.com/private_policy.html"],
    "com.tencent.mm": ["https://oper.my-qcloud.com/cgi-bin/readtemplate?lang=zh_CN&s=privacy&t=weixin_agreement"],
    "com.ss.android.ugc.aweme": [
        "https://www.douyin.com/draft/douyin_agreement/douyin_agreement_privacy.html?id=6773901168964798477",
    ],
    "com.taobao.taobao": [
        "https://terms.alicdn.com/legal-agreement/terms/suit_bu1_taobao/suit_bu1_taobao201703241622_61002.html",
    ],
    "com.tmall.wireless": [
        "https://terms.alicdn.com/legal-agreement/terms/privacy_policy_text/20230203100818784/20230203100818784.html",
    ],
    "com.taobao.idlefish": [
        "https://terms.goofish.com/legal-agreement/terms/suit_bu1_taobao/suit_bu1_taobao202103021554_43790.html",
    ],
    "me.ele": [
        "https://terms.alicdn.com/legal-agreement/terms/suit_bu1_other/suit_bu1_other201903051859_43484.html",
        "https://app-resource.ele.me/prod/SanhDI9qq.html",
    ],
    "com.baidu.BaiduMap": ["https://map.baidu.com/zt/client/privacy/index.html"],
    "com.zhihu.android": ["https://www.zhihu.com/term/privacy"],
    "com.xingin.xhs": ["https://www.xiaohongshu.com/mobile/privacy"],
    "com.sina.weibo": ["https://weibo.com/signup/v5/privacy"],
    "com.sdu.didi.psnger": [_DIDI_POLICY],
    "com.tencent.qqmusic": [_QQ_MUSIC_POLICY],
    "com.netease.cloudmusic": ["https://y.music.163.com/g/yida/6a5be9e3502947a9b794fc01932a83a3"],
    "com.sankuai.meituan": ["https://rules-center.meituan.com/m/detail/guize/2?source=mtgw"],
    "ctrip.android.view": ["https://rulecenter.ctrip.com/statics/rule/74/latest.html"],
    "com.wuba": ["https://static.58.com/git/passport-mapp/privacypolicy.html"],
    "com.ss.android.article.news": [
        "https://lf26-cdn-tos.draftstatic.com/obj/ies-hotsoon-draft/toutiaoGIP/5fb89857-7777-40b8-8105-989b87cdfb8f.html",
    ],
    "com.dragon.read": ["https://reading.snssdk.com/wap/dr-privacy-v3.html"],
    "com.phoenix.read": [
        "https://web.qznovel.com/wap-hongguo/dr-privacy-v3-ad.html",
        "https://reading.snssdk.com/wap-hongguo/dr-privacy-v3.html",
    ],
    "com.MobileTicket": ["https://kyfw.12306.cn/otn/gonggao/PrivacyPolicy.html"],
    "com.xunlei.downloadprovider": ["https://i.xunlei.com/policy/privacy.html"],
    "com.shizhuang.duapp": [_DEWU_POLICY],
    "cn.people.news": ["https://app.people.cn/h5/static/privacy_policy.html"],
}

_SDK_PACKAGES = {
    "mobtech": ("com.mob",),
    "中国移动认证": ("com.cmic", "com.mobile.auth"),
    "友盟": ("com.umeng",),
    "极光": ("cn.jiguang", "cn.jpush", "com.jiguang"),
    "个推": ("com.igexin", "com.getui"),
    "穿山甲": ("com.bytedance.sdk.openadsdk", "com.pangle"),
}


def _is_valid_privacy_policy(
    text: str, title: str | None, url: str | None, package: str | None,
) -> tuple[bool, str | None]:
    text = text.strip()
    if len(text) < 400:
        return False, "正文不足 400 字"
    low = text.lower()
    if low.startswith("{") or "&pozionspace" in low:
        return False, "正文含模板占位内容"

    title = (title or "").strip().lower()
    lines = [line.strip() for line in low[:600].splitlines() if line.strip()]
    if len(lines) > 1 and lines[0] == title:
        lines = lines[1:]
    heading = lines[0].strip(" #\t")
    headings = [title]
    generic_title = title in ("隐私政策", "隐私权政策", "privacy policy")
    if len(heading) <= 80 and (generic_title or not re.search(r"隐私|个人信息|privacy", title)):
        headings.append(heading)
    for name in headings:
        if any(k in name for k in ("儿童隐私", "儿童个人信息")):
            return False, "儿童专项政策"
        if "隐私" not in name and any(k in name for k in (
            "用户协议", "服务协议", "使用协议", "法律声明", "service terms", "terms of service",
        )):
            return False, "用户或服务协议"
        if any(k in name for k in ("开源软件", "open source", "apache license")):
            return False, "开源软件声明"
        if (any(k in name for k in ("共享清单", "sdk目录", "sdk 目录"))
                and not any(k in name for k in ("隐私政策", "隐私保护指引"))):
            return False, "第三方共享清单"
        if any(k in name for k in ("政策摘要", "政策简明版", "权限申请与使用情况说明")):
            return False, "政策摘要或专项权限说明"

    pkg = _PACKAGE_ALIASES.get(package, package or "").lower()
    for brand, prefixes in _SDK_PACKAGES.items():
        sdk_title = any(name == brand or (brand in name and re.search(r"隐私|个人信息|privacy|sdk", name))
                        for name in headings)
        sdk_opening = re.match(
            rf'(?:欢迎使用|本政策适用于)?\s*[《“"]?{brand}.{{0,35}}(?:隐私|sdk|个人信息|privacy)', heading)
        if (sdk_title or sdk_opening) and not any(pkg == p or pkg.startswith(p + ".") for p in prefixes):
            return False, f"第三方 SDK 政策（{brand}）"

    names = " ".join(headings + [heading])
    if pkg == "com.tencent.mm" and "微信隐私保护指引" not in title and "微信隐私保护指引" not in low[:160]:
        return False, "非微信主隐私保护指引"
    if pkg == "com.baidu.baidumap" and "百度地图【语音助手】隐私政策" in low[:160]:
        return False, "百度地图语音助手专项政策"
    if pkg in ("com.dragon.read", "com.phoenix.read") and re.search(r'抖音[”"]?\s*(?:app\s*)?隐私', names):
        return False, "产品不匹配（抖音）"
    expected = {"com.taobao.idlefish": ("闲鱼", "goofish"),
                "me.ele": ("饿了么", "ele.me")}
    if (pkg in expected and re.search(r'淘宝(?:网|平台)[”"]?\s*隐私', names)
            and not any(k in low for k in expected[pkg])):
        return False, "产品不匹配（淘宝）"
    markers = _POLICY_PRODUCT_MARKERS.get(pkg)
    if markers and not any(marker in title or marker in low[:1600] for marker in markers):
        return False, f"正文开头未表明适用产品（{markers[0]}）"

    cn_hits = sum(k in text for k in ("隐私", "个人信息", "收集", "使用", "权限", "保护"))
    en_hits = set(re.findall(r"\b(privacy|personal|collect|information|data)(?:s|ed|ing|ion)?\b", low))
    if cn_hits < 2 and len(en_hits) < 2:
        return False, "缺少隐私政策词汇"
    return True, None


def _clean_url(raw: str) -> str:
    return raw.rstrip(").,;\"'\\]>}")


def is_policy_url(url: str) -> bool:
    return isinstance(url, str) and bool(_RUNTIME_POLICY_RE.search(url))


def _parse_http_url(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str):
        raise ValueError("URL 必须为字符串")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("仅支持有效的 HTTP(S) 链接")
    return parsed


def _score_candidate(url: str, pkg_tokens: set[str]) -> int:
    low = url.lower()
    if _NOISE_PATH_RE.search(low):
        return -100
    parsed = _parse_http_url(url)
    host = (parsed.hostname or "").lower()
    if "." not in host and ":" not in host:
        return -100
    if any(host == d or host.endswith("." + d) for d in _NOISE_DOMAINS):
        return -100
    path = parsed.path.lower()
    if host.startswith(("api.", "ads.", "ad.", "log.", "metrics.")):
        return -50
    if host.startswith(("cdn.", "static.")) and not any(
        k in path for k in ("privacy", "yinsi", "agreement", "policy")
    ):
        return -50

    score = 0
    if any(k in path for k in ("privacy-policy", "privacy_policy", "privacypolicy", "privacy.html", "privacy.md",
                               "politique-de-confidentialite", "datenschutz", "yinsi")):
        score += 40
    elif any(k in path for k in ("privacy", "confidentialit", "policy", "legal", "agreement")):
        score += 20
    if any(k in host for k in ("privacy", "legal", "terms")):
        score += 15
    if any(tok in host or tok in path for tok in pkg_tokens):
        score += 35
    if parsed.scheme == "https":
        score += 5
    # 排除过深或带一堆查询参数的接口链接
    if parsed.query and len(parsed.query) > 40:
        score -= 15
    return score


def discover_apk_policy_urls(apk: Path, package: str | None = None, *, limit: int = 5, gaps=None) -> list[str]:
    """扫描 APK 内 resources.arsc / DEX / 资源文本中的候选官方隐私政策 URL。"""
    if not apk.is_file():
        return []
    pkg_tokens = {
        part.lower()
        for part in re.split(r"[._-]+", package or "")
        if len(part) >= 3 and part.lower() not in ("com", "org", "net", "app", "android", "free", "lite", "mobile")
    }
    found: set[str] = set()
    try:
        with zipfile.ZipFile(apk) as zf:
            for info in zf.infolist():
                if info.file_size == 0 or info.file_size > 14 * 1024 * 1024:
                    continue
                if not info.filename.lower().endswith(_SCAN_EXTS):
                    continue
                try:
                    data = zf.read(info)
                except Exception:  # noqa: BLE001
                    continue
                if info.filename.lower().endswith(".json"):
                    try:
                        # 还原 JSON 字段中的转义斜杠和 Unicode，链接可以位于内嵌 HTML 中。
                        data = json.dumps(json.loads(data)).encode("ascii")
                    except (ValueError, RecursionError):
                        pass
                for m in _URL_RE.findall(data):
                    u = _clean_url(unescape(m.decode("ascii")))
                    if _PRIV_URL_RE.search(u) or is_policy_url(u):
                        found.add(u)
    except Exception:  # noqa: BLE001
        return []

    scored = []
    for url in sorted(found):
        try:
            score = _score_candidate(url, pkg_tokens)
        except ValueError as exc:
            if gaps is not None and len(gaps) < MAX_POLICY_CANDIDATES:
                gaps.append(f"跳过无效 APK 政策链接 {url[:200]}：{exc}")
            continue
        if score > 0:
            scored.append((score, url))
    scored.sort(key=lambda x: (-x[0], len(x[1]), x[1]))
    return [u for _, u in scored[:limit]]


def _run_lint(text: str, rules_db: Path | None, version: str) -> tuple[dict | None, dict | None]:
    if not text:
        return None, None
    lint_res = None
    disc_res = None
    try:
        if rules_db and rules_db.is_file():
            reqs = policy_lint.load_requirements(rules_db, version)
            if reqs:
                ratio = round(policy_extract.cjk_ratio(text), 4)
                lint_res = policy_lint.lint(text, reqs, cjk_ratio=ratio)
    except Exception:  # noqa: BLE001
        lint_res = None
    try:
        kws = policy_lint.load_keywords()
        disc_res = policy_lint.disclosure_scan(text, kws)
    except Exception:  # noqa: BLE001
        disc_res = None
    return lint_res, disc_res


def _extract_online_policy(raw: bytes, content_type: str, url: str, package: str | None) -> dict:
    """Only known publisher endpoints may unwrap structured policy documents."""
    def from_html(title: str, body: str) -> dict:
        return policy_extract.extract(
            f"<title>{title}</title>{body}".encode(), content_type="text/html; charset=utf-8", source=url)

    if "json" in content_type.lower():
        try:
            if (package, url) == ("com.smile.gifmaker", _KUAISHOU_POLICY):
                payload = json.loads(raw)
                item = payload["result"]
                if (payload["code"] == 0 and item["productName"] == "快手"
                        and item["agreementTypeName"] == "隐私政策"):
                    return from_html("快手隐私政策", item["text"])
            elif (package, url) == ("com.sdu.didi.psnger", _DIDI_POLICY):
                payload = json.loads(raw)
                if payload["title"] == "滴滴出行":
                    body = "\n".join(layer["props"]["richTextVal"] for layer in payload["scenes"]["layers"]
                                     if isinstance(layer.get("props", {}).get("richTextVal"), str))
                    return from_html("滴滴出行个人信息处理规则", body)
            elif (package, url) == ("com.tencent.qqmusic", _QQ_MUSIC_POLICY):
                payload = json.loads(raw)
                doc = payload["data"]
                if payload["code"] == 0 and doc["name"].strip() == "QQ音乐隐私保护指引":
                    return from_html("QQ音乐隐私保护指引",
                                     "\n".join(section["content"] for section in doc["sections"]))
            elif (package, url) == ("com.shizhuang.duapp", _DEWU_POLICY):
                payload = json.loads(raw)
                doc = json.loads(payload["data"]["content"])

                def render(node: dict) -> str:
                    kind = node.get("type")
                    if kind == "text":
                        return node["text"]
                    if kind == "hardBreak":
                        return "\n"
                    body = "".join(render(child) for child in node.get("content", ()))
                    return body + ("\n" if kind in ("paragraph", "heading", "tableRow", "tableCell") else "")

                if payload["code"] == 200 and doc["type"] == "doc":
                    body = render(doc).strip()
                    if body.split("\n", 1)[0].strip() == "隐私权政策" and "得物" in body[:1600]:
                        ex = policy_extract.extract(
                            body.encode(), content_type="text/plain; charset=utf-8", source=url)
                        return {**ex, "title": "隐私权政策"}
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            pass
    return policy_extract.extract(raw, content_type=content_type, source=url)


def resolve_policy(
    apk: Path,
    package: str | None,
    ui_notices: list[str] | None = None,
    *,
    rules_db: Path | None = None,
    version: str = "36",
    fetch_online: bool = True,
    extra_urls: list[str] | None = None,
) -> dict:
    """按来源优先级验收政策正文，最后回退到首启弹窗。"""
    ui_text = "\n\n".join(dict.fromkeys(n.strip() for n in (ui_notices or []) if n and n.strip()))
    best: dict | None = None
    discovered_urls: list[str] = []
    gaps: list[str] = []

    try:
        assets = policy_fetch.extract_from_apk(apk, limit=20)
    except (OSError, zipfile.BadZipFile) as exc:
        gaps.append(f"APK 政策资产读取失败：{exc}")
        assets = []
    for asset in assets:
        ex = asset["extract"]
        valid, reason = _is_valid_privacy_policy(ex["text"], ex.get("title"), None, package)
        if not valid:
            if ex["status"] in ("decode_failed", "non_policy_json"):
                reason = ex.get("decode_error") or ex["status"]
            gaps.append(f"跳过 APK 政策资产 {asset['entry']}：{reason}")
            continue
        best = {
            "title": ex.get("title") or f"{package or apk.stem} 内置隐私政策",
            "source_kind": "apk_asset",
            "source": asset["entry"],
            "url": None,
            "text": ex["text"],
            "cjk_ratio": ex.get("cjk_ratio", 0.0),
        }
        break

    if best is None:
        runtime_urls = {}
        for url in extra_urls or ():
            try:
                _parse_http_url(url)
            except ValueError as exc:
                if len(gaps) < MAX_POLICY_CANDIDATES:
                    gaps.append(f"跳过无效运行时政策链接 {str(url)[:200]}：{exc}")
            else:
                runtime_urls[url] = None
                if len(runtime_urls) == MAX_POLICY_CANDIDATES:
                    break
        groups = [(kind, urls) for kind, urls in (
            ("runtime_url", runtime_urls),
            ("apk_url", discover_apk_policy_urls(apk, package, limit=5, gaps=gaps)),
            ("official_url", OFFICIAL_POLICY_URLS.get(_PACKAGE_ALIASES.get(package, package or ""), [])),
        ) if urls]
        discovered_urls = list(dict.fromkeys(url for _, urls in groups for url in urls))
        if fetch_online:
            deadline = time.monotonic() + POLICY_FETCH_BUDGET_S
            attempted = set()
            for index, (kind, urls) in enumerate(groups):
                stage_deadline = deadline - 6 * (len(groups) - index - 1)
                for url in urls:
                    if url in attempted:
                        continue
                    remaining = stage_deadline - time.monotonic()
                    if remaining <= 0:
                        gaps.append(f"政策抓取达到时限，跳过 {kind} 剩余链接")
                        break
                    attempted.add(url)
                    res = policy_fetch.fetch_url(url, timeout=min(12, remaining))
                    if not res.get("ok") or (res.get("status") or 0) >= 400:
                        gaps.append(f"政策抓取失败 {url[:200]}：{res.get('error') or res.get('status')}")
                        continue
                    final_url = res.get("final_url") or url
                    ex = _extract_online_policy(res["bytes"], res.get("content_type", ""), final_url, package)
                    valid, reason = _is_valid_privacy_policy(ex["text"], ex.get("title"), final_url, package)
                    if res.get("truncated"):
                        valid, reason = False, "响应超过大小上限，正文已截断"
                    if not valid:
                        if ex["status"] in ("decode_failed", "non_policy_json"):
                            reason = ex.get("decode_error") or ex["status"]
                        gaps.append(f"跳过政策链接 {url[:200]}：{reason}")
                        continue
                    best = {
                        "title": ex.get("title") or f"{package or apk.stem} 官方隐私政策",
                        "source_kind": kind,
                        "source": final_url,
                        "url": final_url,
                        "text": ex["text"],
                        "cjk_ratio": ex.get("cjk_ratio", 0.0),
                    }
                    break
                if best:
                    break

    if best is None and ui_text:
        best = {
            "title": f"{package or apk.stem} 首启隐私提示",
            "source_kind": "UIAutomator",
            "source": "首启弹窗 UIAutomator 提取",
            "url": None,
            "text": ui_text,
            "cjk_ratio": round(policy_extract.cjk_ratio(ui_text), 4),
        }

    if best is None:
        return {
            "available": False,
            "title": None,
            "source_kind": None,
            "url": discovered_urls[0] if discovered_urls else None,
            "discovered_urls": discovered_urls,
            "gaps": gaps,
            "text": None,
            "first_launch_notice": None,
        }

    text = best["text"]
    lint_res, disc_res = _run_lint(text, rules_db, version)
    out = {
        "available": True,
        "title": best["title"],
        "source_kind": best["source_kind"],
        "source": best["source"],
        "url": best["url"],
        "chars": len(text),
        "cjk_ratio": best["cjk_ratio"],
        "discovered_urls": discovered_urls,
        "gaps": gaps,
        "text": text,
        "first_launch_notice": ui_text if ui_text and best["source_kind"] != "UIAutomator" else None,
    }
    if lint_res:
        out["lint"] = lint_res
    if disc_res:
        out["disclosure"] = disc_res
    return out
