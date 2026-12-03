"""多源隐私政策自动发现、抓取、正文抽取与确定性条款检查（APK 内置 → 内嵌官方 URL → 首启弹窗）。"""
from __future__ import annotations

import re
import time
import urllib.parse
import zipfile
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
    if any(k in path for k in ("privacy-policy", "privacy_policy", "privacy.html", "privacy.md",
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
                for m in _URL_RE.findall(data):
                    u = _clean_url(m.decode("ascii", "ignore"))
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
    """按 3 级优先级自动获取隐私政策正文并运行确定性条款检查。"""
    ui_text = "\n\n".join(dict.fromkeys(n.strip() for n in (ui_notices or []) if n and n.strip()))
    best: dict | None = None
    discovered_urls: list[str] = []
    gaps: list[str] = []

    # 1. APK 内置隐私政策文件（离线、最可靠）
    try:
        assets = policy_fetch.extract_from_apk(apk, limit=2)
    except Exception:  # noqa: BLE001
        assets = []
    if assets:
        top = assets[0]
        ex = top["extract"]
        best = {
            "title": ex.get("title") or f"{package or apk.stem} 内置隐私政策",
            "source_kind": "apk_asset",
            "source": top["entry"],
            "url": None,
            "text": ex["text"],
            "cjk_ratio": ex.get("cjk_ratio", 0.0),
        }

    # 2. 优先抓取运行时看到的政策链接，再试 APK 内嵌链接。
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
        discovered_urls = list(dict.fromkeys([
            *runtime_urls, *discover_apk_policy_urls(apk, package, limit=5, gaps=gaps)
        ]))[:MAX_POLICY_CANDIDATES]
        if fetch_online and discovered_urls:
            deadline = time.monotonic() + POLICY_FETCH_BUDGET_S
            for url in discovered_urls:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    gaps.append("政策抓取达到总时限，已跳过剩余候选")
                    break
                res = policy_fetch.fetch_url(url, timeout=min(12, remaining))
                if not res.get("ok") or (res.get("status") or 0) >= 400:
                    gaps.append(f"政策抓取失败 {url[:200]}：{res.get('error') or res.get('status')}")
                    continue
                ex = policy_extract.extract(
                    res["bytes"],
                    content_type=res.get("content_type", ""),
                    source=res.get("final_url") or url,
                )
                if ex.get("chars", 0) >= policy_extract.MIN_USEFUL_CHARS:
                    best = {
                        "title": ex.get("title") or f"{package or apk.stem} 官方隐私政策",
                        "source_kind": "runtime_url" if url in runtime_urls else "apk_url",
                        "source": res.get("final_url") or url,
                        "url": res.get("final_url") or url,
                        "text": ex["text"],
                        "cjk_ratio": ex.get("cjk_ratio", 0.0),
                    }
                    break

    # 3. 动态首启弹窗文本（UIAutomator 实采）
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
