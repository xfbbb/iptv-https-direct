#!/usr/bin/env python3
"""自动采集 GitHub 公开国内 IPTV 源并筛选浏览器 / car-cinema 可纯直连的 HTTPS + CORS 直播源。

校验流程：
1. URL 规范校验（公网 HTTPS、无私网地址、无非法字符与自定义请求头参数，兼容 car-cinema）
2. 黑名单过滤（跳过已知无 CORS / 加密 / 灰屏 / 错标 / 录像循环源）
3. 双端 CORS + 直播校验（清单、变体清单、首个分片均返回 HTTPS 200 且带 ACAO，无 ENDLIST / EXT-X-KEY）
4. ffprobe + ffmpeg 真实画面校验（确认有 H.264/HEVC 视频轨且画面标准差大于阈值，自动拦截灰屏/黑屏加扰流）
5. 按频道合并多线路并按质量与稳定性排序，写出 output/live.m3u、output/live.txt、output/stats.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import ipaddress
import json
import math
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
OUTPUT_DIR = ROOT / "output"

TEST_ORIGIN = "https://cinema.example.com"
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
HEADER_PARAM_RE = re.compile(
    r"^(?:http-)?(?:user-agent|refer+er|cookie|authorization|headers?|proxy|username|password)$",
    re.I,
)
BAD_URL_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f\\|#]|%(?:0a|0d|7c)", re.I)
SIGNED_PARAM_RE = re.compile(r"(?:auth_key|wssecret|wstime|txsecret|txtime|user_session_id|expires=|signature=)", re.I)

CCTV_NAMES = {
    "CCTV1": ("CCTV-1 综合", "CCTV1"),
    "CCTV2": ("CCTV-2 财经", "CCTV2"),
    "CCTV3": ("CCTV-3 综艺", "CCTV3"),
    "CCTV4": ("CCTV-4 中文国际", "CCTV4"),
    "CCTV4K": ("CCTV-4K 超高清", "CCTV4K"),
    "CCTV5": ("CCTV-5 体育", "CCTV5"),
    "CCTV5+": ("CCTV-5+ 体育赛事", "CCTV5+"),
    "CCTV6": ("CCTV-6 电影", "CCTV6"),
    "CCTV7": ("CCTV-7 国防军事", "CCTV7"),
    "CCTV8": ("CCTV-8 电视剧", "CCTV8"),
    "CCTV8K": ("CCTV-8K 超高清", "CCTV8K"),
    "CCTV9": ("CCTV-9 纪录", "CCTV9"),
    "CCTV10": ("CCTV-10 科教", "CCTV10"),
    "CCTV11": ("CCTV-11 戏曲", "CCTV11"),
    "CCTV12": ("CCTV-12 社会与法", "CCTV12"),
    "CCTV13": ("CCTV-13 新闻", "CCTV13"),
    "CCTV14": ("CCTV-14 少儿", "CCTV14"),
    "CCTV15": ("CCTV-15 音乐", "CCTV15"),
    "CCTV16": ("CCTV-16 奥林匹克", "CCTV16"),
    "CCTV17": ("CCTV-17 农业农村", "CCTV17"),
}

ENG_SAT_MAP = {
    "HUNANTV": "湖南卫视",
    "ZHEJIANGTV": "浙江卫视",
    "JIANGSUTV": "江苏卫视",
    "DRAGONTV": "东方卫视",
    "BEIJINGTV": "北京卫视",
    "GUANGDONGTV": "广东卫视",
    "SHENZHENTV": "深圳卫视",
    "SHANDONG": "山东卫视",
    "ANHUITV": "安徽卫视",
    "HUBEITV": "湖北卫视",
    "SICHUANTV": "四川卫视",
    "HEILONGJIANGTV": "黑龙江卫视",
    "LIAONINGTV": "辽宁卫视",
    "TIANJINTV": "天津卫视",
    "CHONGQINGTV": "重庆卫视",
    "JIANGXITV": "江西卫视",
    "HEBEITV": "河北卫视",
    "HENANTV": "河南卫视",
    "YUNNANTV": "云南卫视",
    "GUIZHOUTV": "贵州卫视",
    "GUANGXITV": "广西卫视",
    "HAINANTV": "海南卫视",
    "SOUTHEASTTV": "东南卫视",
    "SHAANXITV": "陕西卫视",
    "SHANXITV": "山西卫视",
    "GANSUTV": "甘肃卫视",
    "QINGHAITV": "青海卫视",
    "NINGXIATV": "宁夏卫视",
    "XINJIANGTV": "新疆卫视",
    "TIBETTV": "西藏卫视",
    "JILINTV": "吉林卫视",
    "INNERMONGOLIATV": "内蒙古卫视",
}

GROUP_ORDER = {"央视频道": 0, "卫视频道": 1, "地方精选": 2}
MAX_LINES_PER_CHANNEL = 3


def build_ssl_context() -> ssl.SSLContext:
    # 优先使用 certifi（兼容 macOS），否则回退到系统 CA（Ubuntu GitHub Actions）
    try:
        import certifi  # type: ignore

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


SSL_CTX = build_ssl_context()


def load_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def is_public_host(hostname: str) -> bool:
    host = hostname.strip().rstrip(".").lower()
    if not host:
        return False
    # 尝试解析 IP 字面量（IPv4/IPv6），仅放行全球公网单播地址
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_global and not ip.is_multicast
    except ValueError:
        pass
    if "." not in host or len(host) > 253:
        return False
    if re.search(r"\.(?:localhost|local|localdomain|internal|intranet|lan|home|corp|arpa|onion)$", host):
        return False
    return all(re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", part) for part in host.split("."))


def normalize_url(value: str) -> str:
    raw = (value or "").strip()
    if "$" in raw:
        raw = raw.split("$", 1)[0].strip()
    if raw.endswith("?"):
        raw = raw[:-1]
    if not raw or len(raw) > 4096 or BAD_URL_CHARS_RE.search(raw):
        return ""
    try:
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
            return ""
        if not parsed.hostname or not is_public_host(parsed.hostname):
            return ""
        for key, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if HEADER_PARAM_RE.match(key):
                return ""
        if ".m3u8" not in raw.lower():
            return ""
        return raw
    except Exception:
        return ""


def is_blacklisted(url: str, patterns: list[str]) -> bool:
    low = url.lower()
    return any(p.lower() in low for p in patterns)


def classify_channel(raw_name: str, raw_group: str = "", raw_tvg_id: str = "") -> tuple[str, str, str] | None:
    name = re.sub(r"\s+", " ", (raw_name or "")).strip()
    if not name:
        return None
    up = name.upper()
    compact = re.sub(r"[\s\-_\[\]()（）•·]+", "", up)

    if re.search(r"CCTV[-_\s]?16.*4K", up):
        return ("央视频道", "CCTV-16 4K", "CCTV16-4K")
    if re.search(r"CCTV[-_\s]?4K", up):
        return ("央视频道", "CCTV-4K 超高清", "CCTV4K")
    if re.search(r"CCTV[-_\s]?8K", up):
        return ("央视频道", "CCTV-8K 超高清", "CCTV8K")
    if re.search(r"CCTV[-_\s]?5\+", up) or "CCTV5PLUS" in compact:
        return ("央视频道", "CCTV-5+ 体育赛事", "CCTV5+")

    m = re.search(r"CCTV[-_\s]?(\d{1,2})(?!\d)", up)
    if m:
        key = f"CCTV{m.group(1)}"
        if key in CCTV_NAMES:
            display, tvg = CCTV_NAMES[key]
            return ("央视频道", display, tvg)
        return None

    if "CGTN" in up:
        if "DOC" in up or "纪录" in name:
            return ("央视频道", "CGTN 纪录", "CGTN纪录")
        if "ESP" in up or "SPAN" in up or "西语" in name or "西班牙" in name:
            return ("央视频道", "CGTN 西语", "CGTN西语")
        if "FRA" in up or "FRE" in up or "法语" in name:
            return ("央视频道", "CGTN 法语", "CGTN法语")
        if "ARA" in up or "阿语" in name or "阿拉伯" in name:
            return ("央视频道", "CGTN 阿语", "CGTN阿语")
        if "RUS" in up or "俄语" in name:
            return ("央视频道", "CGTN 俄语", "CGTN俄语")
        if "BIZ" in up or "GLOBAL" in up:
            return ("央视频道", "CGTN Global Biz", "CGTN Biz")
        return ("央视频道", "CGTN 英语", "CGTN")

    is_4k = bool(re.search(r"(?<![A-Z0-9])4K(?![A-Z0-9])|2160P|UHD", up))
    if "卫视" in name or "WEISHI" in compact:
        if any(bad in name for bad in ("广播", "电台", "金鹰卡通")):
            return None
        cleaned = re.sub(
            r"[\s\-_\[\]()（）]*(HD|FHD|UHD|4K|1080P|720P|高清|超清|标清|备用|主线|专线|电信|联通|移动|\d+M|\d+P)+.*$",
            "",
            name,
            flags=re.I,
        ).strip()
        wm = re.search(r"([\u4e00-\u9fa5]{2,4}卫视)", cleaned)
        if not wm:
            return None
        wname = wm.group(1)
        for prefix in (
            "黑龙江", "内蒙古", "大湾区", "东方", "东南", "海峡", "康巴", "安多", "农林", "兵团",
            "三沙", "延边", "北京", "湖南", "浙江", "江苏", "广东", "深圳", "山东", "安徽", "湖北",
            "四川", "辽宁", "天津", "重庆", "江西", "河北", "河南", "陕西", "山西", "云南", "贵州",
            "广西", "海南", "甘肃", "宁夏", "青海", "吉林", "西藏", "新疆", "厦门", "人间",
        ):
            if prefix in wname:
                wname = f"{prefix}卫视"
                break
        if "教育" in name and "山东" in name:
            wname = "山东教育卫视"
        if is_4k:
            return ("卫视频道", f"{wname} 4K", f"{wname}4K")
        return ("卫视频道", wname, wname)

    for key, wname in ENG_SAT_MAP.items():
        if key in compact:
            return ("卫视频道", f"{wname} 4K" if is_4k else wname, f"{wname}4K" if is_4k else wname)

    return None


def parse_playlist_text(text: str, *, is_seed: bool, allow_upgrade: bool, blacklist: list[str]) -> list[dict]:
    items: list[dict] = []
    lines = text.splitlines()
    is_m3u = any(l.strip().startswith("#EXTINF") for l in lines[:30]) or "#EXTM3U" in text[:200]

    def push(name: str, group: str, tvg_id: str, url: str) -> None:
        raw_url = url.strip()
        if not raw_url or ".m3u8" not in raw_url.lower():
            return
        # 处理部分 TXT/M3U 中用 # 拼接多条地址的情况
        if "#" in raw_url:
            parts = re.split(r"#+(?=\s*https?://)", raw_url, flags=re.I)
            raw_url = parts[0].rstrip("#").strip()

        upgraded = False
        if raw_url.lower().startswith("http://"):
            if not allow_upgrade:
                return
            host = (urllib.parse.urlparse(raw_url).hostname or "").strip()
            try:
                ipaddress.ip_address(host.strip("[]"))
                return  # 纯 IP 字面量通常无有效 TLS 证书，跳过升级
            except ValueError:
                pass
            raw_url = "https://" + raw_url[7:]
            upgraded = True

        clean_url = normalize_url(raw_url)
        if not clean_url or is_blacklisted(clean_url, blacklist):
            return

        if is_seed:
            out_group = group if group in GROUP_ORDER else "地方精选"
            out_name = name.strip()
            out_tvg = tvg_id.strip() or out_name
        else:
            classified = classify_channel(name, group, tvg_id)
            if not classified:
                return
            out_group, out_name, out_tvg = classified

        items.append(
            {
                "group": out_group,
                "name": out_name,
                "tvg_id": out_tvg,
                "url": clean_url,
                "is_seed": is_seed,
                "upgraded": upgraded,
            }
        )

    if is_m3u:
        cur_name = ""
        cur_group = ""
        cur_tvg = ""
        for raw in lines:
            s = raw.strip()
            if not s:
                continue
            if s.startswith("#EXTINF"):
                gm = re.search(r'group-title="([^"]*)"', s)
                cur_group = gm.group(1).strip() if gm else ""
                im = re.search(r'tvg-id="([^"]*)"', s)
                cur_tvg = im.group(1).strip() if im else ""
                cur_name = s.split(",")[-1].strip() if "," in s else ""
            elif s.lower().startswith(("http://", "https://")):
                push(cur_name, cur_group, cur_tvg, s)
                cur_name = cur_group = cur_tvg = ""
    else:
        cur_group = ""
        for raw in lines:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if "#genre#" in s.lower():
                cur_group = s.split(",", 1)[0].strip()
                continue
            if "," in s:
                name, url = s.split(",", 1)
                push(name.strip(), cur_group, "", url.strip())
    return items


def fetch_source(url: str, timeout: int) -> tuple[str, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        return resp.read(8 * 1024 * 1024).decode("utf-8", errors="ignore"), ""


def cors_allowed(value: str | None) -> bool:
    if not value:
        return False
    v = value.strip()
    return v == "*" or v.lower() == TEST_ORIGIN.lower()


def verify_hls_cors(entry: dict, timeout: int) -> dict:
    url = entry["url"]
    headers = {"User-Agent": USER_AGENT, "Origin": TEST_ORIGIN, "Accept": "*/*"}
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            final_url = resp.geturl()
            if resp.getcode() != 200 or not final_url.startswith("https://"):
                return {**entry, "ok": False, "reason": "bad_status_or_non_https"}
            if not cors_allowed(resp.headers.get("Access-Control-Allow-Origin")):
                return {**entry, "ok": False, "reason": "no_cors_m3u8"}
            body = resp.read(65536).decode("utf-8", errors="ignore")
    except Exception as exc:
        return {**entry, "ok": False, "reason": f"req_{type(exc).__name__}"}

    if "#EXTM3U" not in body and "#EXT-X-" not in body:
        return {**entry, "ok": False, "reason": "not_m3u8"}
    if "#EXT-X-ENDLIST" in body:
        return {**entry, "ok": False, "reason": "vod_endlist"}
    if "#EXT-X-KEY" in body:
        return {**entry, "ok": False, "reason": "encrypted"}

    media_url = final_url
    media_body = body
    if "#EXT-X-STREAM-INF" in body:
        lines = [l.strip() for l in body.splitlines() if l.strip()]
        best_bw, best_var = -1, None
        for i, line in enumerate(lines):
            if line.startswith("#EXT-X-STREAM-INF") and i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                bm = re.search(r"BANDWIDTH=(\d+)", line)
                bw = int(bm.group(1)) if bm else 0
                cand = urllib.parse.urljoin(final_url, lines[i + 1])
                if cand.startswith("https://") and bw >= best_bw:
                    best_bw, best_var = bw, cand
        if not best_var:
            return {**entry, "ok": False, "reason": "no_https_variant"}
        try:
            req = urllib.request.Request(best_var, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
                media_url = resp.geturl()
                if resp.getcode() != 200 or not media_url.startswith("https://"):
                    return {**entry, "ok": False, "reason": "bad_variant"}
                if not cors_allowed(resp.headers.get("Access-Control-Allow-Origin")):
                    return {**entry, "ok": False, "reason": "no_cors_variant"}
                media_body = resp.read(65536).decode("utf-8", errors="ignore")
        except Exception as exc:
            return {**entry, "ok": False, "reason": f"var_{type(exc).__name__}"}
        if "#EXT-X-ENDLIST" in media_body or "#EXT-X-KEY" in media_body:
            return {**entry, "ok": False, "reason": "variant_vod_or_enc"}

    seg_url = None
    for line in media_body.splitlines():
        ls = line.strip()
        if ls and not ls.startswith("#"):
            seg_url = urllib.parse.urljoin(media_url, ls)
            break
    if not seg_url or not seg_url.startswith("https://"):
        return {**entry, "ok": False, "reason": "no_https_segment"}

    try:
        # 与 car-cinema 的 reachable() 保持一致：不带 Range 发简单 GET
        req = urllib.request.Request(seg_url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            if resp.getcode() != 200 or not resp.geturl().startswith("https://"):
                return {**entry, "ok": False, "reason": "bad_segment"}
            if not cors_allowed(resp.headers.get("Access-Control-Allow-Origin")):
                return {**entry, "ok": False, "reason": "no_cors_segment"}
            chunk = resp.read(4096)
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if len(chunk) < 1024 or "text/html" in ctype or chunk[:5].lower() in (b"<html", b"<!doc"):
                return {**entry, "ok": False, "reason": "bad_segment_body"}
    except Exception as exc:
        return {**entry, "ok": False, "reason": f"seg_{type(exc).__name__}"}

    latency_ms = int((time.time() - t0) * 1000)
    return {**entry, "ok": True, "latency_ms": latency_ms}


def frame_stddev(raw_bytes: bytes) -> float:
    if not raw_bytes:
        return 0.0
    n = len(raw_bytes)
    mean = sum(raw_bytes) / n
    var = sum((b - mean) ** 2 for b in raw_bytes) / n
    return math.sqrt(var)


def verify_video_and_frame(
    entry: dict, *, skip_frame: bool, has_ffprobe: bool, has_ffmpeg: bool, min_height: int
) -> dict:
    url = entry["url"]
    if not has_ffprobe:
        return {**entry, "video_ok": True, "width": 0, "height": 0, "vcodec": "unknown", "acodec": "unknown"}

    cmd = [
        "ffprobe",
        "-v", "error",
        "-rw_timeout", "7000000",
        "-user_agent", USER_AGENT,
        "-print_format", "json",
        "-show_streams",
        "-probesize", "500000",
        "-analyzeduration", "4000000",
        url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
        if proc.returncode != 0:
            return {**entry, "video_ok": False, "reason": "ffprobe_fail"}
        streams = json.loads(proc.stdout).get("streams", [])
        video = next((s for s in streams if s.get("codec_type") == "video"), None)
        audio = next((s for s in streams if s.get("codec_type") == "audio"), None)
        if not video:
            return {**entry, "video_ok": False, "reason": "audio_only"}
        width = int(video.get("width") or 0)
        height = int(video.get("height") or 0)
        vcodec = (video.get("codec_name") or "").lower()
        acodec = (audio.get("codec_name") or "").lower() if audio else ""
        if width < 320 or height < 180:
            return {**entry, "video_ok": False, "reason": "tiny_video"}
        if min_height > 0 and height < min_height:
            return {**entry, "video_ok": False, "reason": f"low_res_lt_{min_height}p"}
        if vcodec not in ("h264", "hevc"):
            return {**entry, "video_ok": False, "reason": f"codec_{vcodec}"}
    except Exception:
        return {**entry, "video_ok": False, "reason": "ffprobe_timeout"}

    if not skip_frame and has_ffmpeg:
        # 跳过前 2 秒解码一帧 64x36 灰度图，标准差过低视作纯灰/纯黑/加扰流
        fcmd = [
            "ffmpeg", "-v", "error", "-rw_timeout", "7000000",
            "-user_agent", USER_AGENT,
            "-i", url,
            "-ss", "2",
            "-frames:v", "1",
            "-vf", "scale=64:36,format=gray",
            "-f", "rawvideo",
            "pipe:1",
        ]
        try:
            fp = subprocess.run(fcmd, capture_output=True, timeout=15)
            std = frame_stddev(fp.stdout)
            if fp.returncode != 0 or len(fp.stdout) < 1024:
                return {**entry, "video_ok": False, "reason": "frame_decode_fail"}
            if std < 6.0:
                return {**entry, "video_ok": False, "reason": f"blank_or_gray_std_{std:.1f}"}
        except Exception:
            return {**entry, "video_ok": False, "reason": "frame_timeout"}

    return {**entry, "video_ok": True, "width": width, "height": height, "vcodec": vcodec, "acodec": acodec}


def normalize_resolution_label(item: dict) -> dict:
    # 仅按真实分辨率规范非种子卫视频道的 4K 后缀，避免上游命名不一致导致频道拆分或来回抖动
    height = int(item.get("height") or 0)
    if item.get("is_seed") or item.get("group") != "卫视频道" or height <= 0:
        return item
    base_name = re.sub(r"\s*4K$", "", item["name"], flags=re.I)
    base_tvg = re.sub(r"4K$", "", item["tvg_id"], flags=re.I)
    if height >= 2000:
        return {**item, "name": f"{base_name} 4K", "tvg_id": f"{base_tvg}4K"}
    return {**item, "name": base_name, "tvg_id": base_tvg}


def sort_key(item: dict) -> tuple:
    signed = 1 if SIGNED_PARAM_RE.search(item["url"]) else 0
    is_not_seed = 0 if item["is_seed"] else 1
    # 同频道内优先：无过期签名 > 种子已核验 > 分辨率更高 > 延迟更低 > URL 稳定兜底
    return (signed, is_not_seed, -int(item.get("height", 0)), int(item.get("latency_ms", 9999)), item["url"])


def write_outputs(verified: list[dict], stats: dict) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for item in verified:
        norm = normalize_resolution_label(item)
        grouped[(norm["group"], norm["tvg_id"])].append(norm)

    # 排序：分组顺序 -> 央视按频道号 -> 其他按名称
    def ch_order(key: tuple[str, str]) -> tuple:
        grp, tvg = key
        m = re.match(r"CCTV(\d+)(\+)?", tvg)
        if grp == "央视频道" and m:
            return (0, int(m.group(1)), 1 if m.group(2) else 0, tvg, "")
        if grp == "央视频道":
            return (0, 99, 0, tvg, "")
        rows = grouped[key]
        sample_name = next((r["name"] for r in rows if r["is_seed"]), min(r["name"] for r in rows))
        return (GROUP_ORDER.get(grp, 9), 0, 0, sample_name, tvg)

    m3u_lines = ["#EXTM3U"]
    txt_by_group: dict[str, list[str]] = defaultdict(list)
    channel_count = 0
    line_count = 0

    for key in sorted(grouped.keys(), key=ch_order):
        rows = sorted(grouped[key], key=sort_key)[:MAX_LINES_PER_CHANNEL]
        grp, tvg = key
        display_name = next((r["name"] for r in rows if r["is_seed"]), rows[0]["name"])
        channel_count += 1
        for r in rows:
            m3u_lines.append(f'#EXTINF:-1 tvg-id="{tvg}" tvg-name="{tvg}" group-title="{grp}",{display_name}')
            m3u_lines.append(r["url"])
            txt_by_group[grp].append(f"{display_name},{r['url']}")
            line_count += 1

    txt_lines: list[str] = []
    for grp in sorted(txt_by_group.keys(), key=lambda g: GROUP_ORDER.get(g, 9)):
        txt_lines.append(f"{grp},#genre#")
        txt_lines.extend(txt_by_group[grp])
        txt_lines.append("")

    (OUTPUT_DIR / "live.m3u").write_text("\n".join(m3u_lines) + "\n", encoding="utf-8")
    (OUTPUT_DIR / "live.txt").write_text("\n".join(txt_lines).strip() + "\n", encoding="utf-8")

    stats["channels"] = channel_count
    stats["lines"] = line_count
    stats["by_group"] = {g: len(v) for g, v in txt_by_group.items()}
    (OUTPUT_DIR / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="采集并校验全 HTTPS + CORS 可直连的国内电视直播源")
    parser.add_argument("--timeout", type=int, default=5, help="单条请求超时秒数")
    parser.add_argument("--workers", type=int, default=24, help="并发 HTTP/CORS 检测线程数")
    parser.add_argument("--probe-workers", type=int, default=6, help="并发 ffprobe/ffmpeg 线程数")
    parser.add_argument("--max-candidates", type=int, default=0, help="最多测试候选数（0 表示不限）")
    parser.add_argument("--no-upgrade", action="store_true", help="不对 http:// 源尝试升级 https://")
    parser.add_argument("--min-height", type=int, default=720, help="最低视频高度（默认 720，即仅保留 720P 及以上）")
    parser.add_argument("--skip-frame-check", action="store_true", help="跳过 ffmpeg 画面灰度/黑屏校验")
    parser.add_argument("--seed-only", action="store_true", help="仅复检 config/seed.m3u（快速验证）")
    args = parser.parse_args()

    blacklist = load_lines(CONFIG_DIR / "blacklist.txt")
    seed_path = CONFIG_DIR / "seed.m3u"
    candidates: list[dict] = []
    if seed_path.exists():
        seed_items = parse_playlist_text(
            seed_path.read_text(encoding="utf-8"),
            is_seed=True,
            allow_upgrade=False,
            blacklist=blacklist,
        )
        print(f"[种子源] 载入 {len(seed_items)} 条")
        candidates.extend(seed_items)

    fetched_sources = 0
    failed_sources = 0
    if not args.seed_only:
        sources = load_lines(CONFIG_DIR / "sources.txt")
        parsed_by_idx: dict[int, list[dict]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {ex.submit(fetch_source, u, max(args.timeout, 10)): (idx, u) for idx, u in enumerate(sources)}
            for fut in concurrent.futures.as_completed(futs):
                idx, src = futs[fut]
                try:
                    text, _ = fut.result()
                    parsed = parse_playlist_text(
                        text,
                        is_seed=False,
                        allow_upgrade=not args.no_upgrade,
                        blacklist=blacklist,
                    )
                    parsed_by_idx[idx] = parsed
                    fetched_sources += 1
                    print(f"[抓取成功] {len(parsed):4d} 条候选 | {src}")
                except Exception as exc:
                    failed_sources += 1
                    print(f"[抓取失败] {exc} | {src}")
        # 严格按 config/sources.txt 顺序合并，避免并发完成顺序导致去重结果随机漂移
        for idx in range(len(sources)):
            candidates.extend(parsed_by_idx.get(idx, ()))

    # 按 URL 去重，保留 seed 标记
    dedup: dict[str, dict] = {}
    for item in candidates:
        existing = dedup.get(item["url"])
        if not existing or (item["is_seed"] and not existing["is_seed"]):
            dedup[item["url"]] = item
    unique = list(dedup.values())
    if args.max_candidates > 0:
        unique = unique[: args.max_candidates]
    print(f"\n[待测候选] 去重后 {len(unique)} 条（种子优先）")

    # 1. 双端 CORS + 非加密直播流校验
    cors_ok: list[dict] = []
    fail_reasons: dict[str, int] = defaultdict(int)
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(verify_hls_cors, item, args.timeout) for item in unique]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            done += 1
            if res["ok"]:
                cors_ok.append(res)
            else:
                fail_reasons[res["reason"]] += 1
            if done % 100 == 0 or done == len(unique):
                print(f"[CORS 进度] {done}/{len(unique)} | 通过={len(cors_ok)}")

    # 2. ffprobe + ffmpeg 真实画面校验
    has_ffprobe = shutil.which("ffprobe") is not None
    has_ffmpeg = shutil.which("ffmpeg") is not None
    if not has_ffprobe:
        print("[警告] 未检测到 ffprobe，跳过视频编码校验")
    elif not args.skip_frame_check and not has_ffmpeg:
        print("[警告] 未检测到 ffmpeg，跳过灰屏/黑屏画面校验")

    verified: list[dict] = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.probe_workers) as ex:
        futs = [
            ex.submit(
                verify_video_and_frame,
                item,
                skip_frame=args.skip_frame_check,
                has_ffprobe=has_ffprobe,
                has_ffmpeg=has_ffmpeg,
                min_height=args.min_height,
            )
            for item in cors_ok
        ]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            done += 1
            if res["video_ok"]:
                verified.append(res)
            else:
                fail_reasons[res["reason"]] += 1
            if done % 15 == 0 or done == len(cors_ok):
                print(f"[画面校验] {done}/{len(cors_ok)} | 可播={len(verified)}")

    if not verified:
        print("\n[中止] 本轮没有可用频道，保留原有 output/ 不覆盖。", file=sys.stderr)
        return 1

    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).isoformat(timespec="seconds")
    stats = {
        "updated_at": now,
        "sources_ok": fetched_sources,
        "sources_failed": failed_sources,
        "candidates": len(unique),
        "min_height": args.min_height,
        "cors_passed": len(cors_ok),
        "video_passed": len(verified),
        "fail_reasons": dict(sorted(fail_reasons.items(), key=lambda kv: -kv[1])),
    }
    write_outputs(verified, stats)
    print(
        f"\n[完成] {stats['channels']} 个频道 / {stats['lines']} 条线路 -> "
        f"{OUTPUT_DIR / 'live.m3u'} (更新于 {now})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
