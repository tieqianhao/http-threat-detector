#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""W5 mini-project: HTTP 威胁请求检测器

三段式数据流:
  extract : pcap --(tshark)--> 统一 CSV
  analyze : CSV --> 特征(路径/UA/参数/频率/心跳) --> 规则+打分 --> Markdown 报告
  rules   : 每条规则是纯函数,可独立单测、独立开关

依赖: Python 3.10+ 标准库 + tshark(仅 extract 子命令需要)。
"""
from __future__ import annotations

import argparse
import csv
import math
import statistics
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:                      # 包模式：python -m src.detector
    from .normalize import url_normalize
except ImportError:       # 脚本模式：python src/detector.py
    from normalize import url_normalize

TZ = timezone(timedelta(hours=8))
FIELDS = ["time", "src_ip", "method", "path", "user_agent",
          "host", "dst_port", "body_len", "status"]

# ---------------------------------------------------------------- 提取层 ----

TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "http.request.method", "http.request.uri",
    "http.user_agent", "http.host", "tcp.dstport", "http.content_length",
]


def find_tshark(explicit: str | None = None) -> str:
    """找到 tshark:显式路径 > PATH > Windows 默认安装位置。"""
    if explicit:
        return explicit
    from shutil import which
    found = which("tshark")
    if found:
        return found
    win_default = Path(r"D:\Wireshark\tshark.exe")
    if win_default.exists():
        return str(win_default)
    raise SystemExit("找不到 tshark,请用 --tshark 指定路径")


def extract(pcap: Path, out_csv: Path, decode_as: str | None, tshark: str) -> int:
    """用 tshark 导出 HTTP 请求为统一 CSV。返回导出的行数。"""
    cmd = [tshark, "-r", str(pcap), "-Y", "http.request",
           "-T", "fields", "-E", "separator=,", "-E", "quote=d",
           "-E", "occurrence=f"]
    if decode_as:
        cmd += ["-d", decode_as]
    for f in TSHARK_FIELDS:
        cmd += ["-e", f]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with out_csv.open("w", encoding="utf-8-sig", newline="") as fout:
        w = csv.DictWriter(fout, fieldnames=FIELDS)
        w.writeheader()
        for row in csv.reader(proc.stdout.splitlines()):
            if not row or len(row) < len(TSHARK_FIELDS):
                continue
            epoch, src, method, path, ua, host, port, body_len = row[:8]
            try:
                ts = datetime.fromtimestamp(float(epoch), TZ).isoformat()
            except (ValueError, OSError):
                continue
            # tshark 导出的是请求行,没有响应状态码;留空表示未知
            w.writerow(dict(time=ts, src_ip=src, method=method, path=path,
                            user_agent=ua, host=host, dst_port=port,
                            body_len=body_len or "0", status=""))
            n += 1
    return n


# ---------------------------------------------------------------- 特征层 ----

SENSITIVE_PATTERNS = [
    ".env", ".git/config", ".aws/credentials", "docker-compose.yml",
    "wp-config.php", "/etc/passwd", "phpinfo", ".htaccess", "web.config",
]
TOOL_UA = [
    "sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus",
    "python-requests", "curl/", "wget/", "go-http-client", "libwww-perl",
    "havij", "wpscan", "dirbuster", "gobuster",
]
SQLI_XSS = [
    "union select", "' or 1=1", "'or'1'='1", "<script", "%3cscript",
    "sleep(", "benchmark(", "convert.base64-encode", "php://filter",
    ";cat ", "|whoami", "$(whoami)", "cmd=", "exec(",
]
SUSPECT_KEYS = ["cmd", "exec", "shell", "file", "url", "path", "include",
                "template", "page", "load", "dest", "redirect"]


def build_context(row: dict, src_stats: dict) -> dict:
    """把一行 CSV 变成规则可判定的特征字典(纯函数,便于单测)。"""
    raw_path = row.get("path", "") or ""
    norm = url_normalize(raw_path)
    try:
        q = urlsplit(raw_path).query
    except ValueError:
        q = ""
    pairs = {}
    for item in q.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            pairs[url_normalize(k)] = url_normalize(v)
    ua = row.get("user_agent", "") or ""
    return dict(
        raw=raw_path, norm=norm, query=q, params=pairs,
        ua=ua, ua_lower=ua.lower(),
        method=(row.get("method", "") or "").upper(),
        host=row.get("host", "") or "",
        port=str(row.get("dst_port", "") or ""),
        body_len=int(row.get("body_len", "") or 0),
        src=row.get("src_ip", "") or "",
        stats=src_stats,
    )


# ------------------------------------------------------------ 规则+打分 ----

class Rule:
    """一条检测规则:纯函数 check + 权重 + 误报说明。"""

    def __init__(self, rid, name, weight, desc, fp, check):
        self.rid, self.name, self.weight = rid, name, weight
        self.desc, self.fp, self.check = desc, fp, check

    def hit(self, ctx) -> bool:
        try:
            return bool(self.check(ctx))
        except (KeyError, TypeError, ValueError):
            return False


RULES = [
    Rule("R1", "路径穿越/编码绕过", 35,
         "归一化后的路径出现 ../ 或 Windows 目录穿越(%%32%65 等双重编码也现形)",
         "CDN 回源、静态站点把 ../ 用作合法相对路径;含 .. 的合法 REST 路径也会被命中",
         lambda c: "../" in c["norm"] or "..\\" in c["norm"] or "%2e%2e" in c["raw"].lower()),
    Rule("R2", "敏感文件探测", 25,
         "请求 .env / .git/config / .aws/credentials 等凭据与配置文件",
         "开发者自查、CI 健康检查、站内监控会主动访问这些路径",
         lambda c: any(p in c["norm"] for p in SENSITIVE_PATTERNS)),
    Rule("R3", "注入与命令执行特征", 40,
         "SQL 注入 / XSS / PHP filter 链 / 命令注入关键字",
         "安全教学页面、WAF 自测、含 'union select' 的技术博客 URL 会误命中",
         lambda c: any(k in c["norm"] for k in SQLI_XSS)),
    Rule("R4", "可疑参数", 20,
         "参数键为 cmd/exec/file/url 等,或参数值带穿越/超长/Base64 样串",
         "正常的下载接口 ?url=、文件预览 ?file=、跳转 ?redirect= 普遍存在",
         lambda c: any(k in c["params"] for k in SUSPECT_KEYS)
         or any(len(v) > 120 for v in c["params"].values())),
    Rule("R5", "UA 异常", 15,
         "空 UA 或扫描器/脚本工具 UA(sqlmap、python-requests、curl 等)",
         "运维脚本、监控探针、API 客户端合法使用 curl/python-requests",
         lambda c: not c["ua"].strip() or any(t in c["ua_lower"] for t in TOOL_UA)),
    Rule("R6", "高频扫描", 20,
         "同一源 IP 请求数超阈值,或 404 占比过高(目录爆破特征)",
         "压测、爬虫、CDN 预热短时间产生大量 404,与扫描器行为同形",
         lambda c: c["stats"]["count"] >= 200
         or (c["stats"]["count"] >= 20 and c["stats"]["ratio404"] >= 0.8)),
    Rule("R7", "C2 心跳节律", 45,
         "同一 (源,路径) 高频重复且间隔稳定(中位 30–120s、变异系数 <0.35)",
         "健康检查、定时同步、监控心跳同样是固定 URI + 等间隔,是本项目头号误报源",
         lambda c: c["stats"]["beacon"]),
    Rule("R8", "非标准端口明文 HTTP", 30,
         "443 等加密端口上出现明文 HTTP 请求(端口混淆)",
         "内网服务、反向代理健康检查偶尔在 443 上跑明文",
         lambda c: c["port"] == "443" and c["method"] in ("GET", "POST")),
]


def src_statistics(rows: list[dict]) -> dict:
    """按源 IP 聚合:请求数、404 占比、首末时间、以及 C2 心跳判据。"""
    by_src = defaultdict(list)
    for r in rows:
        by_src[r["src_ip"]].append(r)
    out = {}
    for src, group in by_src.items():
        # 时间与行必须成对排序：单独排序时间再 zip 回未排序的 group 会错配
        parsed = []
        for r in group:
            try:
                parsed.append((datetime.fromisoformat(r["time"]).astimezone(TZ), r))
            except (ValueError, KeyError, TypeError):
                continue
        parsed.sort(key=lambda x: x[0])
        times = [t for t, _ in parsed]
        status = [r.get("status", "") for r in group]
        count_404 = sum(1 for s in status if s.startswith("4"))
        beacon = False
        beacon_desc = ""
        # 心跳:同一源里出现最多的固定路径,检查其请求间隔稳定性
        by_path = defaultdict(list)
        for t, r in parsed:
            by_path[(r["method"], r["path"])].append(t)
        for (method, path), ts in by_path.items():
            if len(ts) < 20:
                continue
            gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:]) if 0 <= (b - a).total_seconds() <= 300]
            if len(gaps) < 15:
                continue
            med = statistics.median(gaps)
            cv = statistics.pstdev(gaps) / med if med > 0 else 9
            if 30 <= med <= 120 and cv < 0.35:
                beacon = True
                beacon_desc = (f"固定 {method} {path} 共 {len(ts)} 次, "
                               f"中位间隔 {med:.1f}s,变异系数 {cv:.3f}")
                break
        out[src] = dict(count=len(group),
                        ratio404=(count_404 / len(group)) if group else 0.0,
                        first=times[0] if times else None,
                        last=times[-1] if times else None,
                        beacon=beacon, beacon_desc=beacon_desc)
    return out


def score_row(ctx: dict) -> tuple[int, list[Rule]]:
    hits = [r for r in RULES if r.hit(ctx)]
    return min(100, sum(r.weight for r in hits)), hits


def confidence(score: int) -> str:
    if score >= 70:
        return "高"
    if score >= 40:
        return "中"
    if score >= 20:
        return "低"
    return "忽略"


# ------------------------------------------------------------ 报告输出 ----

def analyze(rows: list[dict], title: str, top: int = 12) -> str:
    stats = src_statistics(rows)
    agg = defaultdict(lambda: dict(score=0, hits={}, evidence=[], count=0))
    for row in rows:
        ctx = build_context(row, stats[row["src_ip"]])
        score, hits = score_row(ctx)
        if score < 20:
            continue
        a = agg[row["src_ip"]]
        a["count"] += 1
        if score > a["score"]:
            a["score"] = score
        for r in hits:
            a["hits"][r.rid] = r
            # R7 是源级聚合特征,由下方「心跳判据」整段给出证据,不挂到单条请求上
            if len(a["evidence"]) < 4 and r.rid in ("R1", "R2", "R3", "R8"):
                a["evidence"].append(
                    f"`{row['time'][:19]}` {row['method']} "
                    f"{row['host']}{row['path'][:100]} → {r.rid} {r.name}")

    ordered = sorted(agg.items(), key=lambda kv: (-kv[1]["score"], -kv[1]["count"]))[:top]
    lines = [
        f"# {title} · HTTP 威胁请求检测报告", "",
        f"- 生成时间:{datetime.now(TZ).isoformat(timespec='seconds')}",
        f"- 输入请求:{len(rows)} 条,涉及 {len(stats)} 个源 IP",
        f"- 判定为需关注(≥20 分)的源:{len(agg)} 个",
        f"- 规则集:{len(RULES)} 条,采用权重累加打分制(≥70 高 / 40–69 中 / 20–39 低)",
        "", "## 威胁源(按最高分排序)", "",
    ]
    for src, a in ordered:
        s = stats[src]
        lines += [
            f"### {src} — {confidence(a['score'])}置信度({a['score']} 分)",
            "",
            f"- **谁**:源 IP `{src}`(请求 {s['count']} 条,命中 {a['count']} 条)",
            f"- **何时**:{s['first'].isoformat(timespec='seconds') if s['first'] else '?'} → "
            f"{s['last'].isoformat(timespec='seconds') if s['last'] else '?'}",
            f"- **什么行为**:{'; '.join(f'{r.rid} {r.name}' for r in a['hits'].values())}",
            f"- **置信度**:{confidence(a['score'])}({a['score']}/100)",
            f"- **可能的误报**:{'; '.join(r.fp for r in a['hits'].values()) or '无'}",
            "",
        ]
        if s["beacon_desc"]:
            lines += [f"> 心跳判据:{s['beacon_desc']}", ""]
        if a["evidence"]:
            lines += ["**证据(可回溯到具体请求)**", ""] + [f"- {e}" for e in a["evidence"]] + [""]
        lines += ["<br>", ""]
    lines += [
        "## 全局统计", "",
        "| 指标 | 值 |", "| --- | --- |",
        f"| 总请求数 | {len(rows)} |",
        f"| 独立源 IP | {len(stats)} |",
        f"| 404 占比 | {sum(1 for r in rows if r.get('status','').startswith('4'))/len(rows):.1%} |" if rows else "| 404 占比 | n/a |",
        f"| 心跳节律源 IP | {sum(1 for v in stats.values() if v['beacon'])} |",
        "", "## 规则与权重", "",
        "| 规则 | 权重 | 说明 |", "| --- | --- | --- |",
    ]
    for r in RULES:
        lines.append(f"| {r.rid} {r.name} | {r.weight} | {r.desc} |")
    lines += ["", "> 本报告由 `python -m src.detector analyze ...` 生成;"
              "误报分析全文见 `FALSE_POSITIVES.md`。", ""]
    return "\n".join(lines)


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return [dict(r) for r in csv.DictReader(f)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="HTTP 威胁请求检测器")
    sub = ap.add_subparsers(dest="cmd", required=True)

    ex = sub.add_parser("extract", help="pcap → 统一 CSV")
    ex.add_argument("--pcap", required=True, type=Path)
    ex.add_argument("--out", required=True, type=Path)
    ex.add_argument("--decode-as", default=None,
                    help="tshark decode-as,如 tcp.port==443,http")
    ex.add_argument("--tshark", default=None)

    an = sub.add_parser("analyze", help="CSV → Markdown 检测报告")
    an.add_argument("--csv", required=True, type=Path)
    an.add_argument("--out", required=True, type=Path)
    an.add_argument("--title", default="W5 mini-project")
    an.add_argument("--top", type=int, default=12)

    rs = sub.add_parser("rules", help="列出规则集")
    rs.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "extract":
        n = extract(args.pcap, args.out, args.decode_as, find_tshark(args.tshark))
        print(f"extract: {n} 条 HTTP 请求 → {args.out}")
        return 0
    if args.cmd == "analyze":
        rows = read_csv(args.csv)
        text = analyze(rows, args.title, args.top)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"analyze: {len(rows)} 条请求 → {args.out} ({len(text)} 字符)")
        return 0
    if args.cmd == "rules":
        for r in RULES:
            print(f"{r.rid}\t{r.weight}\t{r.name}\t{r.desc}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
