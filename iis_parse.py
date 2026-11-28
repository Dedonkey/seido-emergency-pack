#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
iis_parse.py —— IIS 日志一键分析工具（W3C 扩展格式）
=====================================================

零依赖（只用标准库），Linux / macOS / Windows 都能跑。
专为应急响应场景设计：**先用它 5 分钟看清全局，再决定深入哪一块。**

设计要点
--------
* 自动读取 `#Fields:` 头，字段顺序随服务器配置变化也不会错位
* 一次可喂多个文件 / 整个目录（递归），自动合并 W3SVC1/2/3 等不同站点
* 所有时间默认按 UTC 处理，`--tz +8` 可换算成本地时间显示
* 输出对齐考虑了中文/全角字符宽度

子命令（思考路径 = 子命令顺序）
-------------------------------
    summary    全局概览：时间范围、总请求、Top IP/URI/UA/状态
    ua         按天统计 User-Agent —— 第一刀，把「人」和「工具」分开
    uri        Top URI；默认过滤静态资源，并给出「可疑 URI」建议
    timeline   按 小时/天 分桶看请求节奏（机器节奏 vs 人节奏）
    bytes      统计 sc-bytes / cs-bytes（出向/入向流量），定位数据外传
    slow       慢请求（隧道、盲注、大文件下载的特征）
    big        大响应（数据导出/外泄）
    scan       疑似扫描：同 IP 命中大量不同 URI
    grep       按正则过滤（默认 URL 解码后再匹配），逐条打印
    weird      异常自动检测：把上面几种特征一次性跑一遍并给结论

典型用法
--------
    # 1) 看一眼全局
    python3 iis_parse.py summary -i LogFiles/

    # 2) 分出攻击者 UA（哪天出现 curl/python）
    python3 iis_parse.py ua -i LogFiles/ --tools-only

    # 3) 看热点页面，找不该出现的 aspx
    python3 iis_parse.py uri -i LogFiles/W3SVC3/ --top 30

    # 4) 抓某个页面的全部请求并解码参数
    python3 iis_parse.py grep -i LogFiles/ --uri 'Doctor_List' --decode --top 200

    # 5) 算出某个 URL 传出多少数据
    python3 iis_parse.py bytes -i LogFiles/ --uri 'MCS02F011' --tz +8

    # 6) 自动体检
    python3 iis_parse.py weird -i LogFiles/ --tz +8

作者说明：字段名大小写、`-` 空值、跨文件 `#Fields` 变化均已处理。
"""

from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import re
import sys
import unicodedata
import urllib.parse
from datetime import datetime, timedelta

# --------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------
DEFAULT_FIELDS = [
    "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query",
    "s-port", "cs-username", "c-ip", "cs(User-Agent)", "cs(Referer)",
    "sc-status", "sc-substatus", "sc-win32-status", "sc-bytes", "cs-bytes",
    "time-taken",
]

STATIC_EXT = {
    ".css", ".js", ".mjs", ".png", ".gif", ".jpg", ".jpeg", ".bmp", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webmanifest",
}

# 非浏览器 UA 的关键字（顺序即优先级）
TOOL_UA_PATTERNS = [
    ("curl", r"\bcurl/"),
    ("wget", r"\bWget/"),
    ("python", r"python-requests|Python-urllib|aiohttp|httpx"),
    ("go", r"^Go-http-client"),
    ("java", r"Java/|okhttp|Apache-HttpClient"),
    ("powershell", r"WindowsPowerShell|PowerShell/"),
    ("scanner", r"masscan|zgrab|Nuclei|sqlmap|nikto|Nmap|fscan|xray|AWVS|AppScan|netsparker"),
    ("lib", r"libwww-perl|libcurl"),
    ("empty", r"^-$"),
]

# 常见「攻击面」后缀
DYNAMIC_EXT = (".aspx", ".ashx", ".asmx", ".svc", ".asp", ".php", ".jsp",
               ".do", ".action", ".json", ".config")


# --------------------------------------------------------------------------
# 终端表格渲染（考虑中文宽度）
# --------------------------------------------------------------------------
def dwidth(s: str) -> int:
    """字符串显示宽度（全角算 2）"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in s)


def pad(s: str, width: int, align: str = "left") -> str:
    gap = width - dwidth(s)
    if gap <= 0:
        return s
    if align == "right":
        return " " * gap + s
    if align == "center":
        left = gap // 2
        return " " * left + s + " " * (gap - left)
    return s + " " * gap


def tbl(headers, rows, aligns=None, max_width=None) -> str:
    """渲染一个等宽表；max_width 可对每列做截断"""
    rows = [["" if c is None else str(c) for c in r] for r in rows]
    if max_width:
        for i, mw in enumerate(max_width):
            if not mw:
                continue
            for r in rows:
                if dwidth(r[i]) > mw:
                    r[i] = truncate(r[i], mw - 1) + "…"
    widths = [dwidth(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            if i < len(widths):
                widths[i] = max(widths[i], dwidth(c))
    aligns = aligns or ["left"] * len(headers)

    def line(cells):
        return "  ".join(
            pad(c, widths[i], aligns[i] if i < len(aligns) else "left")
            for i, c in enumerate(cells[:len(widths)])
        )

    out = [line(headers), "  ".join("-" * w for w in widths)]
    out += [line(r) for r in rows]
    return "\n".join(out)


def truncate(s: str, width: int) -> str:
    w = 0
    for i, ch in enumerate(s):
        w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if w > width:
            return s[:i]
    return s


def hr(title: str = "", width: int = 100) -> str:
    if not title:
        return "─" * width
    left = (width - dwidth(title) - 2) // 2
    return "─" * max(left, 0) + f" {title} " + "─" * max(width - left - dwidth(title) - 2, 0)


# --------------------------------------------------------------------------
# 日志解析
# --------------------------------------------------------------------------
class Record(dict):
    """一条日志记录；额外带 _src / _line / _dt（datetime）"""

    __slots__ = ()

    @property
    def dt(self):
        return self.get("_dt")


def expand_inputs(inputs):
    """把 -i 的参数展开成文件列表（支持目录递归、glob）"""
    files = []
    for it in inputs:
        if os.path.isdir(it):
            files += [p for p in glob.glob(os.path.join(it, "**", "*.log"), recursive=True)]
        elif any(ch in it for ch in "*?["):
            files += glob.glob(it, recursive=True)
        elif os.path.isfile(it):
            files.append(it)
        else:
            print(f"[!] 找不到输入: {it}", file=sys.stderr)
    return sorted(set(files))


def _norm_field(name: str) -> str:
    """字段名归一化：cs(User-Agent) → ua / c-ip → cip 等"""
    n = name.strip().lower()
    return {
        "cs(user-agent)": "ua",
        "cs(referer)": "referer",
        "cs-uri-stem": "uri",
        "cs-uri-query": "query",
        "cs-method": "method",
        "cs-username": "user",
        "c-ip": "cip",
        "s-ip": "sip",
        "s-port": "sport",
        "sc-status": "status",
        "sc-substatus": "substatus",
        "sc-win32-status": "win32",
        "sc-bytes": "scb",
        "cs-bytes": "csb",
        "time-taken": "tt",
    }.get(n, n)


def iter_records(files, tz_offset=0.0):
    """流式产出 Record"""
    for path in files:
        fields = None
        try:
            fh = open(path, "r", encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"[!] 打不开 {path}: {e}", file=sys.stderr)
            continue
        with fh:
            for raw in fh:
                line = raw.rstrip("\r\n")
                if not line:
                    continue
                if line.startswith("#"):
                    # #Fields: date time s-ip ...
                    m = re.match(r"#Fields:\s*(.+)$", line, re.I)
                    if m:
                        fields = [_norm_field(x) for x in m.group(1).split()]
                    continue
                if fields is None:
                    fields = [_norm_field(x) for x in DEFAULT_FIELDS]
                parts = line.split(" ")
                if len(parts) < len(fields):
                    # 少字段：补空（有些配置会省略末尾字段）
                    parts += ["-"] * (len(fields) - len(parts))
                elif len(parts) > len(fields):
                    # 多字段（query 里带未编码空格）：把溢出部分并回 query
                    idx = fields.index("query") if "query" in fields else -1
                    if idx >= 0:
                        extra = len(parts) - len(fields)
                        parts = parts[:idx] + [" ".join(parts[idx:idx + extra + 1])] + parts[idx + extra + 1:]

                r = Record()
                for k, v in zip(fields, parts):
                    r[k] = "" if v == "-" else v
                r["_src"] = os.path.basename(path)

                # 时间（日志是 UTC，tz_offset 为小时）
                try:
                    dt = datetime.strptime(r.get("date", "") + " " + r.get("time", ""),
                                           "%Y-%m-%d %H:%M:%S")
                    if tz_offset:
                        dt += timedelta(hours=tz_offset)
                    r["_dt"] = dt
                except ValueError:
                    r["_dt"] = None

                # 数值化
                for k in ("scb", "csb", "status", "tt"):
                    try:
                        r["_" + k] = int(r.get(k) or 0)
                    except ValueError:
                        r["_" + k] = 0
                yield r


def num(r, key):
    return r.get("_" + key, 0)


def ua_kind(ua: str) -> str:
    """把 UA 归类：browser / curl / python / ... """
    if not ua:
        return "empty"
    for name, pat in TOOL_UA_PATTERNS:
        if re.search(pat, ua, re.I):
            return name
    if re.search(r"Mozilla/|AppleWebKit|Gecko|Trident|Edg/|OPR/", ua, re.I):
        return "browser"
    return "other"


def decoded_query(r):
    q = r.get("query", "")
    return urllib.parse.unquote(q) if q else ""


# --------------------------------------------------------------------------
# 过滤
# --------------------------------------------------------------------------
def make_filter(args):
    uri_re = re.compile(args.uri, re.I) if getattr(args, "uri", None) else None
    ua_re = re.compile(args.ua, re.I) if getattr(args, "ua", None) else None
    ip_re = re.compile(args.ip) if getattr(args, "ip", None) else None
    q_re = re.compile(args.query, re.I) if getattr(args, "query", None) else None

    def ok(r):
        if uri_re and not uri_re.search(r.get("uri", "")):
            return False
        if ua_re and not ua_re.search(r.get("ua", "")):
            return False
        if ip_re and not ip_re.search(r.get("cip", "")):
            return False
        if q_re:
            target = decoded_query(r) if getattr(args, "decode", False) else r.get("query", "")
            if not q_re.search(target):
                return False
        if getattr(args, "method", None) and r.get("method", "").upper() != args.method.upper():
            return False
        if getattr(args, "status", None):
            st = str(num(r, "status"))
            if not st.startswith(str(args.status)):
                return False
        if getattr(args, "since", None) and r["_dt"] and r["_dt"] < args._since_dt:
            return False
        if getattr(args, "until", None) and r["_dt"] and r["_dt"] > args._until_dt:
            return False
        return True

    return ok


# --------------------------------------------------------------------------
# 子命令实现
# --------------------------------------------------------------------------
def cmd_summary(args, recs):
    files = sorted({r["_src"] for r in recs})
    dts = [r["_dt"] for r in recs if r["_dt"]]
    print(hr("总览"))
    print(f"  文件数        : {len(files)}")
    if dts:
        print(f"  时间范围      : {min(dts)}  ~  {max(dts)}  (UTC{args.tz:+g})")
    print(f"  请求总数      : {len(recs):,}")
    out = sum(num(r, "scb") for r in recs) / 1048576
    inn = sum(num(r, "csb") for r in recs) / 1048576
    print(f"  出向 sc-bytes : {out:,.1f} MB")
    print(f"  入向 cs-bytes : {inn:,.1f} MB")

    def top(keyfn, n=10, label=""):
        c = collections.Counter(keyfn(r) for r in recs)
        print(f"\n{hr(f'Top {n} {label}')}")
        print(tbl([label, "次数", "占比"],
                  [[k or "(空)", f"{v:,}", f"{v * 100 / max(len(recs), 1):.1f}%"]
                   for k, v in c.most_common(n)],
                  aligns=["left", "right", "right"], max_width=[70, 0, 0]))

    top(lambda r: r.get("cip", ""), 12, "客户端 IP")
    top(lambda r: r.get("uri", ""), 20, "URI")
    top(lambda r: r.get("status", ""), 8, "HTTP 状态")
    top(lambda r: ua_kind(r.get("ua", "")), 10, "UA 类型")
    top(lambda r: truncate(r.get("ua", ""), 60), 12, "User-Agent")


def cmd_ua(args, recs):
    """按天 × UA 类型统计：第一刀，分出攻击者工具"""
    print(hr("按天 × UA 类型（人 vs 工具）"))
    days = sorted({r.get("date", "") for r in recs})
    kinds = ["browser", "curl", "wget", "python", "go", "java",
             "powershell", "scanner", "lib", "other", "empty"]
    grid = collections.defaultdict(collections.Counter)
    for r in recs:
        grid[r.get("date", "")][ua_kind(r.get("ua", ""))] += 1
    present = [k for k in kinds if any(grid[d][k] for d in days)]
    rows = []
    for d in days:
        total = sum(grid[d].values())
        rows.append([d, f"{total:,}"] + [f"{grid[d][k]:,}" if grid[d][k] else "" for k in present])
    print(tbl(["日期", "合计"] + present, rows,
              aligns=["left", "right"] + ["right"] * len(present)))

    if True:
        print("\n" + hr("工具类 UA 明细"))
        c = collections.Counter((ua_kind(r.get("ua", "")), truncate(r.get("ua", ""), 70))
                                for r in recs if ua_kind(r.get("ua", "")) != "browser")
        if not c:
            print("  （没有发现非浏览器 UA）")
        else:
            print(tbl(["类型", "User-Agent", "次数"],
                      [[k, ua, f"{v:,}"] for (k, ua), v in c.most_common(args.top)],
                      aligns=["left", "left", "right"], max_width=[12, 70, 0]))


def cmd_uri(args, recs):
    """URI 排行 + 可疑 URI 建议"""
    print(hr(f"Top {args.top} URI"))
    c = collections.Counter((r.get("method", ""), r.get("uri", "")) for r in recs)
    print(tbl(["方法", "URI", "次数", "占比"],
              [[m, u, f"{v:,}", f"{v * 100 / max(len(recs), 1):.2f}%"]
               for (m, u), v in c.most_common(args.top)],
              aligns=["left", "left", "right", "right"], max_width=[6, 80, 0, 0]))

    if args.no_static:
        print("\n" + hr("动态页面（已去静态资源）"))
        c2 = collections.Counter(r.get("uri", "") for r in recs
                                 if not os.path.splitext(r.get("uri", ""))[1].lower() in STATIC_EXT)
        print(tbl(["URI", "次数"],
                  [[u, f"{v:,}"] for u, v in c2.most_common(args.top)],
                  aligns=["left", "right"], max_width=[90, 0]))


def cmd_timeline(args, recs):
    """按天/小时看节奏"""
    print(hr(f"按{args.bucket} 统计请求量（UTC{args.tz:+g}）"))
    key = (lambda r: r.get("date", "")) if args.bucket == "day" else \
          (lambda r: r.get("date", "") + " " + r.get("time", "")[:2] + ":00")
    c = collections.Counter(key(r) for r in recs)
    bar_max = 50
    mx = max(c.values()) if c else 1
    rows = []
    for k in sorted(c):
        n = c[k]
        bar = "█" * max(1, int(n / mx * bar_max)) if n else ""
        rows.append([k, f"{n:,}", bar])
    print(tbl([args.bucket.capitalize(), "请求数", ""], rows,
              aligns=["left", "right", "left"]))


def cmd_bytes(args, recs):
    """流量统计"""
    print(hr(f"流量（sc-bytes=出向 / cs-bytes=入向）  共 {len(recs):,} 条"))
    by_uri = collections.defaultdict(lambda: [0, 0, 0])
    for r in recs:
        e = by_uri[r.get("uri", "")]
        e[0] += num(r, "scb")
        e[1] += num(r, "csb")
        e[2] += 1
    tot_o = sum(v[0] for v in by_uri.values())
    tot_i = sum(v[1] for v in by_uri.values())
    print(f"  合计：出向 {tot_o / 1048576:,.1f} MB / 入向 {tot_i / 1048576:,.1f} MB\n")
    rows = [[u, f"{v[2]:,}", f"{v[0] / 1048576:,.2f} MB", f"{v[1] / 1048576:,.2f} MB"]
            for u, v in sorted(by_uri.items(), key=lambda kv: -kv[1][0])[:args.top]]
    print(tbl(["URI", "次数", "出向", "入向"], rows,
              aligns=["left", "right", "right", "right"], max_width=[80, 0, 0, 0]))

    if args.by_ip:
        print("\n" + hr("按客户端 IP"))
        by_ip = collections.defaultdict(lambda: [0, 0, 0])
        for r in recs:
            e = by_ip[r.get("cip", "")]
            e[0] += num(r, "scb")
            e[1] += num(r, "csb")
            e[2] += 1
        rows = [[ip, f"{v[2]:,}", f"{v[0] / 1048576:,.2f} MB", f"{v[1] / 1048576:,.2f} MB"]
                for ip, v in sorted(by_ip.items(), key=lambda kv: -kv[1][0])[:args.top]]
        print(tbl(["客户端 IP", "次数", "出向", "入向"], rows,
                  aligns=["left", "right", "right", "right"]))


def cmd_slow(args, recs):
    print(hr(f"慢请求 Top {args.top}（time-taken ≥ {args.min_ms} ms）"))
    s = sorted((r for r in recs if num(r, "tt") >= args.min_ms),
               key=lambda r: -num(r, "tt"))
    if not s:
        print("  （无）")
        return
    print(tbl(["时间", "URI", "tt(ms)", "状态", "出向", "客户端"],
              [[str(r["_dt"]), truncate(r.get("uri", ""), 46), f"{num(r, 'tt'):,}",
                r.get("status", ""), f"{num(r, 'scb'):,}", r.get("cip", "")]
               for r in s[:args.top]],
              aligns=["left", "left", "right", "right", "right", "left"]))


def cmd_big(args, recs):
    print(hr(f"大响应 Top {args.top}（sc-bytes ≥ {args.min_kb} KB）"))
    s = sorted((r for r in recs if num(r, "scb") >= args.min_kb * 1024),
               key=lambda r: -num(r, "scb"))
    if not s:
        print("  （无）")
        return
    print(tbl(["时间", "URI", "出向", "方法", "客户端"],
              [[str(r["_dt"]), truncate(r.get("uri", ""), 46), f"{num(r, 'scb'):,}",
                r.get("method", ""), r.get("cip", "")] for r in s[:args.top]],
              aligns=["left", "left", "right", "left", "left"]))


def cmd_scan(args, recs):
    """同一 IP 命中大量不同 URI = 扫描/爆破特征"""
    print(hr("疑似扫描：每 IP 的不同 URI 数"))
    per_ip = collections.defaultdict(set)
    per_ip_cnt = collections.Counter()
    for r in recs:
        per_ip[r.get("cip", "")].add(r.get("uri", ""))
        per_ip_cnt[r.get("cip", "")] += 1
    rows = [[ip, f"{len(uris):,}", f"{per_ip_cnt[ip]:,}"]
            for ip, uris in sorted(per_ip.items(), key=lambda kv: -len(kv[1]))
            if len(uris) >= args.min_uri]
    if not rows:
        print(f"  （没有 IP 命中 ≥{args.min_uri} 个不同 URI）")
    else:
        print(tbl(["客户端 IP", "不同 URI 数", "总请求"], rows,
                  aligns=["left", "right", "right"]))

    print("\n" + hr("同一 IP 的 4xx 命中（探测失败也算信号）"))
    bad = collections.Counter(r.get("cip", "") for r in recs
                              if 400 <= num(r, "status") < 500)
    if bad:
        print(tbl(["客户端 IP", "4xx 次数"],
                  [[ip, f"{n:,}"] for ip, n in bad.most_common(args.top)],
                  aligns=["left", "right"]))
    else:
        print("  （无）")


def cmd_grep(args, recs):
    out = recs[:args.top] if args.top else recs
    print(hr(f"匹配 {len(recs):,} 条，显示 {len(out):,} 条"))
    rows = []
    for r in out:
        q = decoded_query(r) if args.decode else r.get("query", "")
        rows.append([str(r["_dt"]), r.get("method", ""), truncate(r.get("uri", ""), 34),
                     truncate(q, args.query_width),
                     r.get("status", ""), f"{num(r, 'scb'):,}", f"{num(r, 'csb'):,}"])
    print(tbl(["时间", "方法", "URI", "参数(解码)" if args.decode else "参数",
               "状态", "出向", "入向"], rows,
              aligns=["left", "left", "left", "left", "right", "right", "right"],
              max_width=[19, 6, 34, args.query_width, 0, 0, 0]))


def cmd_weird(args, recs):
    """一次性跑完常见异常检测，输出结论式清单"""
    findings = []

    # 1) 非浏览器 UA 的日期分布
    tool_days = collections.Counter(r.get("date", "") for r in recs
                                    if ua_kind(r.get("ua", "")) not in ("browser", "other"))
    if tool_days:
        findings.append(("🟡 出现非浏览器 UA", 
                         "、".join(f"{d}({n})" for d, n in sorted(tool_days.items())[:10])))

    # 2) 固定 UA 的高频 URI
    by_ua_uri = collections.Counter((r.get("ua", ""), r.get("uri", "")) for r in recs)
    for (ua, uri), n in by_ua_uri.most_common(200):
        if n >= args.tunnel_threshold:
            findings.append(("🔴 单 UA 单 URI 超高频率",
                             f"{uri}  UA={truncate(ua, 50)}  {n:,} 次"))

    # 3) 响应体最大值异常
    big = max(recs, key=lambda r: num(r, "scb"), default=None)
    if big and num(big, "scb") > 100 * 1024 * 1024:
        findings.append(("🔴 单次响应 >100MB", f"{big.get('uri')}  {num(big, 'scb'):,} B"))

    # 4) 超长 time-taken
    slow = [r for r in recs if num(r, "tt") > 300000]
    if slow:
        findings.append(("🟡 超长连接（>5 分钟）",
                         f"{len(slow)} 条，最长 {max(num(r, 'tt') for r in slow):,} ms"))

    # 5) 可疑动态后缀且路径异常（含 . 或 .. 或编码）
    susp = collections.Counter()
    for r in recs:
        q = r.get("query", "")
        if re.search(r"\.\.|%255c|%2525|%00|\.aspx[/\\]|\.\.%2f", q, re.I):
            susp[(r.get("uri", ""), truncate(urllib.parse.unquote(q), 70))] += 1
    if susp:
        for (u, q), n in susp.most_common(5):
            findings.append(("🔴 疑似路径穿越/编码绕过", f"{u}?{q}  ({n} 次)"))

    # 6) SQL 注入特征
    sqli = collections.Counter()
    for r in recs:
        q = decoded_query(r).lower()
        if re.search(r"\b(union\s+select|waitfor\s+delay|declare\s+@|set\s+@a\s*=\s*1/0|"
                     r"information_schema|xp_cmdshell|sleep\s*\(|benchmark\s*\()", q):
            sqli[truncate(urllib.parse.unquote(r.get("query", "")), 70)] += 1
    if sqli:
        findings.append(("🔴 疑似 SQL 注入", f"共 {sum(sqli.values())} 次，{len(sqli)} 种载荷"))

    # 7) 秒级突发
    burst = collections.Counter((r.get("cip", ""), r.get("date", "") + " " + r.get("time", ""))
                                for r in recs)
    hot = [(k, v) for k, v in burst.items() if v >= args.burst_threshold]
    if hot:
        k, v = max(hot, key=lambda kv: kv[1])
        findings.append(("🟡 秒级突发", f"{k[0]} @ {k[1]}  同秒 {v} 次"))

    # 8) 状态码 5xx 集中
    e5 = collections.Counter(r.get("uri", "") for r in recs if num(r, "status") >= 500)
    if e5:
        u, n = e5.most_common(1)[0]
        if n >= 20:
            findings.append(("🟡 5xx 集中", f"{u}  {n} 次（可能是注入/异常探测）"))

    print(hr("异常体检结果"))
    if not findings:
        print("  （未发现明显异常，可能需要调低阈值或换用其他子命令）")
        return
    for tag, msg in findings:
        print(f"  {tag}\n      {msg}")
    print("\n" + hr("下一步建议"))
    print("  1) ua      —— 确认攻击者工具与时间窗")
    print("  2) uri     —— 找不该出现的页面")
    print("  3) grep    —— 解码看具体载荷（--decode）")
    print("  4) bytes   —— 量化外传数据量")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser():
    epilog = "例：python3 iis_parse.py weird -i LogFiles/ --tz +8"

    # 公共参数：用 parents 同时挂到主解析器和每个子命令上，
    # 并统一用 SUPPRESS，使得 `-i X cmd` 与 `cmd -i X` 两种写法都成立。
    common = argparse.ArgumentParser(add_help=False)
    S = argparse.SUPPRESS
    common.add_argument("-i", "--input", nargs="+", default=S,
                        help="日志文件 / 目录 / glob，可多个")
    common.add_argument("--tz", type=float, default=S,
                        help="时区偏移小时数（日志是 UTC；中国填 +8），默认 0")
    common.add_argument("--since", default=S, help="起始时间 YYYY-MM-DD[ HH:MM:SS]")
    common.add_argument("--until", default=S, help="结束时间")
    common.add_argument("--ip", default=S, help="客户端 IP 正则")
    common.add_argument("--ua", default=S, help="User-Agent 正则")
    common.add_argument("--uri", default=S, help="URI 正则")
    common.add_argument("--query", default=S, help="query 正则（配合 --decode 先解码）")
    common.add_argument("--method", default=S, help="HTTP 方法，如 POST")
    common.add_argument("--status", default=S, help="状态码前缀，如 2 / 4 / 50")
    common.add_argument("--decode", action="store_true", default=S, help="输出前 URL 解码参数")
    common.add_argument("--top", type=int, default=S, help="输出条数，默认 20")
    common.add_argument("--json", action="store_true", default=S, help="以 JSON 输出")

    p = argparse.ArgumentParser(
        description="IIS W3C 日志一键分析（应急响应用）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog, parents=[common])
    sub = p.add_subparsers(dest="cmd", required=True, metavar="{" +
                           "summary,ua,uri,timeline,bytes,slow,big,scan,grep,weird}")

    sub.add_parser("summary", parents=[common], help="全局概览").set_defaults(func=cmd_summary)

    s = sub.add_parser("ua", parents=[common], help="按天 × UA 类型（人 vs 工具）")
    s.add_argument("--tools-only", action="store_true", default=False,
                   help="只显示非浏览器 UA")
    s.set_defaults(func=cmd_ua)

    s = sub.add_parser("uri", parents=[common], help="URI 排行")
    s.add_argument("--no-static", action="store_true", default=True,
                   help="附加「已去静态资源」的列表（默认开）")
    s.set_defaults(func=cmd_uri)

    s = sub.add_parser("timeline", parents=[common], help="按天/小时看节奏")
    s.add_argument("--bucket", choices=["day", "hour"], default="hour")
    s.set_defaults(func=cmd_timeline)

    s = sub.add_parser("bytes", parents=[common], help="流量统计")
    s.add_argument("--by-ip", action="store_true", default=False, help="附加按 IP 统计")
    s.set_defaults(func=cmd_bytes)

    s = sub.add_parser("slow", parents=[common], help="慢请求")
    s.add_argument("--min-ms", type=int, default=3000)
    s.set_defaults(func=cmd_slow)

    s = sub.add_parser("big", parents=[common], help="大响应")
    s.add_argument("--min-kb", type=int, default=100)
    s.set_defaults(func=cmd_big)

    s = sub.add_parser("scan", parents=[common], help="疑似扫描")
    s.add_argument("--min-uri", type=int, default=50)
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("grep", parents=[common], help="正则过滤 + 解码")
    s.add_argument("--query-width", type=int, default=80)
    s.set_defaults(func=cmd_grep)

    s = sub.add_parser("weird", parents=[common], help="异常自动检测（推荐先跑这个）")
    s.add_argument("--tunnel-threshold", type=int, default=5000,
                   help="单 UA 单 URI 多少次算异常，默认 5000")
    s.add_argument("--burst-threshold", type=int, default=200,
                   help="同秒请求数阈值，默认 200")
    s.set_defaults(func=cmd_weird)
    return p


# 公共参数的默认值：用 SUPPRESS 后缺失项在这里补齐
COMMON_DEFAULTS = dict(input=None, tz=0.0, since=None, until=None, ip=None, ua=None,
                       uri=None, query=None, method=None, status=None, decode=False,
                       top=20, json=False)


def main(argv=None):
    args = build_parser().parse_args(argv)
    for k, v in COMMON_DEFAULTS.items():
        if not hasattr(args, k):
            setattr(args, k, v)
    if not args.input:
        print("[!] 必须指定 -i/--input", file=sys.stderr)
        return 2

    for attr, key in (("since", "_since_dt"), ("until", "_until_dt")):
        v = getattr(args, attr, None)
        if v:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
                try:
                    setattr(args, key, datetime.strptime(v, fmt))
                    break
                except ValueError:
                    continue
            else:
                print(f"[!] 时间格式无法识别: {v}", file=sys.stderr)
                return 2

    files = expand_inputs(args.input)
    if not files:
        print("[!] 没有可读的日志文件", file=sys.stderr)
        return 2

    ok = make_filter(args)
    recs = [r for r in iter_records(files, args.tz) if ok(r)]

    if args.json:
        print(json.dumps([{k: v for k, v in r.items() if not k.startswith("_")}
                          for r in recs[:args.top]], ensure_ascii=False, indent=2))
        return 0

    if not recs:
        print("[!] 过滤后没有记录，请检查 --uri/--ip/--since 等条件", file=sys.stderr)
        return 1

    args.func(args, recs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
