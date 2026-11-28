#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mft_timeline.py —— 文件落地时间线（$MFT）分析与异常标注
=======================================================

零依赖（标准库），专门处理取证工具导出的「文件列表」。

为什么需要它
------------
资源管理器只能看「现在还在的文件」，且往往只显示一个修改时间。
取证工具导出的通常是 `$MFT` 快照，带 **三个时间**：

    FN 创建时间   文件在本卷「出现」的时刻
    修改时间      文件「内容」最后变更
    MFT 修改时间  文件表项最后变更（改名 / 改属性 / 改时间戳都会动它）

**三个时间不一致本身就是最强的线索：**

| 现象 | 含义 |
|---|---|
| 修改时间 **早于** 创建时间 | 从外部复制/上传进来的（保留了源文件 mtime） |
| MFT 修改 ≠ 修改时间 | 出现过改名、改属性、或**时间戳被手工改过** |
| 三者完全一致 | 一次性生成的小文件（探针、脚本产物） |
| 创建时间有、后续无变化 | 落地后没被再动过 |

支持输入
--------
* 取证工具导出的 **HTML 表格**（Element-UI / 通用 `<table>`）
* **CSV / TSV**（列名可用中文或英文）
* 列名自动识别（见 ALIASES），表头顺序不重要

子命令
------
    timeline   按时间排序的时间线（默认：按 FN 创建时间）
    anomaly    只显示「三时间不一致」的可疑项 ← 最有价值
    dir        按目录聚合（哪个目录被写最多）
    ext        按扩展名聚合
    stats      概览统计

典型用法
--------
    # 1) 先看全局 + 可疑项
    python3 mft_timeline.py anomaly -i 落地日志.html --noise

    # 2) 看某个目录的完整落地顺序
    python3 mft_timeline.py timeline -i 落地日志.html --path 'cloud_web' --noise

    # 3) 只看攻击窗口
    python3 mft_timeline.py timeline -i 落地日志.html --since '2026-11-28 10:00' \
                                              --until '2026-11-28 12:00' --noise

    # 4) 导出 CSV 给别的工具
    python3 mft_timeline.py timeline -i 落地日志.html --csv > timeline.csv
"""

from __future__ import annotations

import argparse
import collections
import csv
import html
import io
import json
import ntpath
import os
import re
import sys
import unicodedata
from datetime import datetime

# --------------------------------------------------------------------------
# 列名别名（表头乱序 / 中英文都能认）
# --------------------------------------------------------------------------
ALIASES = {
    "name": ["名称", "文件名", "档名", "name", "filename", "file name", "file"],
    "path": ["文件路径", "路径", "完整路径", "path", "fullpath", "full path",
             "directory", "folder", "parent path"],
    "size": ["大小", "文件大小", "size", "length", "filesize", "file size"],
    "created": ["fn创建时间", "fn 创建时间", "创建时间", "建立时间", "生成时间",
                "creation", "created", "created time", "fn created", "birth"],
    "modified": ["修改时间", "最后修改时间", "内容修改时间", "modified", "modified time",
                 "mtime", "last write", "lastwrite", "write time"],
    "mft": ["mft修改时间", "mft 修改时间", "mft时间", "mft change", "mft modified",
            "entry modified", "changed", "record changed", "si modified"],
}

TIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M",
    "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S",
]

# 常见系统噪音目录（--noise 时过滤）
NOISE_PATTERNS = [
    r"\\AppData\\Local\\Packages\\Microsoft\.",
    r"\\Cortana_",
    r"\\ConstraintIndex\\", r"\\DeviceSearchCache\\", r"\\AppIconCache\\",
    r"\\Microsoft\\Windows Defender\\", r"\\Defender\\Scans\\",
    r"iconcache", r"FontCache", r"\\Windows\\Caches\\",
    r"\\LogFiles\\WMI\\", r"\\RtBackup\\", r"\\EventStore", r"\\Diagnosis\\",
    r"\\DeliveryOptimization\\", r"\\spool\\V4Dirs\\",
    r"\\Settings\\settings\.dat", r"ROAMIN~1\.LOC", r"\\ConnectedDevicesPlatform\\",
    r"\\Packages\\windows\.", r"\\Packages\\Microsoft\.Windows\.",
    r"\\AppData\\Local\\Microsoft\\Windows\\Explorer\\",
    r"\\Windows\\System32\\LogFiles\\", r"\.etl$", r"\.blf$",
    r"\\Microsoft\\Office\\", r"\\Windows\\INF\\", r"\\Windows\\ServiceState\\",
]

# 值得高亮的扩展名（可执行 / 脚本 / 配置）
FLAG_EXT = {".exe", ".dll", ".aspx", ".ashx", ".asmx", ".svc", ".asp", ".php",
            ".ps1", ".bat", ".cmd", ".vbs", ".js", ".vbe", ".scr", ".com",
            ".b64", ".cs", ".config", ".jsp", ".jar", ".war"}
# 值得高亮的目录
FLAG_DIR_HINT = ["\\temp\\", "\\tmp\\", "\\inetpub\\", "wwwroot", "\\bin\\",
                 "app_code", "app_data", "\\bin\\", "\\uploads\\", "\\upload\\"]


# --------------------------------------------------------------------------
# 输出小工具（与 iis_parse.py 同款，保持风格一致）
# --------------------------------------------------------------------------
def dwidth(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in s)


def pad(s: str, w: int, align="left") -> str:
    g = w - dwidth(s)
    if g <= 0:
        return s
    return (" " * g + s) if align == "right" else (s + " " * g)


def trunc(s: str, w: int) -> str:
    if dwidth(s) <= w:
        return s
    out, acc = "", 0
    for ch in s:
        acc += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if acc > w - 1:
            return out + "…"
        out += ch
    return out


def tbl(headers, rows, aligns=None, maxw=None) -> str:
    rows = [["" if c is None else str(c) for c in r] for r in rows]
    if maxw:
        for i, m in enumerate(maxw):
            if m:
                for r in rows:
                    if i < len(r):
                        r[i] = trunc(r[i], m)
    widths = [dwidth(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r[:len(widths)]):
            widths[i] = max(widths[i], dwidth(c))
    aligns = aligns or ["left"] * len(headers)

    def line(cells):
        return "  ".join(pad(c, widths[i], aligns[i] if i < len(aligns) else "left")
                         for i, c in enumerate(cells[:len(widths)]))

    return "\n".join([line(headers), "  ".join("-" * w for w in widths)] + [line(r) for r in rows])


def hr(title="", width=110) -> str:
    if not title:
        return "─" * width
    left = max((width - dwidth(title) - 2) // 2, 0)
    return "─" * left + f" {title} " + "─" * max(width - left - dwidth(title) - 2, 0)


# --------------------------------------------------------------------------
# 解析：HTML / CSV / TSV
# --------------------------------------------------------------------------
def _clean(s: str) -> str:
    s = html.unescape(s)
    s = s.replace("\u00a0", " ").replace("\r", " ").replace("\n", " ")
    return re.sub(r"\s+", " ", s).strip()


def parse_html_tables(text: str):
    """从 HTML 里抽出所有表格（返回 [(headers, rows)]）

    用 html.parser 而不是正则，能正确处理嵌套 <div class="cell"> 这类结构。
    """
    from html.parser import HTMLParser

    class T(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.tables = []
            self.cur = None
            self.row = None
            self.cell = None
            self.buf = []

        def handle_starttag(self, tag, attrs):
            if tag == "table":
                self.cur = {"rows": [], "head": []}
            elif self.cur is None:
                return
            elif tag == "tr":
                self.row = {"cells": [], "head": False}
            elif tag in ("td", "th"):
                if self.row is None:
                    self.row = {"cells": [], "head": False}
                if tag == "th":
                    self.row["head"] = True
                self.cell = True
                self.buf = []
            elif tag == "br" and self.cell:
                self.buf.append(" ")

        def handle_endtag(self, tag):
            if self.cur is None:
                return
            if tag in ("td", "th") and self.cell:
                self.row["cells"].append(_clean("".join(self.buf)))
                self.cell = None
            elif tag == "tr" and self.row is not None:
                if self.row["cells"]:
                    if self.row["head"]:
                        self.cur["head"] = self.row["cells"]
                    else:
                        self.cur["rows"].append(self.row["cells"])
                self.row = None
            elif tag == "table":
                self.tables.append(self.cur)
                self.cur = None

        def handle_data(self, data):
            if self.cell:
                self.buf.append(data)

    p = T()
    p.feed(text)
    out = []
    for t in p.tables:
        if t["rows"] or t["head"]:
            out.append((t["head"], t["rows"]))
    return out


def _pick_table(tables):
    """从多个表格中选出「数据表」，并配好表头。

    兼容两种常见导出：
      ① 表头与数据在同一个 <table>（普通 <table><thead><th>…<tbody><td>…）
      ② 表头与数据在**两个** <table>（Element-UI 的 el-table：
         el-table__header 表 + el-table__body 表）
    """
    if not tables:
        return [], []
    datas = [t for t in tables if t[1]]
    if not datas:
        datas = tables
    headers, rows = max(datas, key=lambda t: len(t[1]))

    if not headers:
        # ② 从另一个只有表头的表里借表头
        head_only = [t for t in tables if t[0] and not t[1]]
        if head_only:
            headers = max(head_only, key=lambda t: len(t[0]))[0]

    if headers:
        # 去掉空表头列（Element-UI 的 gutter 列）并对齐到数据列数
        n = max(len(r) for r in rows) if rows else len(headers)
        headers = (headers + [""] * n)[:n]
        if len(headers) == len(rows[0]) + 1 and headers[-1] == "":
            headers = headers[:-1]
    else:
        # 兜底：把第一行当表头
        headers, rows = rows[0], rows[1:]
    return headers, rows


def parse_csv_like(text: str):
    """自动识别分隔符，返回 (headers, rows)"""
    sample = text[:4096]
    delim = max([",", "\t", ";", "|"], key=lambda d: sample.count(d))
    rdr = csv.reader(io.StringIO(text), delimiter=delim)
    rows = [r for r in rdr if any(c.strip() for c in r)]
    if not rows:
        return [], []
    return rows[0], rows[1:]


def load_table(path: str):
    """读入任意支持格式，返回 (headers, rows)"""
    raw = open(path, "rb").read()
    for enc in ("utf-8-sig", "utf-8", "gb18030", "utf-16", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    else:
        raise SystemExit(f"[!] 无法解码 {path}")

    low = path.lower()
    if low.endswith((".htm", ".html", ".xhtml")) or text.lstrip()[:1] == "<":
        tables = parse_html_tables(text)
        if not tables:
            raise SystemExit("[!] HTML 里没有找到表格")
        return _pick_table(tables)
    return parse_csv_like(text)


# --------------------------------------------------------------------------
# 列识别 + 值解析
# --------------------------------------------------------------------------
def norm_header(h: str) -> str:
    return re.sub(r"[\s_\-]+", " ", h.strip().lower())


def map_columns(headers):
    """把表头映射成标准字段名；返回 {std_name: index}"""
    mapping = {}
    normed = [norm_header(h) for h in headers]
    for std, alias in ALIASES.items():
        for a in alias:
            na = norm_header(a)
            for i, h in enumerate(normed):
                if h == na and i not in mapping.values():
                    mapping[std] = i
                    break
            if std in mapping:
                break
    # 兜底：模糊包含匹配
    for std, alias in ALIASES.items():
        if std in mapping:
            continue
        for a in alias:
            na = norm_header(a)
            for i, h in enumerate(normed):
                if na in h and i not in mapping.values():
                    mapping[std] = i
                    break
            if std in mapping:
                break
    return mapping


def parse_time(s: str):
    s = (s or "").strip()
    if not s or s in ("-", "—"):
        return None
    s = re.sub(r"\s+", " ", s)
    if "." in s and s.count(":") >= 2:          # 去掉毫秒
        head, _, tail = s.partition(".")
        if tail.strip().isdigit() or tail.strip()[:6].isdigit():
            s = head
    for f in TIME_FORMATS:
        try:
            return datetime.strptime(s, f)
        except ValueError:
            continue
    # 纯数字（某些工具导出 Unix 时间戳）
    if s.isdigit() and len(s) in (10, 13):
        v = int(s[:10])
        return datetime.fromtimestamp(v)
    return None


def parse_size(s: str) -> int:
    s = (s or "").strip().replace(",", "")
    m = re.match(r"^([\d.]+)\s*([KMGTP]?)B?$", s, re.I)
    if not m:
        return 0
    v = float(m.group(1))
    unit = m.group(2).upper()
    mul = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3,
           "T": 1024 ** 4, "P": 1024 ** 5}[unit]
    return int(v * mul)


class Entry:
    __slots__ = ("name", "path", "size", "created", "modified", "mft", "raw")

    def __init__(self):
        self.name = self.path = ""
        self.size = 0
        self.created = self.modified = self.mft = None
        self.raw = {}

    @property
    def ext(self) -> str:
        return os.path.splitext(self.name)[1].lower()

    @property
    def dirname(self) -> str:
        # 必须用 ntpath：日志/mft 里是 Windows 路径，在 Linux 上 os.path 不认反斜杠
        return ntpath.dirname(self.path)

    def flags(self):
        """返回该条目的异常标记列表"""
        out = []
        if self.created and self.modified and self.modified < self.created:
            out.append("修改早于创建")
        if self.mft and self.modified and abs((self.mft - self.modified).total_seconds()) > 1:
            out.append("MFT≠修改")
        if self.ext in FLAG_EXT:
            out.append("可执行/脚本")
        low = (self.path or self.name).lower()
        if any(h in low for h in FLAG_DIR_HINT):
            out.append("敏感目录")
        return out


def build_entries(headers, rows):
    cmap = map_columns(headers)
    if "name" not in cmap and "path" not in cmap:
        raise SystemExit(
            f"[!] 无法识别列。表头是: {headers}\n"
            f"    请确认导出包含「名称/文件路径/创建时间」等列，或用 --columns 手动指定")
    out = []
    for r in rows:
        e = Entry()
        e.raw = dict(zip([str(i) for i in range(len(r))], r))
        if "name" in cmap and cmap["name"] < len(r):
            e.name = r[cmap["name"]]
        if "path" in cmap and cmap["path"] < len(r):
            e.path = r[cmap["path"]]
        if not e.path and e.name:
            e.path = e.name
        if not e.name:
            e.name = ntpath.basename(e.path)
        if "size" in cmap and cmap["size"] < len(r):
            e.size = parse_size(r[cmap["size"]])
        for std in ("created", "modified", "mft"):
            if std in cmap and cmap[std] < len(r):
                setattr(e, std, parse_time(r[cmap[std]]))
        out.append(e)
    return out


# --------------------------------------------------------------------------
# 过滤
# --------------------------------------------------------------------------
def make_filter(args):
    noise_re = [re.compile(p, re.I) for p in NOISE_PATTERNS] if args.noise else []
    path_re = re.compile(args.path, re.I) if args.path else None
    name_re = re.compile(args.name, re.I) if args.name else None
    exts = {x.lower() if x.startswith(".") else "." + x.lower()
            for x in (args.ext or [])}

    def ok(e: Entry):
        target = e.path or e.name
        if noise_re and any(r.search(target) for r in noise_re):
            return False
        if path_re and not path_re.search(target):
            return False
        if name_re and not name_re.search(e.name):
            return False
        if exts and e.ext not in exts:
            return False
        t = e.created or e.modified
        if args._since and t and t < args._since:
            return False
        if args._until and t and t > args._until:
            return False
        return True

    return ok


def sort_key(e: Entry, mode: str):
    if mode == "created":
        return e.created or e.modified or datetime.min
    if mode == "modified":
        return e.modified or e.created or datetime.min
    if mode == "mft":
        return e.mft or e.modified or datetime.min
    return e.created or e.modified or datetime.min


# --------------------------------------------------------------------------
# 子命令
# --------------------------------------------------------------------------
def cmd_timeline(args, entries):
    print(hr(f"时间线（按 {args.sort}）  共 {len(entries):,} 条"))
    rows = []
    for e in entries:
        fl = e.flags()
        rows.append([
            e.created.strftime("%m-%d %H:%M:%S") if e.created else "-",
            e.modified.strftime("%m-%d %H:%M:%S") if e.modified else "-",
            f"{e.size:,}" if e.size else "",
            trunc(e.path or e.name, args.width),
            "⚠ " + "/".join(fl) if fl else "",
        ])
    print(tbl(["创建", "修改", "字节", "路径", "标记"], rows,
              aligns=["left", "left", "right", "left", "left"],
              maxw=[0, 0, 0, args.width, 0]))


def cmd_anomaly(args, entries):
    """三时间不一致 = 最值得看的东西"""
    a1 = [e for e in entries if e.created and e.modified and e.modified < e.created]
    a2 = [e for e in entries
          if e.mft and e.modified and abs((e.mft - e.modified).total_seconds()) > 1
          and not (e.created and e.modified and e.modified < e.created)]

    print(hr(f"① 修改时间早于创建时间 —— 疑似「上传/复制进来」  {len(a1)} 条"))
    if a1:
        print(tbl(["名称", "创建", "修改", "差值", "路径"],
                  [[e.name,
                    e.created.strftime("%Y-%m-%d %H:%M:%S"),
                    e.modified.strftime("%Y-%m-%d %H:%M:%S"),
                    f"{(e.created - e.modified).total_seconds() / 60:+.1f} 分",
                    trunc(e.dirname, 60)] for e in sorted(a1, key=lambda x: x.created)[:args.top]],
                  aligns=["left", "left", "left", "right", "left"],
                  maxw=[26, 0, 0, 0, 60]))
    else:
        print("  （无）")

    print("\n" + hr(f"② MFT 修改时间 ≠ 内容修改时间 —— 疑似「改名/改属性/改时间戳」  {len(a2)} 条"))
    if a2:
        print(tbl(["名称", "修改", "MFT修改", "路径"],
                  [[e.name,
                    e.modified.strftime("%Y-%m-%d %H:%M:%S") if e.modified else "-",
                    e.mft.strftime("%Y-%m-%d %H:%M:%S") if e.mft else "-",
                    trunc(e.dirname, 60)] for e in sorted(a2, key=lambda x: x.mft or datetime.min)[:args.top]],
                  aligns=["left", "left", "left", "left"],
                  maxw=[26, 0, 0, 60]))
    else:
        print("  （无）")


def cmd_dir(args, entries):
    print(hr(f"按目录聚合  共 {len(entries):,} 条"))
    c = collections.Counter(e.dirname for e in entries)
    rows = []
    for d, n in c.most_common(args.top):
        if args.fold and len(d) > args.fold:
            d = "…" + d[-(args.fold - 1):]
        rows.append([n, d])
    print(tbl(["文件数", "目录"], [[f"{n:,}", d] for n, d in rows],
              aligns=["right", "left"]))


def cmd_ext(args, entries):
    print(hr(f"按扩展名聚合  共 {len(entries):,} 条"))
    c = collections.Counter(e.ext or "(无)" for e in entries)
    rows = [[k, f"{v:,}", f"{v * 100 / max(len(entries), 1):.1f}%"] for k, v in c.most_common(args.top)]
    print(tbl(["扩展名", "数量", "占比"], rows, aligns=["left", "right", "right"]))


def cmd_stats(args, entries):
    print(hr("概览"))
    print(f"  条目总数        : {len(entries):,}")
    ts = [e.created for e in entries if e.created]
    if ts:
        print(f"  FN 创建时间范围 : {min(ts)}  ~  {max(ts)}")
    tm = [e.modified for e in entries if e.modified]
    if tm:
        print(f"  修改时间范围    : {min(tm)}  ~  {max(tm)}")
    print(f"  总字节          : {sum(e.size for e in entries) / 1048576:,.1f} MB")

    a1 = sum(1 for e in entries if e.created and e.modified and e.modified < e.created)
    a2 = sum(1 for e in entries if e.mft and e.modified
             and abs((e.mft - e.modified).total_seconds()) > 1)
    print(f"  修改<创建       : {a1:,}")
    print(f"  MFT≠修改        : {a2:,}")

    print("\n" + hr("每小时落地计数（按 FN 创建时间）"))
    c = collections.Counter(e.created.strftime("%Y-%m-%d %H:00") for e in entries if e.created)
    if c:
        mx = max(c.values())
        rows = [[k, f"{n:,}", "█" * max(1, int(n / mx * 40))] for k, n in sorted(c.items())]
        print(tbl(["小时", "数量", ""], rows, aligns=["left", "right", "left"]))


def dump_csv(entries, mode):
    w = csv.writer(sys.stdout)
    w.writerow(["created", "modified", "mft", "size", "name", "path", "flags"])
    for e in entries:
        w.writerow([
            e.created.strftime("%Y-%m-%d %H:%M:%S") if e.created else "",
            e.modified.strftime("%Y-%m-%d %H:%M:%S") if e.modified else "",
            e.mft.strftime("%Y-%m-%d %H:%M:%S") if e.mft else "",
            e.size, e.name, e.path, "|".join(e.flags())])


def dump_json(entries):
    print(json.dumps([{
        "name": e.name, "path": e.path, "size": e.size,
        "created": e.created.isoformat(sep=" ") if e.created else None,
        "modified": e.modified.isoformat(sep=" ") if e.modified else None,
        "mft": e.mft.isoformat(sep=" ") if e.mft else None,
        "flags": e.flags(),
    } for e in entries], ensure_ascii=False, indent=2))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    S = argparse.SUPPRESS
    common.add_argument("-i", "--input", default=S, help="导出文件（HTML / CSV / TSV）")
    common.add_argument("--noise", action="store_true", default=S,
                        help="过滤系统噪音（Cortana/Defender/iconcache 等）")
    common.add_argument("--path", default=S, help="路径正则")
    common.add_argument("--name", default=S, help="文件名正则")
    common.add_argument("--ext", nargs="+", default=S, help="只保留这些扩展名，如 -ext .exe .aspx")
    common.add_argument("--since", default=S, help="起始时间 'YYYY-MM-DD HH:MM[:SS]'")
    common.add_argument("--until", default=S, help="结束时间")
    common.add_argument("--top", type=int, default=S, help="输出条数，默认 50")
    common.add_argument("--csv", action="store_true", default=S, help="输出 CSV")
    common.add_argument("--json", action="store_true", default=S, help="输出 JSON")

    p = argparse.ArgumentParser(
        description="文件落地时间线（$MFT）分析与异常标注",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="例：python3 mft_timeline.py anomaly -i 落地日志.html --noise",
        parents=[common])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("timeline", parents=[common], help="按时间排序的时间线")
    s.add_argument("--sort", choices=["created", "modified", "mft"], default="created")
    s.add_argument("--width", type=int, default=72, help="路径列宽，默认 72")
    s.set_defaults(func=cmd_timeline)

    sub.add_parser("anomaly", parents=[common],
                   help="只显示三时间不一致的可疑项（推荐先跑）").set_defaults(func=cmd_anomaly)

    s = sub.add_parser("dir", parents=[common], help="按目录聚合")
    s.add_argument("--fold", type=int, default=90, help="路径折叠长度，默认 90")
    s.set_defaults(func=cmd_dir)

    sub.add_parser("ext", parents=[common], help="按扩展名聚合").set_defaults(func=cmd_ext)
    sub.add_parser("stats", parents=[common], help="概览统计").set_defaults(func=cmd_stats)
    return p


COMMON_DEFAULTS = dict(input=None, noise=False, path=None, name=None, ext=None,
                       since=None, until=None, top=50, csv=False, json=False)


def main(argv=None):
    args = build_parser().parse_args(argv)
    for k, v in COMMON_DEFAULTS.items():
        if not hasattr(args, k):
            setattr(args, k, v)
    if not args.input:
        print("[!] 必须指定 -i/--input", file=sys.stderr)
        return 2
    if not os.path.isfile(args.input):
        print(f"[!] 文件不存在: {args.input}", file=sys.stderr)
        return 2

    for attr, key in (("since", "_since"), ("until", "_until")):
        v = getattr(args, attr)
        if v:
            dt = parse_time(v)
            if not dt:
                print(f"[!] 时间格式无法识别: {v}", file=sys.stderr)
                return 2
            setattr(args, key, dt)
        else:
            setattr(args, key, None)

    headers, rows = load_table(args.input)
    entries = build_entries(headers, rows)
    ok = make_filter(args)
    entries = [e for e in entries if ok(e)]
    entries.sort(key=lambda e: sort_key(e, getattr(args, "sort", "created")))

    if args.csv:
        dump_csv(entries, getattr(args, "sort", "created"))
        return 0
    if args.json:
        dump_json(entries)
        return 0

    if not entries:
        print("[!] 过滤后没有记录（试试去掉 --noise / --path / --since）", file=sys.stderr)
        return 1

    args.func(args, entries)
    return 0


if __name__ == "__main__":
    sys.exit(main())
