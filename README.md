# seido-emergency-pack
零依赖（Python 3.8+ 标准库），Linux / macOS / Windows 通用，直接 `python3 xxx.py` 跑。

| 工具 | 用途 |
|---|---|
| `iis_parse.py` | **IIS 日志**一键分析：UA 分人机、热点 URI、流量统计、慢请求、异常体检 |
| `mft_timeline.py` | **文件落地日志（$MFT）**分析：时间线、三时间异常标注、目录/扩展名聚合 |
| `decrypt_mkpasswd.py` | 星科中醫雲（MKWAS）`mk_login.Passwd/Passwd2` 离线解密（**仅用于本次事件取证**） |

> 三个脚本都只读输入、不改原文件；除 `decrypt_mkpasswd.py` 外均无业务耦合，可直接复用。

---

## 一、iis_parse.py

### 设计思路

分析 IIS 日志的顺序应该是固定的五步，脚本的子命令就是按这个顺序排的：

```
summary  → 全局有多大、谁在打
ua       → 第一刀：把人（浏览器）和工具（curl/python）分开，定位攻击窗口
uri      → 第二刀：找不该出现的页面
grep     → 第三刀：解码看具体载荷
bytes    → 第四刀：量化外传了多少
weird    → 兜底：把常见异常一次性体检
```

### 用法

```bash
# 0) 帮助
python3 iis_parse.py -h

# 1) 全局概览（时间范围 / 总请求 / Top IP / Top URI / 状态码 / UA）
python3 iis_parse.py summary -i LogFiles/ --tz +8

# 2) 按天看 UA 类型 —— 最快定位攻击窗口
python3 iis_parse.py ua -i LogFiles/W3SVC3/ --tz +8

# 3) 热点 URI（默认过滤静态资源）
python3 iis_parse.py uri -i LogFiles/W3SVC3/ --top 30

# 4) 按小时看节奏（机器节奏 vs 人节奏）
python3 iis_parse.py timeline -i LogFiles/W3SVC3/ --bucket hour --tz +8

# 5) 抓某个页面并解码参数
python3 iis_parse.py grep -i LogFiles/ \
        --uri 'Doctor_List' --query 'DECLARE' --decode --top 50 --query-width 120

# 6) 流量（哪个 URL 传出去多少）
python3 iis_parse.py bytes -i LogFiles/ --uri 'MCS02F011' --by-ip

# 7) 慢请求 / 大响应
python3 iis_parse.py slow -i LogFiles/ --min-ms 30000
python3 iis_parse.py big  -i LogFiles/ --min-kb 100

# 8) 扫描/爆破特征
python3 iis_parse.py scan -i LogFiles/ --min-uri 100

# 9) 一键体检（推荐第一次就跑这个）
python3 iis_parse.py weird -i LogFiles/ --tz +8
```

### 通用参数

| 参数 | 说明 |
|---|---|
| `-i / --input` | 文件、目录（递归）、glob，可给多个 |
| `--tz +8` | 日志是 UTC，中国区显示时加 8 |
| `--since` / `--until` | 时间窗（按 `--tz` 换算后的时间） |
| `--ip` / `--ua` / `--uri` / `--query` | 正则过滤 |
| `--method` / `--status` | 如 `POST` / `4`（前缀匹配） |
| `--decode` | 输出前先 URL 解码（看注入载荷必备） |
| `--top N` | 输出条数，默认 20 |
| `--json` | 输出 JSON，便于二次处理 |

### 关键设计点（为什么这样写）

1. **自动读 `#Fields:`** —— 不同站点/不同配置的字段顺序不一样，硬编码会全部错位
2. **处理 query 里的裸空格** —— 攻击者常常不编码直接发 SQL，`split()` 会把一条日志拆断；脚本会把溢出部分合并回 `query`
3. **`sc-bytes`/`cs-bytes` 数值化** —— 流量只能靠它算，不能靠"请求数"
4. **UA 分类器** —— `curl/wget/python/go/java/powershell/scanner/lib` 八类，一眼看出工具
5. **中文宽度对齐** —— 不改字体也能看表

---

## 二、mft_timeline.py

### 设计思路

取证工具导出的文件列表带 **三个时间**，分析的重点不是"有什么文件"，而是**三个时间之间的关系**：

| 现象 | 含义 |
|---|---|
| `修改时间 < 创建时间` | 从外部复制/上传进来（保留了源文件 mtime）← **最常见的上传痕迹** |
| `MFT修改 ≠ 修改时间` | 出现过改名/改属性/或**时间戳被改**（反取证） |
| 三者完全一致 | 一次性生成的小文件（探针、脚本产物） |
| 创建了但后续无变化 | 落地后没被再动过 |

所以脚本的第一个推荐子命令就是 `anomaly`。

### 用法

```bash
# 1) 先体检（推荐）
python3 mft_timeline.py anomaly -i 落地日志.html --noise

# 2) 概览 + 每小时落地计数（看攻击节奏）
python3 mft_timeline.py stats -i 落地日志.html --noise

# 3) 时间线（默认按 FN 创建时间）
python3 mft_timeline.py timeline -i 落地日志.html --noise --width 80

# 4) 只看某个目录 / 某个时间窗
python3 mft_timeline.py timeline -i 落地日志.html --path 'cloud_web' --noise
python3 mft_timeline.py timeline -i 落地日志.html \
        --since '2026-11-28 10:00' --until '2026-11-28 12:00' --noise

# 5) 目录 / 扩展名聚合
python3 mft_timeline.py dir -i 落地日志.html --noise --top 10 --fold 70
python3 mft_timeline.py ext -i 落地日志.html --noise --top 15

# 6) 导出（给时间线工具 / Excel）
python3 mft_timeline.py timeline -i 落地日志.html --csv  > timeline.csv
python3 mft_timeline.py timeline -i 落地日志.html --json > timeline.json
```

### 支持输入

- 取证工具导出的 **HTML 表格**
  - 兼容 Element-UI 那种「表头和数据在两个 `<table>`」的导出（很常见）
  - 兼容普通 `<table><thead><th>` 导出
- **CSV / TSV / 分号 / 竖线**（自动识别分隔符）
- 表头**顺序随意**，中英文都能认（见 `ALIASES`）

### 列名映射（可自行扩充）

```
名称   ← 名称 / 文件名 / name / filename
路径   ← 文件路径 / 路径 / path / fullpath
大小   ← 大小 / size
创建   ← FN创建时间 / 创建时间 / created / birth
修改   ← 修改时间 / modified / mtime / last write
MFT    ← MFT修改时间 / mft change / entry modified
```

> 如果导出格式不标准，改 `ALIASES` 里加一个别名即可，不用改解析逻辑。

### 标记说明

`timeline` 的「标记」列会自动打上：

| 标记 | 触发条件 |
|---|---|
| `修改早于创建` | 上传/复制痕迹 |
| `MFT≠修改` | 改名/改属性/改时间戳 |
| `可执行/脚本` | `.exe .dll .aspx .ps1 .bat .b64 .cs .config …` |
| `敏感目录` | `\Temp\ \tmp\ \inetpub\ wwwroot \Bin\ App_Code \uploads\` 等 |

---

## 三、常见坑

| 坑 | 说明 |
|---|---|
| 时区 | IIS 日志是 **UTC**，文件系统是**本地**。`--tz +8` 只影响显示，不改原数据 |
| 大文件 | 227,935 行约 3 秒；百万行级别建议先 `--uri` 过滤再跑 |
| `-i` 位置 | 支持 `-i X cmd` 和 `cmd -i X` 两种写法 |
| HTML 导出被截断 | 如果导出工具有行数上限（如 1000/2000），**导出的起点就是截断点，不是事件起点** |
| Windows 路径 | 脚本内部用 `ntpath`，在 Linux 上也能正确处理 `C:\...` |
| 修改时间早于创建 | 也可能是正常的"安装包解压"，要结合路径和扩展名判断 |

---

## 四、建议的固定工作流

```
① iis_parse.py summary            → 事件规模
② iis_parse.py ua                 → 攻击窗口（哪几天出现 curl/python）
③ mft_timeline.py stats           → 主机侧落地节奏，与②对齐
④ iis_parse.py uri + weird        → 可疑页面
⑤ iis_parse.py grep --decode      → 具体载荷
⑥ mft_timeline.py anomaly         → 上传/时间戳异常文件
⑦ mft_timeline.py timeline        → 围绕关键时间点（±10 分钟）拉完整时间线
⑧ iis_parse.py bytes              → 量化外传
```

第 ② 和 ③ 对齐上，攻击时间线就成形了；⑤ 和 ⑥ 决定攻击手法；⑧ 决定影响面。

---
