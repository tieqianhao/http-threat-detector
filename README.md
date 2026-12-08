# HTTP 威胁请求检测器 · W5 mini-project

从 pcap 提取 HTTP 请求 → 特征（路径模式 / UA 异常 / 请求频率 / 可疑参数）→ 规则 + 打分制判定 → Markdown 检测报告（谁 / 何时 / 什么行为 / 置信度 / 可能的误报）。

```
pcap --(tshark extract)--> 统一 CSV --(rules + score)--> 按源 IP 聚合 --> .md 报告
```

## 目录

```
http-threat-detector/
├── README.md                 # 本文件（复现步骤）
├── TASKS.md                  # 需求拆解（agent 协作练习：拆小任务）
├── FALSE_POSITIVES.md        # ≥5 条误报原因分析（任务卡④重点）
├── review/
│   ├── REVIEW.md             # 逐行审查 agent 生成代码的记录
│   ├── agent_v1_normalize.py     # codex exec 原始产出（含错误断言）
│   └── agent_v1_test_normalize.py
├── src/
│   ├── detector.py           # 提取 / 特征 / 规则 / 打分 / 报告（主程序）
│   └── normalize.py          # URL 归一化到不动点（review 修正版 v2）
├── tests/                    # 20 个 unittest
├── reports/                  # 3 份 Markdown 检测报告
├── data/                     # 3 份 pcap + 提取产物 CSV
└── tools/                    # Suricata / Zeek 交叉验证脚本与规则
```

## 环境

- Python 3.10+（仅标准库）、Wireshark/tshark 4.6.4（`D:\Wireshark\tshark.exe`）
- 可选：WSL Ubuntu 24.04 + Zeek 9.0.2 / Suricata 7.0.3（交叉验证）、Codex CLI 0.174.0（agent 协作）

## 三份恶意样本（任务卡①）

| # | 样本 | 来源 | 大小 | 主要恶意行为 |
| --- | --- | --- | --- | --- |
| S1 | `mta1-clickfix-netsupport-rat.pcap` | MTA 2026/11/16 | 30,017,024 B | ClickFix 落地页 → NetSupport RAT C2 心跳（320 次 POST /fakeurl.htm，443 端口明文 HTTP） |
| S2 | `mta2-seven-days-scans.pcap` | MTA 2026/10/22 | 45,624,205 B | 7 天 10,743 条请求、962 个源 IP、凭据文件探测 + 双重编码路径穿越 |
| S3 | `2026-12-04-...pcap` | MTA 2026/12/04（本次新下载） | 59,589,792 B | 七天扫描/探测流量（本项目的 tshark 提取链在这份上实跑） |

第 3 份下载与解压：

```bash
curl -L -o data/2026-12-04.pcap.zip \
  https://www.malware-traffic-analysis.net/2026/12/04/2026-12-04-seven-days-of-scans-and-probes-and-traffic-hitting-my-web-server.pcap.zip
python -c "import zipfile; zipfile.ZipFile('data/2026-12-04.pcap.zip').extractall('data', pwd=b'infected_20261204')"
# 口令规则：infected_YYYYMMDD（见 MTA about 页）；慢速代理可用 aria2c -x16 并发
```

**诚实说明（为什么 S1/S2 的 CSV 是复用的）**：W3 已用 `extract_http.py` 从这两份 pcap 提取出 `mta1-http.csv` / `mta2-http.csv`，且实测 S2 全量重解析需 9 分 40 秒。W3 笔记的结论就是「同一份数据不该解析两遍」，所以本项目直接复用；S3 用 `detector.py extract` 真实跑 tshark 提取链。
**实测修正**：一开始推测「443 明文 HTTP 需要 `--decode-as`」，本机实测不成立——tshark 4.6.4 对 S1 默认即解出 **348 条** `http.request`，加 `-d tcp.port==443,http` 仍是 348 条，与 W3 CSV 的 348 条数据行逐条对齐。W4 里「有状态引擎漏检」针对的是缺握手的 midstream 流，与这里的端口解码不是同一件事；R8 作为「端口混淆」弱特征依然成立。推论必须实跑验证，这也是本项目交叉验证环节的意义。

## 复现步骤

```bash
cd http-threat-detector

# 1) 验收：20 个单测
python -m unittest discover -s tests -q

# 2) 从 pcap 提取 HTTP 请求（tshark；443 明文加 --decode-as）
python src/detector.py extract --pcap data/2026-12-04-...pcap --out data/mta3-http.csv
python src/detector.py extract --pcap data/mta1-...pcap --out data/mta1-tshark.csv \
    --decode-as "tcp.port==443,http"

# 3) 生成三份检测报告（谁/何时/什么行为/置信度/可能的误报）
python src/detector.py analyze --csv data/mta1-http.csv --out reports/S1-clickfix-rat.md --title "S1 ClickFix → NetSupport RAT"
python src/detector.py analyze --csv data/mta2-http.csv --out reports/S2-seven-days-scans.md --title "S2 七天扫描与探测"
python src/detector.py analyze --csv data/mta3-http.csv --out reports/S3-2026-12-04-scans.md --title "S3 2026-12-04 扫描流量"

# 4) 查看规则集与权重
python src/detector.py rules
```

## 规则与打分（任务卡②）

| 规则 | 权重 | 特征 |
| --- | --- | --- |
| R1 路径穿越/编码绕过 | 35 | 归一化后 `../`，含 `%%32%65` 双重编码 |
| R2 敏感文件探测 | 25 | `.env` / `.git/config` / `.aws/credentials` |
| R3 注入与命令执行 | 40 | `union select` / `<script` / `php://filter` / `;cat` |
| R4 可疑参数 | 20 | `cmd/exec/file/url` 键、超长值、Base64 样串 |
| R5 UA 异常 | 15 | 空 UA、sqlmap/curl/python-requests 等工具 UA |
| R6 高频扫描 | 20 | 单 IP ≥200 请求或 404 占比 ≥80% |
| R7 C2 心跳节律 | 45 | 固定 URI + 中位间隔 30–120s + 变异系数 <0.35 |
| R8 非标准端口明文 HTTP | 30 | 443 端口上的明文 GET/POST |

置信度：≥70 高 / 40–69 中 / 20–39 低 / <20 忽略。**任何单条规则都达不到「高」**，必须多规则叠加——这是压制误报的核心设计，详见 `FALSE_POSITIVES.md`。

## agent 协作练习（任务卡③）

- `TASKS.md`：把 mini-project 拆成 8 个可验证小任务。
- 只让 agent 做 T3：`codex exec -s workspace-write` 生成 `src/normalize.py` + 5 个单测。
- `review/REVIEW.md`：逐行审查，发现 **agent 把 `%%32%65` 的解码结果写错成 `..`（实为 `.`）**、用 `errors="replace"` 吞掉畸形字节、mock 耦合、导入路径不成立等 5 个问题，修正后单测扩到 8 个（全部单测 20 个）。
- 结论：agent 生成骨架可以加速，但断言必须本机实跑验证。

## 交叉验证（W2–W4 全部积累）

```bash
# tshark 无状态基准
tshark -r data/mta1-clickfix-netsupport-rat.pcap -Y http.request | wc -l

# Suricata（WSL）：自定义规则检测 UA / .env / 心跳 URI
suricata -c tools/suricata.yaml -S tools/w5.rules -r data/mta1-...pcap -l tools/logs
cat tools/logs/fast.log

# Zeek（WSL）：http.log 与 detector 输出按 ts 对照
/opt/zeek/bin/zeek -r data/mta1-...pcap
```

## 面试 10 分钟提纲

1. **30 秒**：三份 MTA 真实恶意流量，检测器把「提取→特征→打分→报告」做成一条可复现链。
2. **2 分钟**：为什么先归一化（`%%32%65` 与 `../` 同义），为什么是打分制而不是命中即告警。
3. **2 分钟**：R7 心跳判据（固定 URI + 等间隔 + 恒定体长）与 NetSupport RAT 的 320 次 / 60.1s 实证。
4. **2 分钟**：误报分析——FP-7 健康检查与 C2 同形，单规则封顶 45 分、必须叠加证据。
5. **2 分钟**：W4 的引擎可见性差异（tshark / Zeek / Suricata 对同一 pcap 结论不同）如何影响了本项目的输入层设计。
6. **1 分钟**：Raven 误报研究 0.189 → 0.044 与本项目「归一化 + 上下文 + 打分」的同构关系。

## GitHub 仓库

公开地址：<https://github.com/tieqianhao/http-threat-detector>（`main` 分支）。

仓库含全部源码、20 个单测、3 份检测报告、逐行 review 记录、8 条误报分析与六方交叉验证记录。约 134 MB 的原始 pcap 按 `.gitignore` 排除，可按「数据准备」一节的 URL 自行下载复现。推送状态与凭据处理说明见 `PUSH.md`。
