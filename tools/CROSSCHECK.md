# 交叉验证记录：同一份 S1 pcap，六种视角

> 样本：`data/mta1-clickfix-netsupport-rat.pcap`（MTA 2026/11/16，30,269 包）
> 目的：验证检测器输入层与判定层不是「自说自话」，结论能被 W2–W4 的独立工具复现。

| 工具 / 视角 | 命令 | 实测数字 | 说明 |
| --- | --- | --- | --- |
| tshark 4.6.4（无状态解码） | `tshark -r S1 -Y http.request \| wc -l` | **348** | 加 `-d tcp.port==443,http` 仍为 348；与 W3 CSV 348 行数据逐条对齐 |
| W3 `extract_http.py`（自研重组器） | 已产出 `data/mta1-http.csv` | **348** | 检测器输入；处理乱序/重传与 absolute-form URI |
| scapy 2.8.0（逐包看载荷） | `tools/scapy_crosscheck.py`（全量 30,269 包） | **348** = 28 GET + 320 POST | 其中 320 条 `POST /fakeurl.htm` 发往 443 端口 |
| Zeek 9.0.2（半有状态） | `/opt/zeek/bin/zeek -r S1` → `http.log` | **348** 条 HTTP 记录 / 335 条 conn | 与 tshark 一致；另产出 dns/files/ssl/ocsp 等 8 类日志 |
| Suricata 7.0.3（有状态规则） | `w5.rules` rev:2 → `fast.log` | **320** 条命中 | rev:1 曾 **0 命中**：把心跳写成 `POST /fakeurl.htm`，而真实载荷是 `POST http://93.152.209.36/fakeurl.htm` |
| 本检测器（打分制） | `analyze --csv data/mta1-http.csv` | **95 分 / 高置信度** | R6+R7+R8 叠加；心跳判据 320 次 / 中位 60.1s / 变异系数 0.096 |
| W3 心跳复核（`heartbeat.py`） | 从 CSV 重算 | 320 次 / 5h16.7m / 中位 60.1s | 与检测器 R7 判据一致 |

## 三个值得写进面试的发现

1. **输入可信**：tshark、Zeek、W3 重组器、scapy 四个独立实现都数出 348 条 HTTP 请求，说明检测器不是基于一份可疑的私有解析结果。
2. **规则写法会漏检（W4 续篇）**：Suricata rev:1 的 0 命中不是引擎坏了，而是 `content` 假设了 origin-form URI。恶意流量常用 absolute-form（`POST http://host/path`），**精确串匹配的前提假设就是误报/漏报的来源**；改成匹配 URI 片段后立刻命中 320 条。
3. **可见性差异有边界**：W4 记录的是「缺三次握手的 midstream 流」导致 Zeek/Suricata 少看 1 条；本次 S1 的流完整，四个引擎数量全部对齐。这说明**差异来自流完整性假设，不是工具好坏**——把结论适用范围说清楚，比背结论更重要。

## 复现

```bash
# tshark 基准
tshark -r data/mta1-clickfix-netsupport-rat.pcap -Y http.request | wc -l
# scapy 逐包
python tools/scapy_crosscheck.py data/mta1-clickfix-netsupport-rat.pcap
# Suricata / Zeek（WSL 侧脚本）
bash /mnt/c/temp/wshots/w5_suricata_run.sh
bash /mnt/c/temp/wshots/w5_zeek_run.sh
```
