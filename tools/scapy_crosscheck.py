# -*- coding: utf-8 -*-
"""scapy 逐包复核:数 443 端口上的明文 HTTP POST 心跳（默认全量）。"""
import sys
from scapy.all import PcapReader, TCP, Raw

path = sys.argv[1]
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 999999
seen = beacons = plain_http = 0
methods = {}
for i, pkt in enumerate(PcapReader(path)):
    if i >= limit:
        break
    seen += 1
    if TCP not in pkt or Raw not in pkt:
        continue
    payload = bytes(pkt[Raw].load)
    if not payload:
        continue
    head = payload.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
    for m in (b"GET ", b"POST ", b"HEAD "):
        if head.startswith(m):
            plain_http += 1
            methods[m.decode().strip()] = methods.get(m.decode().strip(), 0) + 1
            break
    if pkt[TCP].dport == 443 and payload.startswith(b"POST ") and b"/fakeurl.htm" in payload:
        beacons += 1
print(f"扫描前 {seen} 个包")
print(f"443 或非标端口上的明文 HTTP 请求: {plain_http} 条 {methods}")
print(f"其中 POST /fakeurl.htm 心跳(目的端口 443): {beacons} 条")
print("(与 detector 的 R7/R8 判定、W3 心跳复核互为印证)")
