# -*- coding: utf-8 -*-
"""URL 归一化：反复解码到不动点（最多 5 层），用于暴露多重编码绕过。

review 修正版（v2）。v1 由 codex agent 生成，问题与修正见 review/REVIEW.md。
"""
from urllib.parse import unquote, unquote_to_bytes

MAX_ITERS = 5  # 解码层数上限：超过 5 层的编码视为异常，不再继续解


def _decode_once(s: str) -> str:
    """解一层：优先按 UTF-8 严格解码；非法字节回退到逐字节 latin-1，避免吞掉攻击特征。"""
    try:
        return unquote(s, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return unquote_to_bytes(s).decode("latin-1")


def url_normalize(s: str) -> str:
    """把 URL 路径反复解码直到不动点，最后统一小写。任何输入都不抛异常。"""
    if not isinstance(s, str):
        s = str(s)
    current = s
    for _ in range(MAX_ITERS):
        decoded = _decode_once(current)
        if decoded == current:
            break
        current = decoded
    return current.lower()
