#!/usr/bin/env python3
"""H8/300H 反汇编清单浏览器（多机型通用）。

读取 objdump 风格的反汇编文本，合并被续行拆开的 >4 字节指令，提供
show / find / ctx 三个查询子命令。机型差异只体现在反汇编文本路径上，
可用位置参数、``--disasm`` 或环境变量 ``YAESU_DISASM`` 指定。

用法::

    python3 h8.py --disasm disasm/main.txt show 0x19598 0x19600
    python3 h8.py --disasm disasm/main.txt find "mov.l #0x19598"
    python3 h8.py --disasm disasm/main.txt ctx 0x192DE 8 12
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

# 地址 + 冒号 + 机器码 + 可选的制表符和汇编文本
LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]{3,16}):\s*([0-9a-fA-F ]*?)\s*(?:\t(.*))?$"
)

DEFAULT_PATH = os.environ.get("YAESU_DISASM", "")


def load(path: Path):
    """Load instructions and merge continuation lines."""
    ins = []
    cur = None
    with Path(path).open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE_RE.match(line.rstrip("\r\n"))
            if not m:
                continue
            addr = int(m.group(1), 16)
            by = m.group(2).strip()
            mn = (m.group(3) or "").strip()
            if mn:
                if cur is not None:
                    ins.append(cur)
                cur = [addr, by, mn]
            elif cur is not None and by:
                # 续行：将机器码追加到上一条指令
                cur[1] = (cur[1] + " " + by).strip()
    if cur is not None:
        ins.append(cur)
    return ins


def show(ins, a, b):
    for i in ins:
        if a <= i[0] < b:
            print(f"  {i[0]:6x}:  {i[1]:<22} {i[2]}")
    print()


def find(ins, pat, limit=200):
    try:
        rx = re.compile(pat, re.IGNORECASE)
    except re.error as exc:
        print(f"无效的正则表达式: {exc}", file=sys.stderr)
        return 2
    n = 0
    for i in ins:
        if rx.search(i[2]):
            print(f"  {i[0]:6x}:  {i[1]:<22} {i[2]}")
            n += 1
            if n >= limit:
                break
    print(f"  [{n} shown]")
    return 0


def ctx(ins, addr, before=0, after=0):
    idx = next((k for k, i in enumerate(ins) if i[0] == addr), None)
    if idx is None:
        print(f"  no instruction at {addr:x}")
        return 0
    start = max(0, idx - before)
    end = min(len(ins), idx + after + 1)
    for k in range(start, end):
        mark = ">>" if k == idx else "  "
        print(f"{mark}{ins[k][0]:6x}:  {ins[k][1]:<22} {ins[k][2]}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(description="H8/300H 反汇编清单浏览器")
    p.add_argument("--disasm", type=Path, default=None,
                   help="反汇编文本；默认取环境变量 YAESU_DISASM")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("show", help="打印 [START, END) 区间的指令")
    s.add_argument("start", type=lambda x: int(x, 0))
    s.add_argument("end", type=lambda x: int(x, 0))
    f = sub.add_parser("find", help="按正则搜索指令")
    f.add_argument("pattern")
    f.add_argument("limit", type=int, nargs="?", default=200)
    c = sub.add_parser("ctx", help="打印地址附近的指令")
    c.add_argument("address", type=lambda x: int(x, 0))
    c.add_argument("before", type=int, nargs="?", default=0)
    c.add_argument("after", type=int, nargs="?", default=0)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    path = args.disasm or (Path(DEFAULT_PATH) if DEFAULT_PATH else None)
    if path is None:
        print("需要 --disasm 或环境变量 YAESU_DISASM", file=sys.stderr)
        return 2
    if not path.exists():
        print(f"反汇编文件不存在: {path}", file=sys.stderr)
        return 2
    ins = load(path)
    if args.cmd == "show":
        show(ins, args.start, args.end)
        return 0
    if args.cmd == "find":
        return find(ins, args.pattern, args.limit)
    return ctx(ins, args.address, args.before, args.after)


if __name__ == "__main__":
    sys.exit(main())
