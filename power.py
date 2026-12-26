#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Yaesu 功率控制 CAT 工具（多机型：FT-891 / FTDX10）。

两层能力，均由机型 profile 驱动：

* **功率档位**：改 ``FRAM`` 配置字节（``power.config_pair+1``）的 bit 掩码
  ``power.class_mask``。两机一致：0x18=100W / 0x00=50W / 0x08=20W / 0x10=10W。
  写入后需整机断电重开才生效。
* **每频段 RF / 面板 MAX POWER**（仅声明了 ``power.limits`` 的机型，如 FTDX10）：
  ``set-power`` 选档并把各频段 RF(``rf_addr``)/MAX(``max_addr``) 夹到该档区间内；
  有效上限 = min(RF, MAX)。

FT-710 的功率模型不同（区域 ID → 上限表、``PC`` 命令），保留在其工程目录，
不并入本工具。（本文件自包含串口实现，不依赖其它共享模块。）

所有写操作默认只预览；须显式 ``--apply``，并在写入前做 FRAM 魔数/初始化标志
校验（``--force`` 可跳过）。
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

# ---------------------------------------------------------------- 机型常量
MODELS = {'ft891': {'name': 'Yaesu FT-891 (MAIN AH065_M_V0110)',
           'power': {'config_pair': 6,
                     'class_mask': 24,
                     'levels': {'0x18': 100, '0x00': 50, '0x08': 20, '0x10': 10},
                     'magic': ['0x0002', '0x0004'],
                     'magic_value': 'A55A',
                     'init_flag_addr': '0x0008',
                     'init_flag': 165,
                     'max_w': 100,
                     've_magic': 'RAH065H'},
           'serial': {},
           'fram': {'size': 32768}},
 'ftdx10': {'name': 'Yaesu FTDX10 (MAIN V01-15)',
            'power': {'config_pair': 6,
                      'class_mask': 24,
                      'levels': {'0x18': 100, '0x00': 50, '0x08': 20, '0x10': 10},
                      'magic': ['0x0002', '0x0004'],
                      'magic_value': 'A55A',
                      'init_flag_addr': '0x0008',
                      'init_flag': 165,
                      'max_w': 100,
                      've_magic': 'RAH076H',
                      'limits': {'rf_addr': '0x0335',
                                 'max_addr': '0x046A',
                                 'bands': ['HF', '50M', '70M', 'AM'],
                                 'ranges': {'0x18': [[5, 100], [5, 100], [5, 50], [5, 25]],
                                            '0x00': [[5, 50], [5, 50], [5, 50], [5, 25]],
                                            '0x08': [[5, 10], [5, 20], [5, 20], [5, 20]],
                                            '0x10': [[5, 10], [5, 10], [5, 10], [5, 10]]},
                                 'defaults': {'0x18': [100, 100, 50, 25],
                                              '0x00': [50, 50, 50, 25],
                                              '0x08': [10, 20, 20, 20],
                                              '0x10': [10, 10, 10, 10]}}},
            'serial': {},
            'fram': {'size': 32768}}}


def add_model_argument(parser, default=None):
    parser.add_argument("--model", "-m", default=default, choices=sorted(MODELS),
                        help="机型：" + "/".join(sorted(MODELS)))
    return parser


def get_model(model_id):
    try:
        return MODELS[model_id]
    except KeyError:
        raise SystemExit(f"未知机型 {model_id!r}；可用：{', '.join(sorted(MODELS))}")


# ---------------------------------------------------------------- 串口/CAT 传输
"""最小 8N2 CAT 链路：SPR 成对读 / SPW 成对写（地址上界 0x8000）。"""

try:
    import serial
except ImportError:  # pragma: no cover
    serial = None


DEFAULT_FRAM_SIZE = 0x8000


class CatError(RuntimeError):
    pass


def sp_frame(body: bytes) -> bytes:
    head = b"SP" + body
    return head + bytes([sum(head) & 0xFF]) + b";"


def parse_spr_reply(r: bytes, addr: int) -> bytes:
    if len(r) != 9 or r[0:3] != b"SPR" or r[8:9] != b";":
        raise CatError(f"SPR 应答异常: {r.hex(' ') if r else '(空)'}")
    if r[3:5] != addr.to_bytes(2, "big"):
        raise CatError("SPR 回显地址不符")
    if r[7] != (sum(r[0:7]) & 0xFF):
        raise CatError("SPR 应答校验错")
    return bytes(r[5:7])


class Cat:
    """一条 8N2 的 Yaesu CAT 链路。"""

    def __init__(self, port: str, baud: int, timeout: float = 0.8,
                 stop_bits: int = 2, fram_size: int = DEFAULT_FRAM_SIZE):
        if serial is None:
            raise CatError("需要 pyserial：pip install pyserial")
        self.ser = serial.Serial(port=port, baudrate=baud, bytesize=8,
                                 parity="N", stopbits=stop_bits, timeout=timeout)
        self.fram_size = fram_size
        self.quiet = False

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _raw(self, frame: bytes, expect: int = 0, wait: float = 0.12) -> bytes:
        self.ser.reset_input_buffer()
        self.ser.write(frame)
        time.sleep(wait)
        n = max(expect, self.ser.in_waiting)
        data = self.ser.read(n) if n else b""
        if not self.quiet:
            print(f"    -> {frame.hex(' ')}")
            print(f"    <- {data.hex(' ') if data else '(无回包)'}")
        return data

    # ------------------------------------------------------------ FRAM 访问
    def _check(self, addr: int, n: int = 1) -> None:
        if not 0 <= addr or addr + n > self.fram_size:
            raise CatError(f"FRAM 地址越界: 0x{addr:04X}+{n} > 0x{self.fram_size:04X}")

    def spr(self, addr: int) -> bytes:
        self._check(addr, 2)
        return parse_spr_reply(
            self._raw(sp_frame(b"R" + addr.to_bytes(2, "big")), expect=9), addr)

    def spw_pair(self, addr: int, d0: int, d1: int) -> None:
        self._check(addr, 2)
        r = self._raw(sp_frame(b"W" + addr.to_bytes(2, "big") + bytes([d0, d1])),
                      expect=2)
        if r != b"A;":
            raise CatError(f"SPW 应答不是 A; ：{r.hex(' ') if r else '(空)'}")

    def read_bytes(self, addr: int, n: int) -> bytes:
        out, a = bytearray(), addr
        while len(out) < n:
            out += self.spr(a)
            a += 2
        return bytes(out[:n])

    def write_bytes(self, addr: int, data: bytes, readback: bool = True) -> None:
        """成对写；地址为奇数长度时把末尾补成一对（读回保留）。"""
        for i in range(0, len(data), 2):
            pair = data[i:i + 2]
            a = addr + i
            if len(pair) == 2:
                self.spw_pair(a, pair[0], pair[1])
            else:  # 单字节：读-改-写
                cur = self.spr(a)
                self.spw_pair(a, pair[0], cur[1])
        if readback:
            back = self.read_bytes(addr, len(data))
            if back != data:
                raise CatError(f"回读不一致：写入 {data.hex(' ')}，回读 {back.hex(' ')}")

    def ve_probe(self, magic: str) -> str:
        return self._raw(b"VE" + magic.encode() + b";", expect=0).decode("ascii", "replace")


def check_identity(cat, magic_addrs, magic, init_flag_addr=None, init_flag=None):
    bad = []
    for addr in magic_addrs:
        v = cat.read_bytes(addr, len(magic))
        if v != magic:
            bad.append(f"0x{addr:04X}={v.hex(' ')}")
    if init_flag_addr is not None:
        init = cat.read_bytes(init_flag_addr, 1)[0]
        if init != init_flag:
            bad.append(f"初始化标志 FRAM[0x{init_flag_addr:04X}]=0x{init:02X}"
                       f"（期望 0x{init_flag:02X}）")
    if bad:
        raise CatError("FRAM 校验失败：" + "，".join(bad) + "；拒绝继续（可加 --force）")


def _int(value) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _pw(profile: dict) -> dict:
    return profile.get("power", {})


def _mode(profile: dict) -> str:
    """功率模型：``class``（档位字节，默认）或 ``per_band``（每槽连续功率）。"""
    return str(_pw(profile).get("mode", "class"))


def _levels(profile: dict) -> dict[int, int]:
    return {int(k, 0): v for k, v in _pw(profile).get("levels", {}).items()}


def _slot_addrs(pw: dict, table: str, bank: str) -> list[int]:
    return [_int(a) for a in pw[table][bank]]


def _slot_limits(pw: dict) -> list[int]:
    limits = pw.get("slot_limits") or []
    return [int(v) for v in limits]


def decode(byte: int, profile: dict) -> dict:
    pw = _pw(profile)
    mask = _int(pw["class_mask"])
    bits = byte & mask
    ts_mask = _int(pw.get("ts_mask", 0)) if pw.get("ts_mask") is not None else None
    return {
        "byte": byte,
        "class_bits": bits,
        "watts": _levels(profile).get(bits),
        "known": bits in _levels(profile),
        "ts": (byte & ts_mask) if ts_mask is not None else None,
    }


def _limits(profile: dict) -> Optional[dict]:
    return _pw(profile).get("limits")


def _ranges(profile: dict) -> dict[int, tuple]:
    lim = _limits(profile) or {}
    return {int(k, 0): [tuple(r) for r in v] for k, v in lim.get("ranges", {}).items()}


def _defaults(profile: dict) -> dict[int, tuple]:
    lim = _limits(profile) or {}
    return {int(k, 0): tuple(v) for k, v in lim.get("defaults", {}).items()}


# ---------------------------------------------------------------- 命令


def cmd_list(args) -> None:
    profile = get_model(args.model)
    pw = _pw(profile)
    if _mode(profile) == "per_band":
        _list_per_band(profile)
        return
    levels = _levels(profile)
    print(f"机型：{profile['name']}")
    print(f"配置对 FRAM[0x{_int(pw['config_pair']):04X}]，"
          f"档位掩码 0x{_int(pw['class_mask']):02X}")
    for bits, watts in sorted(levels.items(), key=lambda kv: -kv[1]):
        print(f"  0x{bits:02X} -> {watts:3d} W")
    lim = _limits(profile)
    if lim:
        bands = "/".join(lim["bands"])
        print(f"每频段 RF POWER  FRAM[0x{_int(lim['rf_addr']):04X}]（{bands}）")
        print(f"面板 MAX POWER   FRAM[0x{_int(lim['max_addr']):04X}]（{bands}）")
        print("  有效上限 = min(RF, MAX)")
    print("\n说明：功率档位写入需整机断电重开；每频段数值立即生效（固件重载设置块）。")


def _list_per_band(profile: dict) -> None:
    pw = _pw(profile)
    bands = pw.get("slot_bands", [])
    limits = _slot_limits(pw)
    print(f"机型：{profile['name']}")
    print("模型：每槽连续功率（无独立功率档字节）")
    print("槽位  频段/模式        正常表        电池/低功率表   建议上限")
    for i in range(8):
        normal = _slot_addrs(pw, "max_slots", "normal")[i]
        battery = _slot_addrs(pw, "max_slots", "battery")[i]
        name = bands[i] if i < len(bands) else "?"
        lim = f"{limits[i]:3d} W" if i < len(limits) else "  ?"
        print(f"  {i}   {name:<15s} 0x{normal:04X}       0x{battery:04X}       {lim}")
    runtime = pw.get("runtime", {})
    if runtime:
        print(f"\n运行时镜像：正常 {runtime['normal'][0]}..{runtime['normal'][-1]}，"
              f"电池 {runtime['battery'][0]}..{runtime['battery'][-1]}")
    if pw.get("slot_limits_note"):
        print(f"\n上限说明：{pw['slot_limits_note']}")
    print("\n说明：写 max_slots 后固件重载设置块即生效；未在真机验证。")


def _open_cat(args, profile: dict) -> Cat:
    pw = _pw(profile)
    cat = Cat(args.port, args.baud, args.timeout,
              stop_bits=int(profile.get("serial", {}).get("stop_bits", 2)),
              fram_size=_int(profile["fram"].get("size", 0x8000)))
    cat.quiet = args.quiet
    if not args.force:
        check_identity(cat, [_int(a) for a in pw.get("magic", [])],
                       bytes.fromhex(pw.get("magic_value", "")),
                       _int(pw["init_flag_addr"]) if "init_flag_addr" in pw else None,
                       pw.get("init_flag"))
    return cat


def cmd_probe(args) -> None:
    profile = get_model(args.model)
    pw = _pw(profile)
    with Cat(args.port, args.baud, args.timeout) as cat:
        cat.quiet = args.quiet
        magic = pw.get("ve_magic")
        if magic:
            print(f"  VE{magic}; -> {cat.ve_probe(magic)!r}")
        if _mode(profile) == "per_band":
            normal = _slot_addrs(pw, "max_slots", "normal")
            battery = _slot_addrs(pw, "max_slots", "battery")
            print(f"  正常槽 {cat.read_bytes(normal[0], len(normal)).hex(' ')}")
            print(f"  电池槽 {cat.read_bytes(battery[0], len(battery)).hex(' ')}")
            if "max_power_slot" in pw:
                v = cat.read_bytes(_int(pw["max_power_slot"]), 1)[0]
                print(f"  MAX POWER(BAT) FRAM[0x{_int(pw['max_power_slot']):04X}]={v}")
            return
        pair = cat.read_bytes(_int(pw["config_pair"]), 2)
        d = decode(pair[1], profile)
        print(f"  配置字节 FRAM[0x{_int(pw['config_pair']) + 1:04X}]=0x{pair[1]:02X}"
              + (f" -> {d['watts']}W" if d["known"] else " -> 档位未知"))


def cmd_show(args) -> None:
    profile = get_model(args.model)
    pw = _pw(profile)
    if _mode(profile) == "per_band":
        _show_per_band(args, profile)
        return
    cat = _open_cat(args, profile)
    with cat:
        pair = cat.read_bytes(_int(pw["config_pair"]), 2)
        d = decode(pair[1], profile)
        print(f"  FRAM[0x{_int(pw['config_pair']):04X}]=0x{pair[0]:02X}  "
              f"FRAM[0x{_int(pw['config_pair']) + 1:04X}]=0x{pair[1]:02X}")
        print(f"  功率档：{d['watts'] if d['known'] else '未知'} W（0x{d['class_bits']:02X}）")
        lim = _limits(profile)
        if lim:
            bands = lim["bands"]
            f = cat.read_bytes(_int(lim["rf_addr"]), len(bands))
            ac = cat.read_bytes(_int(lim["max_addr"]), len(bands))
            print(f"  RF={list(f)}  MAX={list(ac)}")
            for i, b in enumerate(bands):
                print(f"    {b:4s}  RF={f[i]:3d}  MAX={ac[i]:3d}  有效={min(f[i], ac[i]):3d} W")


def _show_per_band(args, profile: dict) -> None:
    pw = _pw(profile)
    bands = pw.get("slot_bands", [])
    cat = _open_cat(args, profile)
    with cat:
        for bank, label in (("normal", "正常"), ("battery", "电池/低功率")):
            addrs = _slot_addrs(pw, "max_slots", bank)
            vals = list(cat.read_bytes(addrs[0], len(addrs)))
            print(f"  {label}表 FRAM[0x{addrs[0]:04X}]：")
            for i, (addr, val) in enumerate(zip(addrs, vals)):
                name = bands[i] if i < len(bands) else "?"
                print(f"    槽{i} {name:<12s} FRAM[0x{addr:04X}] = {val:3d} W")
        runtime = pw.get("runtime") or {}
        for bank, label in (("normal", "运行时正常"), ("battery", "运行时电池")):
            addrs = runtime.get(bank)
            if not addrs:
                continue
            vals = list(cat.read_bytes(_int(addrs[0]), len(addrs)))
            print(f"  {label}镜像 {addrs[0]}..{addrs[-1]} = {vals}")
        if "max_power_slot" in pw:
            addr = _int(pw["max_power_slot"])
            print(f"  MAX POWER(BAT) FRAM[0x{addr:04X}] = {cat.read_bytes(addr, 1)[0]} W")
        if "qrp_slot" in pw:
            addr = _int(pw["qrp_slot"])
            print(f"  QRP MODE       FRAM[0x{addr:04X}] = {cat.read_bytes(addr, 1)[0]}")


def _set_slots(args, profile: dict) -> None:
    """按槽写入连续功率值（per_band 机型）。默认 dry-run。"""
    pw = _pw(profile)
    bands = pw.get("slot_bands", [])
    limits = _slot_limits(pw)
    bank = "battery" if getattr(args, "battery", False) else "normal"
    addrs = _slot_addrs(pw, "max_slots", bank)
    slots = [args.slot] if getattr(args, "slot", None) is not None else list(range(len(addrs)))
    for slot in slots:
        if not 0 <= slot < len(addrs):
            raise SystemExit(f"槽位越界：{slot}（0..{len(addrs) - 1}）")
    watts = int(args.watts)
    if not 0 <= watts <= 100:
        raise SystemExit("功率必须在 0..100 W 之间")
    label = "电池/低功率" if bank == "battery" else "正常"
    cat = _open_cat(args, profile)
    with cat:
        old = list(cat.read_bytes(addrs[0], len(addrs)))
        new = list(old)
        print(f"  {label}表 FRAM[0x{addrs[0]:04X}]..0x{addrs[-1]:04X}")
        for slot in slots:
            new[slot] = watts
            name = bands[slot] if slot < len(bands) else "?"
            warn = ""
            if limits and slot < len(limits) and watts > limits[slot]:
                warn = f"  （超过默认值 {limits[slot]} W，请确认区域/机型上限）"
            print(f"    槽{slot} {name:<12s} {old[slot]:3d} -> {new[slot]:3d} W{warn}")
        if not args.apply:
            print("  [dry-run] 未写设备。确认后加 --apply。")
            return
        cat.write_bytes(addrs[0], bytes(new))
        back = list(cat.read_bytes(addrs[0], len(addrs)))
        if back != new:
            raise CatError(f"回读不一致：写入 {new}，回读 {back}")
        print(f"  [OK] 已写入并回读一致：{back}")
    print("  ★ 未在真机验证；写入前请备份 FRAM。")


def cmd_set_class(args) -> None:
    profile = get_model(args.model)
    pw = _pw(profile)
    if _mode(profile) == "per_band":
        _set_slots(args, profile)
        return
    levels = _levels(profile)
    bits = {w: b for b, w in levels.items()}.get(args.watts)
    if bits is None:
        raise SystemExit(f"没有 {args.watts}W 档（可用：{sorted(levels.values())}）")
    cat = _open_cat(args, profile)
    with cat:
        pair = cat.read_bytes(_int(pw["config_pair"]), 2)
        old = pair[1]
        new = (old & ~_int(pw["class_mask"])) | bits
        print(f"  FRAM[0x{_int(pw['config_pair']) + 1:04X}] 0x{old:02X} -> 0x{new:02X}"
              f"（{decode(old, profile)['watts']} -> {args.watts} W；只改档位位）")
        if not args.apply:
            print("  [dry-run] 未写设备。确认后加 --apply。")
            return
        cat.spw_pair(_int(pw["config_pair"]), pair[0], new)
        back = cat.read_bytes(_int(pw["config_pair"]), 2)[1]
        if back != new:
            raise CatError(f"回读不一致：写入 0x{new:02X}，回读 0x{back:02X}")
        print(f"  [OK] 回读 0x{back:02X}")
    print("  ★ 档位变更需整机断电重开才生效。")


def cmd_set_power(args) -> None:
    """选档 + 夹取每频段 RF/MAX（仅声明 power.limits 的机型）。"""
    profile = get_model(args.model)
    pw = _pw(profile)
    if _mode(profile) == "per_band":
        _set_slots(args, profile)
        return
    levels = _levels(profile)
    lim = _limits(profile)
    if not lim:
        # 无每频段表：退化为只改档位
        args.watts = args.watts
        return cmd_set_class(args)
    bands = lim["bands"]
    ranges = _ranges(profile)
    max_w = _int(pw.get("max_w", 100))
    target = min(int(args.watts), max_w)
    cands = [b for b, w in levels.items() if w >= target]
    if not cands:
        raise SystemExit(f"没有能覆盖 {target}W 的档位（可用：{sorted(levels.values())}）")
    cat = _open_cat(args, profile)
    with cat:
        pair = cat.read_bytes(_int(pw["config_pair"]), 2)
        old = pair[1]
        old_bits = decode(old, profile)["class_bits"]
        cur_w = levels.get(old_bits)
        if cur_w is not None and cur_w >= target:
            bits = old_bits
        else:
            bits = min(cands, key=lambda b: levels[b])
        new = (old & ~_int(pw["class_mask"])) | bits
        old_f = list(cat.read_bytes(_int(lim["rf_addr"]), len(bands)))
        old_ac = list(cat.read_bytes(_int(lim["max_addr"]), len(bands)))
        rng = ranges.get(bits, [])
        new_f, new_ac = [], []
        for i in range(len(bands)):
            lo, hi = (rng[i] if i < len(rng) else (5, max_w))
            hi = min(hi, max_w)
            want = int(args.watts)
            new_f.append(max(lo, min(hi, want)))
            new_ac.append(max(lo, min(hi, target)))
        print(f"  {bands}")
        print(f"  RF   {old_f} -> {new_f}")
        print(f"  MAX  {old_ac} -> {new_ac}")
        print(f"  档位 0x{old:02X} -> 0x{new:02X}")
        if not args.apply:
            print("  [dry-run] 未写设备。确认后加 --apply。")
            return
        if new != old:
            cat.spw_pair(_int(pw["config_pair"]), pair[0], new)
        cat.write_bytes(_int(lim["rf_addr"]), bytes(new_f))
        cat.write_bytes(_int(lim["max_addr"]), bytes(new_ac))
        print("  [OK] 已写入并回读一致")
    print("  ★ 档位变更需整机断电重开；每频段数值立即生效。")


def build_parser():
    p = argparse.ArgumentParser(description="Yaesu 功率控制 CAT 工具（多机型）")
    add_model_argument(p)
    p.add_argument("-p", "--port", help="串口，如 /dev/ttyUSB0")
    p.add_argument("-b", "--baud", type=int, default=9600,
                   help="波特率，须与菜单 CAT RATE 一致（默认 9600）")
    p.add_argument("--timeout", type=float, default=0.8)
    p.add_argument("-q", "--quiet", action="store_true", help="不打印收发原始字节")
    p.add_argument("--force", action="store_true", help="跳过 FRAM 魔数/初始化标志校验")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="打印档位与布局").set_defaults(func=cmd_list)
    sub.add_parser("probe", help="只读探测机型/档位").set_defaults(func=cmd_probe)
    sub.add_parser("show", help="只读显示当前功率").set_defaults(func=cmd_show)
    q = sub.add_parser("set-class", help="改功率档位（默认 dry-run；per_band 机型为写全部槽）")
    q.add_argument("watts", type=int)
    q.add_argument("--slot", type=int, help="per_band 机型：只写该槽 0..7")
    q.add_argument("--battery", action="store_true", help="per_band 机型：写电池/低功率表")
    q.add_argument("--apply", action="store_true")
    q.set_defaults(func=cmd_set_class)
    q = sub.add_parser("set-power", help="选档并夹取每频段 RF/MAX（默认 dry-run；per_band 机型按槽写）")
    q.add_argument("watts", type=int)
    q.add_argument("--slot", type=int, help="per_band 机型：只写该槽 0..7")
    q.add_argument("--battery", action="store_true", help="per_band 机型：写电池/低功率表")
    q.add_argument("--apply", action="store_true")
    q.set_defaults(func=cmd_set_power)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "func", None) is None:
        raise SystemExit("请指定子命令")
    if args.func in (cmd_probe, cmd_show, cmd_set_class, cmd_set_power) and not args.port:
        raise SystemExit("该子命令需要 -p/--port")
    try:
        args.func(args)
    except CatError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
