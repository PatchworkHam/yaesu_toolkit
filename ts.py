#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Yaesu TS / 频段表 / EXP 模式 CAT 工具（多机型）。

只改 ``FRAM`` 配置字节里的 **TS（bit0-2）** 与 **频段表模式**，保留功率档
（bit3-4）与其它位。机型差异由其 ``ts`` 常量给出：

* ``mask``       TS 位掩码（通常 0x07）
* ``power_mask`` 功率位掩码（保留不动）
* ``mode_mask``  多 bit 频段表模式（如 FT-891 的 bit6:bit5），配 ``modes``
* ``exp_bit``    单 bit EXP（如 FTDX10 的 bit5），配 ``exp_table``
* ``tables``     8 张 TS 表（每张为 [start, end] MHz 列表）

服务模式优先级最高，会覆盖以上模式；改完需整机断电重开（部分机型菜单
保存/复位会用硬件端口重写本字节）。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from power import Cat, CatError, check_identity  # noqa: E402

# ---------------------------------------------------------------- 机型常量
MODELS = {'ft891': {'name': 'Yaesu FT-891 (MAIN AH065_M_V0110)',
           'ts': {'mask': 7,
                  'power_mask': 24,
                  'mode_mask': 96,
                  'tables': {'0': [[1.8, 2.0],
                                   [3.5, 4.0],
                                   [7.0, 7.3],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 54.0]],
                             '1': [[1.8, 2.0],
                                   [3.5, 4.0],
                                   [7.0, 7.3],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 54.0]],
                             '2': [[1.81, 2.0],
                                   [3.5, 3.8],
                                   [5.25, 5.4065],
                                   [7.0, 7.2],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 52.0]],
                             '3': [[1.8, 2.0],
                                   [3.5, 3.8],
                                   [5.3515, 5.3665],
                                   [7.0, 7.2],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 52.0]],
                             '4': [[1.83, 1.85],
                                   [3.5, 3.8],
                                   [7.0, 7.1],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 52.0]],
                             '5': [[1.8, 2.0],
                                   [3.5, 4.0],
                                   [7.0, 7.3],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 54.0]],
                             '6': [[1.8, 2.0],
                                   [3.5, 4.0],
                                   [7.0, 7.3],
                                   [10.1, 10.15],
                                   [14.0, 14.35],
                                   [18.068, 18.168],
                                   [21.0, 21.45],
                                   [24.89, 24.99],
                                   [28.0, 29.7],
                                   [50.0, 54.0]],
                             '7': [[1.8, 2.0],
                                   [3.5, 4.0],
                                   [5.3515, 5.3665],
                                   [7.0, 7.5],
                                   [10.0, 10.5],
                                   [14.0, 14.5],
                                   [18.0, 18.5],
                                   [21.0, 21.5],
                                   [24.5, 25.0],
                                   [28.0, 30.0],
                                   [50.0, 54.0]]},
                  'table_addrs': {'0': '0x26D76',
                                  '1': '0x26DC8',
                                  '2': '0x26E1A',
                                  '3': '0x26E74',
                                  '4': '0x26F28',
                                  '5': '0x26F7A',
                                  '6': '0x26FCC',
                                  '7': '0x26ECE'},
                  'modes': {'ts': [0, 'TS0–TS7', '按 TS 选择 8 张表之一'],
                            'hf': [32,
                                   '0x26D24',
                                   '宽 '
                                   'HF：1.8–2/3.5–4/7–7.5/10–10.5/14–14.5/18–18.5/21–21.5/24.5–25/28–30/50–54'],
                            'wide': [64, '0x26D12', '1.8–30 + 50–54（无 70）'],
                            'svc': [96, '0x26D08', '1.8–56（同服务模式表）']}},
           'power': {'config_pair': 6,
                     'magic': ['0x0002', '0x0004'],
                     'magic_value': 'A55A',
                     'init_flag_addr': '0x0008',
                     'init_flag': 165},
           'fram': {'size': 32768}},
 'ftdx10': {'name': 'Yaesu FTDX10 (MAIN V01-15)',
            'ts': {'mask': 7,
                   'power_mask': 24,
                   'exp_bit': 32,
                   'tables': {'0': [[1.8, 2.0],
                                    [3.5, 4.0],
                                    [7.0, 7.3],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 54.0]],
                              '1': [[1.8, 2.0],
                                    [3.5, 4.0],
                                    [7.0, 7.3],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 54.0]],
                              '2': [[1.81, 2.0],
                                    [3.5, 3.8],
                                    [5.25, 5.4065],
                                    [7.0, 7.2],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 52.0],
                                    [70.0, 70.5]],
                              '3': [[1.8, 2.0],
                                    [3.5, 3.8],
                                    [5.3515, 5.3665],
                                    [7.0, 7.2],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 52.0]],
                              '4': [[1.83, 1.85],
                                    [3.5, 3.8],
                                    [7.0, 7.1],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 52.0]],
                              '5': [[1.8, 2.0],
                                    [3.5, 4.0],
                                    [7.0, 7.3],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 54.0]],
                              '6': [[1.8, 2.0],
                                    [3.5, 4.0],
                                    [7.0, 7.3],
                                    [10.1, 10.15],
                                    [14.0, 14.35],
                                    [18.068, 18.168],
                                    [21.0, 21.45],
                                    [24.89, 24.99],
                                    [28.0, 29.7],
                                    [50.0, 54.0]],
                              '7': [[1.8, 2.0],
                                    [3.5, 4.0],
                                    [5.3515, 5.3665],
                                    [7.0, 7.5],
                                    [10.0, 10.5],
                                    [14.0, 14.5],
                                    [18.0, 18.5],
                                    [21.0, 21.5],
                                    [24.5, 25.0],
                                    [28.0, 30.0],
                                    [50.0, 54.0]]},
                   'exp_table': [[1.8, 30.0], [50.0, 54.0], [70.0, 70.5]]},
            'power': {'config_pair': 6,
                      'magic': ['0x0002', '0x0004'],
                      'magic_value': 'A55A',
                      'init_flag_addr': '0x0008',
                      'init_flag': 165},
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


def _int(value) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _ts(profile: dict) -> dict:
    return profile.get("ts", {})


def _ts_mode(profile: dict) -> str:
    """TS 模型：``bits``（单字节位，默认）或 ``region``（区域码）。"""
    return str(_ts(profile).get("mode", "bits"))


def _region_name(profile: dict, code: int) -> str:
    t = _ts(profile)
    for name, value in t.get("regions", {}).items():
        if _int(value) == code:
            return name
    alias = t.get("region_aliases", {})
    return alias.get(f"0x{code:04X}", "?")


def _region_table(profile: dict, code: int):
    band = profile.get("band", {})
    for entry in band.get("regions", []):
        if _int(entry[0]) == code:
            return entry
    return None


def _list_regions(profile: dict) -> None:
    t = _ts(profile)
    pair = [_int(a) for a in t.get("region_pair", [])]
    print(f"机型：{profile['name']}")
    print("模型：区域码（无单字节 TS/EXP 位）")
    if pair:
        print(f"区域码：FRAM[0x{pair[0]:04X}]<<8 | FRAM[0x{pair[1]:04X}]")
    print("\n名称   区域码     TX 限制表")
    for name, value in t.get("regions", {}).items():
        code = _int(value)
        entry = _region_table(profile, code)
        detail = (f"{entry[2]}（{entry[3]} 段）" if entry and entry[3]
                  else "无限制表（固件不额外限制）")
        print(f"  {name:<5s} 0x{code:04X}   {detail}")
    print("\nEXP = 0x6DA0（区域码），不是独立 bit。")
    print("注意：改区域码会改变可发射频段与功率上限；需整机断电重开，未在真机验证。")


def fmt_bands(bands) -> str:
    return " / ".join(f"{a:g}–{b:g}" for a, b in bands)


def decode(byte: int, profile: dict) -> dict:
    t = _ts(profile)
    ts_mask = _int(t.get("mask", 0x07))
    pwr_mask = _int(t.get("power_mask", 0))
    out = {"byte": byte, "ts": byte & ts_mask, "pwr_bits": byte & pwr_mask}
    if "mode_mask" in t:
        mode_bits = byte & _int(t["mode_mask"])
        modes = {k: v for k, v in t.get("modes", {}).items()}
        by_bits = {_int(v[0]): k for k, v in modes.items()}
        out["mode_bits"] = mode_bits
        out["mode"] = by_bits.get(mode_bits, "?")
        out["mode_known"] = mode_bits in by_bits
    if "exp_bit" in t:
        exp_bit = _int(t["exp_bit"])
        out["exp_bits"] = byte & exp_bit
        out["exp"] = bool(byte & exp_bit)
    return out


def cmd_list(args) -> None:
    profile = get_model(args.model)
    t = _ts(profile)
    if _ts_mode(profile) == "region":
        _list_regions(profile)
        return
    print(f"机型：{profile['name']}")
    print(f"TS：掩码 0x{_int(t.get('mask', 0x07)):02X}")
    for ts, bands in sorted(t.get("tables", {}).items(), key=lambda kv: int(kv[0])):
        print(f"  TS{ts}  {fmt_bands(bands)}")
    if "mode_mask" in t:
        print(f"频段表模式：掩码 0x{_int(t['mode_mask']):02X}")
        for name, v in t.get("modes", {}).items():
            print(f"  {name:5s} 0x{_int(v[0]):02X}  {v[1]}  {v[2]}")
    if "exp_bit" in t:
        print(f"EXP：bit 0x{_int(t['exp_bit']):02X}  {fmt_bands([[a, b] for a, b in t.get('exp_table', [])])}")
    print("\n注意：服务模式优先级最高；改完需整机断电重开。")


def _open_cat(args, profile: dict) -> Cat:
    pw = profile.get("power", {})
    cat = Cat(args.port, args.baud, args.timeout,
              stop_bits=int(profile.get("serial", {}).get("stop_bits", 2)),
              fram_size=_int(profile["fram"].get("size", 0x8000)))
    cat.quiet = args.quiet
    if not args.force and pw.get("magic"):
        check_identity(cat, [_int(a) for a in pw["magic"]],
                       bytes.fromhex(pw.get("magic_value", "")),
                       _int(pw["init_flag_addr"]) if "init_flag_addr" in pw else None,
                       pw.get("init_flag"))
    return cat


def _show_region(args, profile: dict) -> None:
    t = _ts(profile)
    hi_addr, lo_addr = [_int(a) for a in t["region_pair"]]
    cat = _open_cat(args, profile)
    with cat:
        raw = cat.read_bytes(hi_addr, 2)
        code = (raw[0] << 8) | raw[1]
        name = _region_name(profile, code)
        print(f"  FRAM[0x{hi_addr:04X}]=0x{raw[0]:02X}  FRAM[0x{lo_addr:04X}]=0x{raw[1]:02X}")
        print(f"  区域码 0x{code:04X} -> {name}")
        entry = _region_table(profile, code)
        if entry and entry[3]:
            print(f"  TX 限制表 {entry[2]}（{entry[3]} 段）：{entry[4]}")
        else:
            print("  TX 限制表：无（固件不额外限制）")
        if code == 0x6DA0:
            print("  EXP 区域已启用。")


def _set_region(args, profile: dict) -> None:
    t = _ts(profile)
    if args.ts is not None or args.mode is not None:
        raise SystemExit(f"机型 {args.model} 无 TS/mode 字节；请用 --region NAME")
    name = args.region
    if name is None and args.exp:
        name = "EXP"
    if name is None:
        raise SystemExit("region 模式需要 --region NAME（或 --exp 表示 EXP）")
    if args.exp is False:
        raise SystemExit("region 模式下无法单独关闭 EXP；请改用 --region 指定区域")
    if name not in t.get("regions", {}):
        raise SystemExit(f"未知区域 {name!r}；可用：{', '.join(t['regions'])}")
    code = _int(t["regions"][name])
    hi_addr, lo_addr = [_int(a) for a in t["region_pair"]]
    cat = _open_cat(args, profile)
    with cat:
        old = cat.read_bytes(hi_addr, 2)
        old_code = (old[0] << 8) | old[1]
        print(f"  FRAM[0x{hi_addr:04X}..0x{lo_addr:04X}] 0x{old_code:04X} -> 0x{code:04X}"
              f"（{_region_name(profile, old_code)} -> {name}）")
        print("  ★ 区域码改变可发射频段与功率上限，属于法规相关设置。")
        if not args.apply:
            print("  [dry-run] 未写设备。确认后加 --apply。")
            return
        cat.spw_pair(hi_addr, (code >> 8) & 0xFF, code & 0xFF)
        back = cat.read_bytes(hi_addr, 2)
        back_code = (back[0] << 8) | back[1]
        if back_code != code:
            raise CatError(f"回读不一致：写入 0x{code:04X}，回读 0x{back_code:04X}")
        print(f"  [OK] 回读 0x{back_code:04X}")
    print("  ★ 需整机断电重开才生效；未在真机验证。")


def cmd_show(args) -> None:
    profile = get_model(args.model)
    t = _ts(profile)
    if _ts_mode(profile) == "region":
        _show_region(args, profile)
        return
    pair_addr = _int(profile.get("power", {}).get("config_pair", 0x0006))
    cat = _open_cat(args, profile)
    with cat:
        pair = cat.read_bytes(pair_addr, 2)
        d = decode(pair[1], profile)
        print(f"  FRAM[0x{pair_addr:04X}]=0x{pair[0]:02X}  FRAM[0x{pair_addr+1:04X}]=0x{pair[1]:02X}")
        print(f"  TS={d['ts']}  PWR=0x{d['pwr_bits']:02X}"
              + (f"  mode=0x{d['mode_bits']:02X} ({d['mode']})" if "mode_bits" in d else "")
              + (f"  EXP={'on' if d['exp'] else 'off'}" if "exp" in d else ""))
        if d["ts"] in {int(k) for k in t.get("tables", {})}:
            print(f"  TS{d['ts']} 表：{fmt_bands(t['tables'][str(d['ts'])])}")


def cmd_set(args) -> None:
    profile = get_model(args.model)
    t = _ts(profile)
    if _ts_mode(profile) == "region":
        _set_region(args, profile)
        return
    pair_addr = _int(profile.get("power", {}).get("config_pair", 0x0006))
    cat = _open_cat(args, profile)
    with cat:
        pair = cat.read_bytes(pair_addr, 2)
        old = pair[1]
        new = old
        if args.ts is not None:
            new = (new & ~_int(t.get("mask", 0x07))) | (args.ts & _int(t.get("mask", 0x07)))
        if args.mode is not None:
            if "mode_mask" not in t:
                raise SystemExit(f"机型 {args.model} 不支持 --mode（无 mode_mask）")
            new = (new & ~_int(t["mode_mask"])) | _int(t["modes"][args.mode][0])
        if args.exp is not None:
            if "exp_bit" not in t:
                raise SystemExit(f"机型 {args.model} 不支持 --exp（无 exp_bit）")
            if args.exp:
                new |= _int(t["exp_bit"])
            else:
                new &= ~_int(t["exp_bit"])
        if new == old:
            print("  目标值与当前值相同，无需写入。")
            return
        d_old, d_new = decode(old, profile), decode(new, profile)
        print(f"  FRAM[0x{pair_addr+1:04X}] 0x{old:02X} -> 0x{new:02X}")
        print(f"    TS  : {d_old['ts']} -> {d_new['ts']}")
        if "mode_bits" in d_new:
            print(f"    mode: 0x{d_old['mode_bits']:02X} -> 0x{d_new['mode_bits']:02X}"
                  f"（{d_new['mode']}）")
        if "exp" in d_new:
            print(f"    EXP : {d_old['exp']} -> {d_new['exp']}")
        if not args.apply:
            print("  [dry-run] 未写设备。确认后加 --apply。")
            return
        cat.spw_pair(pair_addr, pair[0], new)
        back = cat.read_bytes(pair_addr, 2)[1]
        if back != new:
            raise CatError(f"回读不一致：写入 0x{new:02X}，回读 0x{back:02X}")
        print(f"  [OK] 回读 0x{back:02X}")
    print("  ★ 需整机断电重开才生效。")


def build_parser():
    p = argparse.ArgumentParser(description="Yaesu TS / 频段表 / EXP CAT 工具（多机型）")
    add_model_argument(p)
    p.add_argument("-p", "--port")
    p.add_argument("-b", "--baud", type=int, default=9600)
    p.add_argument("--timeout", type=float, default=0.8)
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--force", action="store_true", help="跳过 FRAM 魔数/初始化标志校验")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="打印模式与 TS 表").set_defaults(func=cmd_list)
    sub.add_parser("show", help="只读显示当前 TS/模式").set_defaults(func=cmd_show)
    q = sub.add_parser("set", help="改 TS / 模式 / EXP / 区域（默认 dry-run）")
    q.add_argument("--ts", type=int, choices=range(8))
    q.add_argument("--mode")
    q.add_argument("--region", help="region 机型：目标区域名，如 EXP/USA/EU")
    q.add_argument("--exp", dest="exp", action="store_true", default=None)
    q.add_argument("--no-exp", dest="exp", action="store_false")
    q.add_argument("--apply", action="store_true")
    q.set_defaults(func=cmd_set)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.func in (cmd_show, cmd_set) and not args.port:
        raise SystemExit("show/set 需要 -p/--port")
    if args.func is cmd_set and args.ts is None and args.mode is None and args.exp is None and args.region is None:
        raise SystemExit("set 至少需要 --ts / --mode / --region / --exp 之一")
    try:
        args.func(args)
    except CatError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
