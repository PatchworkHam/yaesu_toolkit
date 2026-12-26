#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CAT 命令表 / EX 菜单 / 服务菜单 提取（多机型）。

三个后端，由机型内置常量选择：

* ``rx``（FT-710）：两张两字母命令表（公共/隐藏）+ 公共跳转表 +
  EX 菜单 ID + 服务菜单标签，输出 commands.csv / hidden_commands.csv /
  ex_menu_ids.csv / service_menu.csv。
* ``h8`` + ``cat.dispatch``（FT-891/FTDX10）：命令字符串表 + 4 字节指针表 +
  桩检测，输出 cat_commands.csv。
* ``h8`` + ``service_menu``（FTDX10）：10 字节项目描述 + 25 字节标签，
  输出 服务菜单项目表.csv。

固件输入随后端而定：``rx`` 用解出的 S-record，``h8`` 用 .bin。
"""

from __future__ import annotations

import argparse
import csv
import struct
import sys
from pathlib import Path
from typing import Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sfl  # noqa: E402

# ---------------------------------------------------------------- 机型常量
MODELS = {'ft710': {'name': 'Yaesu FT-710 (MAIN V01-12)',
           'cpu': 'rx',
           'root': 'FT-710',
           'fram': {'bin': 'decoded/firmware/FT-710_MAIN_V0112.srec'},
           'cat': {'backend': 'rx',
                   'command_table': '0xFFF805EC',
                   'command_count': 104,
                   'hidden_table': '0xFFF806BC',
                   'hidden_count': 10,
                   'jump_table': '0xFFF8F014',
                   'jump_base': '0xFFFA3B8A',
                   'unimplemented': '0xFFFA4E26',
                   'ex_table': '0xFFF872B1',
                   'ex_count': 296,
                   'ex_width': 8,
                   'service_table': '0xFFF817C3',
                   'service_count': 261,
                   'service_width': 25,
                   'command_info': {'AB': ['VFO-A → VFO-B', 'manual'],
                                    'AC': ['天线调谐器控制', 'manual'],
                                    'AG': ['AF 增益', 'manual'],
                                    'AI': ['自动信息', 'manual'],
                                    'AM': ['VFO-A → 存储信道', 'manual'],
                                    'AO': ['AMC 输出电平', 'manual'],
                                    'AS': ['FT-710 专有；语义待核对', 'unknown'],
                                    'AV': ['抗 VOX 电平', 'manual'],
                                    'BA': ['VFO-B → VFO-A', 'manual'],
                                    'BC': ['自动陷波 DNF', 'manual'],
                                    'BD': ['频段下移', 'manual'],
                                    'BI': ['Break-in', 'manual'],
                                    'BM': ['VFO-B → 存储信道', 'manual'],
                                    'BP': ['手动陷波', 'manual'],
                                    'BS': ['频段选择', 'manual'],
                                    'BU': ['频段上移', 'manual'],
                                    'BY': ['忙状态', 'manual'],
                                    'CF': ['Clarifier', 'manual'],
                                    'CH': ['信道上/下', 'manual'],
                                    'CN': ['CTCSS 编号', 'manual'],
                                    'CO': ['Contour / APF', 'manual'],
                                    'CS': ['CW Spot', 'manual'],
                                    'CT': ['CTCSS', 'manual'],
                                    'DA': ['LCD 对比度 / 亮度', 'manual'],
                                    'DN': ['下移', 'manual'],
                                    'DT': ['日期与时间', 'manual'],
                                    'ED': ['编码器下', 'manual'],
                                    'EK': ['CW 键控存储器', 'manual'],
                                    'EM': ['编码存储', 'manual'],
                                    'EN': ['编码', 'manual'],
                                    'EU': ['编码器上', 'manual'],
                                    'EX': ['菜单项', 'manual'],
                                    'FA': ['VFO-A 频率', 'manual'],
                                    'FB': ['VFO-B 频率', 'manual'],
                                    'FN': ['微调', 'manual'],
                                    'FS': ['快速步进', 'manual'],
                                    'FT': ['FT-710 专有；语义待核对', 'unknown'],
                                    'GT': ['AGC 功能', 'manual'],
                                    'GP': ['FT-710 专有；语义待核对', 'unknown'],
                                    'ID': ['识别', 'manual'],
                                    'IF': ['信息', 'manual'],
                                    'IS': ['IF Shift', 'manual'],
                                    'KM': ['键控存储', 'manual'],
                                    'KP': ['键控音调', 'manual'],
                                    'KR': ['键控', 'manual'],
                                    'KS': ['键控速度', 'manual'],
                                    'KY': ['CW 键控', 'manual'],
                                    'LK': ['锁定', 'manual'],
                                    'LM': ['载入消息', 'manual'],
                                    'MA': ['存储信道 → VFO-A', 'manual'],
                                    'MB': ['存储信道 → VFO-B', 'manual'],
                                    'MC': ['存储信道', 'manual'],
                                    'MD': ['模式', 'manual'],
                                    'MG': ['话筒增益', 'manual'],
                                    'ML': ['监听电平', 'manual'],
                                    'MR': ['存储读取', 'manual'],
                                    'MS': ['表头开关', 'manual'],
                                    'MT': ['存储信道写入 / 标签', 'manual'],
                                    'MW': ['存储写入', 'manual'],
                                    'MX': ['MOX 设置', 'manual'],
                                    'NA': ['窄带', 'manual'],
                                    'NB': ['噪声消除', 'manual'],
                                    'NL': ['噪声消除电平', 'manual'],
                                    'NR': ['噪声抑制 DNR', 'manual'],
                                    'OI': ['异频 VFO-B 信息', 'manual'],
                                    'OS': ['中继频偏', 'manual'],
                                    'PA': ['前置放大 IPO', 'manual'],
                                    'PB': ['回放', 'manual'],
                                    'PC': ['功率控制', 'manual'],
                                    'PL': ['语音处理器电平', 'manual'],
                                    'PR': ['语音处理器', 'manual'],
                                    'PS': ['电源开关', 'manual'],
                                    'QI': ['QMB 存储', 'manual'],
                                    'QR': ['QMB 调出', 'manual'],
                                    'QS': ['快速分离', 'manual'],
                                    'RA': ['RF 衰减器', 'manual'],
                                    'RC': ['Clarifier 清除', 'manual'],
                                    'RD': ['Clarifier 下', 'manual'],
                                    'RG': ['RF 增益', 'manual'],
                                    'RI': ['电台信息', 'manual'],
                                    'RL': ['噪声抑制电平', 'manual'],
                                    'RM': ['读取表头', 'manual'],
                                    'RS': ['电台状态', 'manual'],
                                    'RT': ['RX Clarifier', 'manual'],
                                    'RU': ['Clarifier 上', 'manual'],
                                    'SC': ['扫描', 'manual'],
                                    'SD': ['半 Break-in 延时', 'manual'],
                                    'SF': ['副旋钮', 'manual'],
                                    'SH': ['带宽', 'manual'],
                                    'SM': ['S 表', 'manual'],
                                    'SQ': ['静噪电平', 'manual'],
                                    'SS': ['频谱显示', 'manual'],
                                    'ST': ['分离', 'manual'],
                                    'SV': ['交换 VFO', 'manual'],
                                    'TS': ['TXW', 'manual'],
                                    'TX': ['TX 设置', 'manual'],
                                    'UP': ['上移', 'manual'],
                                    'VD': ['VOX 延时', 'manual'],
                                    'VG': ['VOX 增益', 'manual'],
                                    'VM': ['VFO 存储', 'manual'],
                                    'VS': ['VFO 选择', 'manual'],
                                    'VX': ['VFO 转移', 'manual'],
                                    'XT': ['FT-710 专有；语义待核对', 'unknown'],
                                    'ZI': ['Zero In', 'manual']},
                   'hidden_handlers': {'SP': '0xFFFA36F2',
                                       'EO': '0xFFFA3B05',
                                       'E8': '0xFFFA3A54',
                                       'E9': None,
                                       'FD': '0xFFFA3AC9',
                                       'KT': None,
                                       'PE': '0xFFFA3B30',
                                       'ZZ': '0xFFFA3AC0',
                                       'VE': '0xFFFA3A64',
                                       'JP': '0xFFFA3A84'},
                   'rom_start': '0xFFF80000',
                   'rom_end': '0x100000000'}},
 'ft891': {'name': 'Yaesu FT-891 (MAIN AH065_M_V0110)',
           'cpu': 'h8',
           'root': 'FT-891',
           'fram': {'bin': 'decoded/AH065_M_V0110.bin'},
           'cat': {'backend': 'h8',
                   'dispatch': {'table': '0x19598',
                                'count': 121,
                                'ptr': '0x193B4',
                                'err': '0x19358'}}},
 'ftdx10': {'name': 'Yaesu FTDX10 (MAIN V01-15)',
            'cpu': 'h8',
            'root': 'FTDX10_Firmware',
            'fram': {'bin': 'decoded/firmware/FTDX10_MAIN_V0115.bin'},
            'cat': {'backend': 'h8',
                    'dispatch': {'table': '0x27CF2',
                                 'count': 126,
                                 'ptr': '0x27AFA',
                                 'err': '0x27A5E'}},
            'service_menu': {'a': '0x27A8',
                             'b': '0x3324',
                             'count': 294,
                             'width': 25,
                             'group_bounds': [[0, 8],
                                              [8, 13],
                                              [13, 18],
                                              [18, 23],
                                              [23, 34],
                                              [34, 42],
                                              [42, 44],
                                              [44, 49],
                                              [49, 58],
                                              [58, 69],
                                              [69, 84],
                                              [84, 99],
                                              [99, 114],
                                              [114, 129],
                                              [129, 144],
                                              [144, 159],
                                              [159, 174],
                                              [174, 189],
                                              [189, 204],
                                              [204, 219],
                                              [219, 231],
                                              [231, 242],
                                              [242, 245],
                                              [245, 257],
                                              [257, 261],
                                              [261, 294]],
                             'subgroups': {'4': 1, '7': 2}}},
  'ftx1': {'name': 'Yaesu FTX-1 (MAIN V01-13)', 'cpu': 'rx', 'root': 'FTX-1',
           'fram': {'bin': 'decoded/firmware/FTX-1_MAIN_V0113.srec'},
           'cat': {'backend': 'rx', 'command_table': '0xFFE80288', 'command_count': 105,
                   'hidden_table': '0xFFE8035C', 'hidden_count': 11,
                   'jump_table': '0xFFE9CEEC', 'jump_base': '0xFFEA9C76',
                   'unimplemented': '0xFFEAAEF5', 'ex_table': '0xFFE91D61',
                   'ex_count': 312, 'ex_width': 8, 'service_table': '0xFFE8FC6C',
                   'service_count': 195, 'service_width': 25, 'command_info': {},
                   'hidden_handlers': {'SP': '0xFFEA95A5', 'EO': '0xFFEA9B67',
                                       'FD': '0xFFEA9B2B', 'KT': None,
                                       'PE': '0xFFEA9B92', 'ZZ': '0xFFEA9B22',
                                       'VE': '0xFFEA9AC6', 'JP': '0xFFEA9AE6',
                                       'A0': '0xFFEA9BCE', 'A1': '0xFFEA9C1C',
                                       'A2': '0xFFEA9C3A'}}}}


def add_model_argument(parser, default=None):
    parser.add_argument("--model", "-m", default=default, choices=sorted(MODELS),
                        help="机型：" + "/".join(sorted(MODELS)))
    return parser


def get_model(model_id):
    try:
        return MODELS[model_id]
    except KeyError:
        raise SystemExit(f"未知机型 {model_id!r}；可用：{', '.join(sorted(MODELS))}")

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve(profile: dict, rel: str) -> Path:
    return REPO_ROOT / profile.get("root", "") / rel


def _int(value) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _read_bytes(memory: dict[int, int], address: int, length: int) -> bytes:
    return bytes(memory.get(address + i, 0xFF) for i in range(length))


def _load_memory(profile: dict, firmware: Optional[Path]) -> dict[int, int]:
    path = firmware or _resolve(profile, profile["fram"]["bin"])
    raw = path.read_bytes()
    text = raw.lstrip()
    if text.startswith((b"S0", b"S1", b"S2", b"S3")):
        memory, _ = sfl.parse_srec(raw)
        return memory
    # .bin 以文件偏移为地址
    return {i: b for i, b in enumerate(raw)}


def _write_csv(path: Path, fieldnames: Sequence[str], rows: Sequence[dict],
               lineterminator: str = "\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames,
                                lineterminator=lineterminator)
        writer.writeheader()
        writer.writerows(rows)


# ---------------------------------------------------------------- RX 后端


def build_rx(profile: dict, memory: dict[int, int], outdir: Path) -> int:
    cat = profile["cat"]
    command_table = _int(cat["command_table"])
    command_count = cat["command_count"]
    hidden_table = _int(cat["hidden_table"])
    hidden_count = cat["hidden_count"]
    jump_table = _int(cat["jump_table"])
    jump_base = _int(cat["jump_base"])
    unimplemented = _int(cat["unimplemented"])
    ex_table, ex_count, ex_width = _int(cat["ex_table"]), cat["ex_count"], cat["ex_width"]
    service_table = _int(cat["service_table"])
    service_count, service_width = cat["service_count"], cat["service_width"]
    info = cat.get("command_info", {})
    hidden_handlers = cat.get("hidden_handlers", {})

    jump_raw = _read_bytes(memory, jump_table, command_count * 2)
    commands = []
    for index in range(command_count):
        command = _read_bytes(memory, command_table + index * 2, 2).decode("ascii")
        offset = struct.unpack_from("<h", jump_raw, index * 2)[0]
        handler = (jump_base + offset) & 0xFFFFFFFF
        description, confidence = info.get(command, ("", "unknown"))
        commands.append({
            "index": index, "command": command, "handler": f"0x{handler:08X}",
            "implemented": str(handler != unimplemented),
            "description": description, "confidence": confidence,
            "jump_offset": f"0x{offset & 0xFFFF:04X}",
        })
    hidden = []
    for index in range(hidden_count):
        command = _read_bytes(memory, hidden_table + index * 2, 2).decode("ascii")
        handler = hidden_handlers.get(command)
        hidden.append({
            "index": index, "command": command,
            "handler": f"0x{_int(handler):08X}" if handler else "",
            "implemented": str(bool(handler)),
        })
    raw = _read_bytes(memory, ex_table, ex_count * ex_width)
    ex = [raw[i:i + ex_width].decode("ascii") for i in range(0, len(raw), ex_width)]
    raw = _read_bytes(memory, service_table, service_count * service_width)
    service = [raw[i:i + service_width].decode("latin1").strip()
               for i in range(0, len(raw), service_width)]

    _write_csv(outdir / "commands.csv",
               ["index", "command", "handler", "implemented", "description",
                "confidence", "jump_offset"], commands)
    _write_csv(outdir / "hidden_commands.csv",
               ["index", "command", "handler", "implemented"], hidden)
    _write_csv(outdir / "ex_menu_ids.csv", ["index", "id"],
               [{"index": i, "id": v} for i, v in enumerate(ex)])
    _write_csv(outdir / "service_menu.csv", ["index", "label"],
               [{"index": i, "label": v} for i, v in enumerate(service)])
    print(f"public commands : {len(commands)}")
    print(f"hidden commands : {len(hidden)}")
    print(f"EX menu IDs     : {len(ex)}")
    print(f"service menu    : {len(service)}")
    return 0


# ---------------------------------------------------------------- H8 指针表后端


def _h8_first_is_branch_to(data: bytes, addr: int, target: int) -> bool:
    """判断 addr 处首条指令是否为跳转到 target 的 H8/300H 分支（桩）。"""
    op = data[addr]
    if op == 0x40:  # bra disp8
        disp = data[addr + 1]
        if disp >= 0x80:
            disp -= 0x100
        return (addr + 2 + disp) == target
    if op == 0x58:  # bra/bne/... disp16
        disp = int.from_bytes(data[addr + 2:addr + 4], "big", signed=True)
        return (addr + 4 + disp) == target
    return False


def build_h8_dispatch(profile: dict, data: bytes, outdir: Path) -> int:
    dispatch = profile["cat"]["dispatch"]
    table, count = _int(dispatch["table"]), dispatch["count"]
    ptr, err = _int(dispatch["ptr"]), _int(dispatch["err"])
    cmds = [data[table + 2 * i:table + 2 * i + 2].decode("latin1") for i in range(count)]
    ptrs = [int.from_bytes(data[ptr + 4 * i:ptr + 4 * i + 4], "big") for i in range(count)]
    rows = []
    for i, (c, p) in enumerate(zip(cmds, ptrs)):
        stub = _h8_first_is_branch_to(data, p, err)
        rows.append({"index": i, "command": c, "handler": f"0x{p:05X}",
                     "stub": "yes" if stub else "no"})
    _write_csv(outdir / "cat_commands.csv", ["index", "command", "handler", "stub"], rows)
    print(f"commands        : {len(rows)} ({sum(1 for r in rows if r['stub']=='no')} 有效)")
    return 0


# ---------------------------------------------------------------- H8 服务菜单后端


def build_h8_service(profile: dict, data: bytes, outdir: Path) -> int:
    sm = profile["service_menu"]
    a, b, count, width = _int(sm["a"]), _int(sm["b"]), sm["count"], sm.get("width", 25)
    bounds = sm["group_bounds"]
    sub = {int(k): v for k, v in sm.get("subgroups", {}).items()}

    def group_of(n: int):
        for idx, (lo, hi) in enumerate(bounds):
            if lo <= n < hi:
                return idx, n - lo, sub.get(idx, 0)
        raise ValueError(n)

    rows = []
    for n in range(count):
        e = data[a + n * 10:a + n * 10 + 10]
        u = int.from_bytes(e[6:10], "big")
        label = data[b + n * width:b + n * width + width].decode("ascii", "replace").rstrip()
        grp, grp_off, subgrp = group_of(n)
        item_ram = 0xFFA948 + n
        item_fram = 0x000A + n
        if n == 0x000:
            apply_ram, apply_fram, kind = 0xFFAAAF, 0x0171, "meter_vdd"
        elif n == 0x0F2:
            apply_ram, apply_fram, kind = 0xFFAAB0, 0x0172, "meter_alc"
        elif n == 0x101:
            apply_ram, apply_fram, kind = 0xFFAAB1, 0x0173, "meter_idd"
        elif 0x17 <= n <= 0x21:
            apply_ram = 0xFFAA6E + (n - 0x17)
            apply_fram = 0x0130 + (n - 0x17)
            kind = "special_11"
        elif 0x45 <= n <= 0xE6:
            apply_ram = 0xFFAA79 + (n - 0x45) // 3
            apply_fram = 0x013B + (n - 0x45) // 3
            kind = "shared_54"
        else:
            apply_ram, apply_fram, kind = item_ram, item_fram, "item"
        rows.append({
            "code_hex": f"0x{n:03X}", "code_dec": n, "label": label,
            "b0": f"0x{e[0]:02X}", "b1": f"0x{e[1]:02X}", "b2": f"0x{e[2]:02X}",
            "b3_band": f"0x{e[3]:02X}", "b4_mode": f"0x{e[4]:02X}", "b5_sub": f"0x{e[5]:02X}",
            "band_hz": u, "band_mhz": f"{u / 1e6:.4f}",
            "item_ram": f"0x{item_ram:05X}", "item_fram": f"0x{item_fram:04X}",
            "apply_ram": f"0x{apply_ram:05X}", "apply_fram": f"0x{apply_fram:04X}",
            "apply_kind": kind, "grp": f"0x{grp:02X}", "subgrp": subgrp, "grp_off": grp_off,
        })
    # 服务菜单表沿用原始生成器的默认行尾（CRLF）。
    _write_csv(outdir / "服务菜单项目表.csv", list(rows[0]), rows,
               lineterminator="\r\n")
    print(f"service menu    : {len(rows)}")
    return 0


# ---------------------------------------------------------------- CLI


def build_parser():
    p = argparse.ArgumentParser(description="Yaesu CAT 命令表 / 服务菜单提取")
    add_model_argument(p)
    p.add_argument("--firmware", type=Path, default=None,
                   help="固件输入；rx 用 S-record，h8 用 .bin（默认取机型内置值）")
    p.add_argument("--outdir", type=Path, default=None,
                   help="输出目录（默认取机型目录的 cat/ 或 service_menu/）")
    p.add_argument("--dispatch", action="store_true",
                   help="h8 机型同时提取命令分派表（cat_commands.csv）")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    profile = get_model(args.model)
    cat = profile.get("cat", {})

    if cat.get("backend") == "rx":
        outdir = args.outdir or _resolve(profile, "cat")
        memory = _load_memory(profile, args.firmware)
        return build_rx(profile, memory, outdir)

    if "cat" not in profile:
        print(f"机型 {args.model} 未声明可提取的 CAT 表", file=sys.stderr)
        return 2
    data = (args.firmware or _resolve(profile, profile["fram"]["bin"])).read_bytes()
    if "dispatch" in cat and (args.dispatch or "service_menu" not in profile):
        outdir = args.outdir or _resolve(profile, "cat")
        build_h8_dispatch(profile, data, outdir)
    if "service_menu" in profile:
        outdir = args.outdir or _resolve(profile, "service_menu")
        return build_h8_service(profile, data, outdir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
