#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""静态 FRAM/EEPROM 访问扫描器（多机型）。

读取反汇编清单，找出对机型内置 FRAM 原语的每次调用，
推断寄存器实参（地址/长度/RAM 指针），并输出两个 CSV：

* ``access_sites.csv`` —— 每个访问点（调用地址、原语、基址、长度、解析度、证据）
* ``fram_map.csv``     —— 机型内置的 FRAM 分区表

两个 CPU 架构后端：

* ``rx``（Renesas RX，如 FT-710）：8 位十六进制地址，``bsr.a/bsr.w`` 调用，
  ``mov.w/l #imm, rN`` 与 ``add/sub #imm, rM, rD`` 的立即数解析。
* ``h8``（H8/300H，如 FT-891/FTDX10）：``jsr @0x…:24`` 调用，``mov.#imm,reg``
  与后自增副作用 ``r1 += size``。

它不做猜测：地址由计算或由函数参数传入时，标记为 ``computed`` / ``parameter``。
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

# ---------------------------------------------------------------- 机型常量
MODELS = {'ft710': {'name': 'Yaesu FT-710 (MAIN V01-12)',
           'cpu': 'rx',
           'root': 'FT-710',
           'fram': {'size': 32768,
                    'ram_base': 17999,
                    'primitives': {'0xFFFB14A4': ['block_read', None],
                                   '0xFFFB14ED': ['block_write', None]},
                    'wrappers': {'0xFFFB063E': 'block_read', '0xFFFB0651': 'block_write'},
                    'spi_helpers': ['0xFFFB15AA', '0xFFFB15EF'],
                    'driver_start': '0xFFFB142B',
                    'driver_end': '0xFFFB1645',
                    'regions': [[0,
                                 10,
                                 'header / settings version',
                                 '0x464F',
                                 'confirmed',
                                 '0xFFFB0229 reads 10 B; 0xFFFB142B rewrites 0x0005..0x0008 '
                                 'counter + 0x0009 flag'],
                                [10,
                                 271,
                                 'settings block A (261 B)',
                                 '0x464F+0x000A',
                                 'confirmed',
                                 '0xFFFB025C / 0xFFFB0532 / 0xFFFB0540'],
                                [271,
                                 274,
                                 'region ID / board flags (3 B)',
                                 '0x464F+0x010F',
                                 'confirmed',
                                 '0xFFFB026F / 0xFFFB0544; region=(0x010F<<8)|0x0110; 0x0111 board '
                                 'flags'],
                                [274,
                                 3514,
                                 '90 B records, page 0 (36 entries)',
                                 '0x464F+0x0112',
                                 'confirmed',
                                 '0xFFFB0303 addr=0x112+page*0xCA8+group*0x438+idx*90'],
                                [3514,
                                 6754,
                                 '90 B records, page 1 (36 entries)',
                                 '0x464F+0x0DBA',
                                 'confirmed',
                                 '0xFFFB0303; page offset 0xCA8 = 36*90'],
                                [6754,
                                 6778,
                                 'record control / index (24 B)',
                                 '0x464F+0x1A62',
                                 'inferred',
                                 '0xFFFB02CF writes 24 B; 0xFFFBB5D0 reads 0x1A62/0x1A6E'],
                                [6778,
                                 6913,
                                 'record-list control (135 B)',
                                 '0x464F+0x1A7A',
                                 'confirmed',
                                 '0xFFFB02CF and 0xFFFB0376 write 135 B at 0x1A7A'],
                                [6913,
                                 17443,
                                 '90 B records 0..116 (117 entries)',
                                 '0x464F+0x1B01',
                                 'confirmed',
                                 '0xFFFB0376 addr=0x1B01+idx*90; idx<117 normal path'],
                                [17443,
                                 18883,
                                 '90 B special records 117..132 (16)',
                                 '0x464F+0x4423',
                                 'confirmed',
                                 '0xFFFA6A7F special-cases idx 117..132'],
                                [18883,
                                 18900,
                                 'record prefix (17 B)',
                                 '0x464F+0x49C3',
                                 'confirmed',
                                 '0xFFFB03E1 writes 17 B then 90 B records'],
                                [18900,
                                 19800,
                                 '90 B records 0..9 (10 entries)',
                                 '0x464F+0x49D4',
                                 'confirmed',
                                 '0xFFFB03E1 addr=0x49D4+idx*90; 917 B block ends 0x4D58'],
                                [19800,
                                 20560,
                                 '152 B records (5 entries)',
                                 '0x464F+0x4D58',
                                 'confirmed',
                                 '0xFFFB0450 type 0: 0x4D58+idx*152; 5*152=0x2F8'],
                                [20560,
                                 20815,
                                 '51 B records (5 entries)',
                                 '0x464F+0x5050',
                                 'confirmed',
                                 '0xFFFB0450 type 1: 0x5050+idx*51; 5*51=0xFF'],
                                [20815,
                                 21065,
                                 '50 B records (5 entries)',
                                 '0x464F+0x514F',
                                 'confirmed',
                                 '0xFFFB0450 type 2: 0x514F+idx*50; 5*50=0xFA'],
                                [21065,
                                 21467,
                                 'log / auxiliary (402 B)',
                                 '0x464F+0x5249',
                                 'confirmed',
                                 '0xFFFB0509 writes 402 B from 0x5249'],
                                [21467,
                                 22583,
                                 'menu and power settings (1116 B)',
                                 '0x464F+0x53DB',
                                 'confirmed',
                                 '0xFFFB02CF writes 0x45C B; MAX POWER 0x549F..0x54A2; RF power '
                                 '0x55A9..0x55AC; 0x549C is parametric EQ'],
                                [22583,
                                 32768,
                                 'unallocated',
                                 '',
                                 'inferred',
                                 'no normal-path writer; reached only via SP W service command']],
                    'disasm': ['disasm/main_fram_driver.txt', 'disasm/main_cat_dispatch.txt'],
                    'bin': 'decoded/firmware/FT-710_MAIN_V0112.srec',
                    'out': 'fram/evidence/access_sites.csv',
                    'map': 'fram/fram_map.csv'}},
 'ft891': {'name': 'Yaesu FT-891 (MAIN AH065_M_V0110)',
           'cpu': 'h8',
           'root': 'FT-891',
           'fram': {'size': 32768,
                    'ram_base': None,
                    'primitives': {'0x37E2': ['write', 1],
                                   '0x3762': ['read', 1],
                                   '0x387C': ['block_write', None],
                                   '0x379C': ['block_read', None]},
                    'wrappers': {},
                    'spi_helpers': ['0x391C', '0x3954'],
                    'driver_start': '0x3762',
                    'driver_end': '0x39A0',
                    'regions': [[0, 2, 'reserved', '', 'unknown', 'no normal-path reference'],
                                [2,
                                 4,
                                 'magic slot 1',
                                 '',
                                 'confirmed',
                                 '0x2474 write A5; 0x24A6/AC read back vs 0xA55A'],
                                [4,
                                 6,
                                 'magic slot 2',
                                 '',
                                 'confirmed',
                                 '0x247A/8C write 5A; 0x24A6/AC read back'],
                                [6,
                                 8,
                                 'config pair (TS/power/mode)',
                                 '0xFF200A/0xFF200B',
                                 'confirmed',
                                 'boot 0x1614->0x24F0 load; 0x2502/0x250C save; '
                                 'TS=RAM[0xFF200B]&0x07; class=&0x18 (0x1492); mode=bits5-6 '
                                 '(selector 0x26C8A), overwritten from port 0xFFFF4D by 0xA9A'],
                                [8,
                                 9,
                                 'init flag',
                                 '',
                                 'confirmed',
                                 '0x2520/2E read; 0x2548 write on match'],
                                [9,
                                 10,
                                 'reserved',
                                 '',
                                 'unknown',
                                 'no reference (FTDX10 uses settings version here)'],
                                [10,
                                 312,
                                 'internal settings blk0 (302B)',
                                 '0xFF8BA2',
                                 'confirmed',
                                 'block rw len 0x12E (0x1648 read / 0x24D8 write) -> 0x0A..0x137; '
                                 'SP upper bound <0x138 (0x1D3A2)'],
                                [312, 336, 'reserved', '', 'unknown', 'gap'],
                                [336,
                                 686,
                                 'internal settings blk1 (350B)',
                                 '0xFF8CD0',
                                 'confirmed',
                                 '0x1830 writes 0x15E B; 0x2552 writes 0x96 B to 0x0150; '
                                 '0x2576 writes 0xC8 B to 0x01E6; contains power fields'],
                                [686,
                                 1446,
                                 'reserved / undocumented',
                                 '',
                                 'unknown',
                                 'no immediate base reference'],
                                [1446,
                                 1706,
                                 'CW message 5x52B',
                                 '',
                                 'confirmed',
                                 '0x229E writes 5x0x34 bytes (template 0x22C6)'],
                                [1706,
                                 1956,
                                 'RTTY/PSK message 5x50B',
                                 '',
                                 'confirmed',
                                 '0x2362 writes 5x0x32 bytes (template 0x238E)'],
                                [1956, 2206, 'reserved / undocumented', '', 'unknown', 'gap'],
                                [2206,
                                 3376,
                                 'band stack bank0 (13x90B, A group)',
                                 '',
                                 'confirmed',
                                 '0x1AC2->0x1BD0 loop 13x calls 90B writer 0x1BE2'],
                                [3376,
                                 4546,
                                 'band stack bank1 (13x90B, A group)',
                                 '',
                                 'confirmed',
                                 '0x1ACA->0x1BD0'],
                                [4546,
                                 5716,
                                 'band stack bank2 (13x90B, A group)',
                                 '',
                                 'confirmed',
                                 '0x1AD2->0x1BD0'],
                                [5716,
                                 6886,
                                 'band stack bank3 (13x90B, B group)',
                                 '',
                                 'confirmed',
                                 '0x1ADA->0x1BD0'],
                                [6886,
                                 8056,
                                 'band stack bank4 (13x90B, B group)',
                                 '',
                                 'confirmed',
                                 '0x1AE2->0x1BD0'],
                                [8056,
                                 9226,
                                 'band stack bank5 (13x90B, B group)',
                                 '',
                                 'confirmed',
                                 '0x1AEA->0x1BD0'],
                                [9226,
                                 9316,
                                 'VFO state A (90B)',
                                 '',
                                 'inferred',
                                 '0x2F1C base 0x240A to 90B writer 0x2EE4'],
                                [9316,
                                 9406,
                                 'VFO state B (90B)',
                                 '',
                                 'inferred',
                                 'second 90B slot before control bytes'],
                                [9406,
                                 9413,
                                 'band control 7B',
                                 '',
                                 'confirmed',
                                 '0x1B06/0x1B10/0x1B1A-0x1B32 byte writes; 0x2FAA 5B block write; '
                                 '0x1670 read'],
                                [9413,
                                 10043,
                                 'stack/QMB records 7x90B',
                                 '',
                                 'inferred',
                                 '0x2F6E computes 0x24C5 + n*90; init loop 0x1B42 runs 5x'],
                                [10043,
                                 10076,
                                 'memory control 33B',
                                 '',
                                 'confirmed',
                                 'init 0x1B5A-0x1B86: two flag bytes + two 15B bitmaps'],
                                [10076,
                                 20606,
                                 'memory channels 117x90B',
                                 '',
                                 'confirmed',
                                 '0x2F5A computes 0x275C + n*90; 0x2943 block rw 0x17BF0/0x1D96C'],
                                [20606,
                                 21776,
                                 'presets 13x90B',
                                 '',
                                 'confirmed',
                                 '0x1BA2 loops 13x calling 90B writer 0x1BE2'],
                                [21776,
                                 21866,
                                 'special preset 1x90B',
                                 '',
                                 'inferred',
                                 '0x1BC6 calls 0x1BE2 once at 0x5510'],
                                [21866,
                                 32768,
                                 'unused',
                                 '',
                                 'inferred',
                                 'no reference; SPW/SPR limit addr <0x8000 (0x1D2BA/0x1D31A)']],
                    'disasm': ['disasm/main.txt'],
                    'bin': 'decoded/AH065_M_V0110.bin',
                    'out': 'fram/evidence/access_sites.csv',
                    'map': 'fram/fram_map.csv'}},
 'ftdx10': {'name': 'Yaesu FTDX10 (MAIN V01-15)',
            'cpu': 'h8',
            'root': 'FTDX10_Firmware',
            'fram': {'size': 32768,
                     'ram_base': None,
                     'primitives': {'0xA528': ['write', 1],
                                    '0xA4A8': ['read', 1],
                                    '0xA5C2': ['block_write', None],
                                    '0xA4E2': ['block_read', None]},
                     'wrappers': {},
                     'spi_helpers': ['0xA662', '0xA69A'],
                     'driver_start': '0xA4A8',
                     'driver_end': '0xA700',
                     'regions': [[0, 2, 'reserved', '', 'unknown', 'no normal-path reference'],
                                 [2, 6, 'magic', '', 'confirmed', 'boot validation'],
                                 [6,
                                  8,
                                  'config pair',
                                  '0xFF2006/07',
                                  'confirmed',
                                  '0x8F0C / 0x8F1E'],
                                 [8, 9, 'init flag', '', 'confirmed', '0x8F38 read / 0x8F5A write'],
                                 [9,
                                  10,
                                  'settings version',
                                  '',
                                  'confirmed',
                                  'boot compatibility check'],
                                 [10,
                                  381,
                                  'internal settings (371B)',
                                  '0xFFA948-0xFFAABA',
                                  'confirmed',
                                  '0x7EFA default init; 0x7E3C read; 0x8F02 save; cmp #0x17D'],
                                 [381, 752, 'reserved', '', 'unknown', 'no normal-path reference'],
                                 [752,
                                  757,
                                  'factory / destination params',
                                  '0xFF9886, 0xFFA934',
                                  'inferred',
                                  '0xDC74 / 0x27F76 write; 0x28034 read'],
                                 [757, 768, 'reserved', '', 'unknown', 'no normal-path reference'],
                                 [768,
                                  1168,
                                  'user settings (400B)',
                                  '0xFFAABC-0xFFAC4B',
                                  'confirmed',
                                  'init 0x8074/0x8082 from 0x82A6; 0x8F6A/0x8F7E front; '
                                  '0x8F92/0x8FA6 back'],
                                 [1168,
                                  1928,
                                  'message memory 5x152B',
                                  '',
                                  'inferred',
                                  '0x8A8C init 5x152; 0x3196A address; 0x31A00 read'],
                                 [1928,
                                  2188,
                                  'message bank 5x52B (CW)',
                                  '',
                                  'inferred',
                                  '0x8B3E init; 0x8FD6 address; 0x901C read'],
                                 [2188,
                                  2438,
                                  'message bank 5x50B (RTTY/PSK)',
                                  '',
                                  'inferred',
                                  '0x8C02 init; 0x90AE/0x90E0 250B; 0x90C2 address'],
                                 [2438,
                                  2688,
                                  'message bank 5x50B (PSK/RTTY)',
                                  '',
                                  'inferred',
                                  '0x90F4 address; 0x9120/0x9152 250B'],
                                 [2688,
                                  3090,
                                  'circular log 100x4B',
                                  '0xFF96EE',
                                  'inferred',
                                  '0x3091A push; 0x309B6 full write; 0x7E6C read'],
                                 [3090,
                                  10110,
                                  'band stack 6x13x90B',
                                  '',
                                  'confirmed',
                                  'init 0x8436/0x856E 6x13; 0x9C94 index; 0xA0F4 read'],
                                 [10110,
                                  10123,
                                  'band-stack control',
                                  '0xFFAC4C',
                                  'confirmed',
                                  '0x7E48 / 0xBF2E'],
                                 [10123,
                                  11203,
                                  'per-band VFO snapshots 12x90B',
                                  '',
                                  'inferred',
                                  '0x9DE8 n*90; 0xBF2E save; init 0x84C0 writes 10 only'],
                                 [11203,
                                  11293,
                                  'VFO-A current state 90B',
                                  '',
                                  'confirmed',
                                  '0x9D54 / 0xA240'],
                                 [11293,
                                  11383,
                                  'VFO-B current state 90B',
                                  '',
                                  'confirmed',
                                  '0x9D5A / 0xA262'],
                                 [11383,
                                  11417,
                                  'memory/band control 34B (2+16+16)',
                                  '0xFFAC5D',
                                  'confirmed',
                                  '0x7E7A read 33B; 0x2944 block'],
                                 [11417,
                                  21947,
                                  'memory channels 117x90B',
                                  '',
                                  'confirmed',
                                  '0xA326 / 0xA346; 0xA38E'],
                                 [21947,
                                  23117,
                                  '5MHz presets 13x90B',
                                  '',
                                  'inferred',
                                  '0x8540; templates 0x884E/0x8904'],
                                 [23117,
                                  23207,
                                  '5MHz special VFO 1x90B',
                                  '',
                                  'inferred',
                                  '0x8564; templates 0x89BA/0x89C8'],
                                 [23207,
                                  23259,
                                  'per-band aux 13x4B',
                                  '0xFF98A8',
                                  'inferred',
                                  'init 0x8CD8 writes 0x34; 0x8D20 / 0x8D60'],
                                 [23259,
                                  23337,
                                  'per-band aux 13x6B',
                                  '0xFF98AC',
                                  'inferred',
                                  'init 0x8DF2 writes 0x4E; 0x8D8E / 0x8DDA; 0x11C38'],
                                 [23337,
                                  32768,
                                  'unused',
                                  '',
                                  'inferred',
                                  'no normal-path reference; service write 0x2D054 can target any '
                                  '<0x8000']],
                     'disasm': ['hardware/files/disasm/main_disasm.txt'],
                     'bin': 'decoded/firmware/FTDX10_MAIN_V0115.bin',
                     'out': 'fram/evidence/access_sites.csv',
                     'map': 'fram/fram_map.csv'}}}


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


# ---------------------------------------------------------------- 数据类


@dataclass
class Instruction:
    addr: int
    raw: str
    text: str


@dataclass
class Resolution:
    kind: str          # immediate | computed | parameter | unknown | partial | fixed
    value: Optional[int]
    evidence: str


@dataclass
class Access:
    call_addr: int
    primitive: int
    access: str
    base: Optional[int]
    size: Optional[int]
    ram_ptr: Optional[int]
    base_resolution: str
    size_resolution: str
    ram_resolution: str
    region: str
    evidence: str


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    name: str
    ram_mirror: str
    confidence: str
    evidence: str

    @property
    def size(self) -> int:
        return self.end - self.start


def _regions_from(profile: dict) -> tuple[Region, ...]:
    return tuple(
        Region(int(r[0]), int(r[1]), r[2], r[3], r[4], r[5])
        for r in profile["fram"].get("regions", [])
    )


def region_for(regions: Sequence[Region], addr: int) -> Optional[Region]:
    for region in regions:
        if region.start <= addr < region.end:
            return region
    return None


# ---------------------------------------------------------------- 后端接口


class Backend:
    """CPU 架构相关的指令解析与寄存器解析。"""

    def parse_disasm_text(self, text: str) -> list[Instruction]:
        raise NotImplementedError

    def find_accesses(self, insns, primitives, wrappers, regions) -> list[Access]:
        raise NotImplementedError


# ---------------------------------------------------------------- H8 后端


H8_LINE_RE = re.compile(r"^\s*([0-9a-f]{3,6}):\t([0-9a-f ]*?)\s*(?:\t(.*))?$")
H8_JSR_RE = re.compile(r"^jsr\s+@0x([0-9a-f]+):24$")

H8_NO_WRITE = {
    "cmp", "btst", "bra", "bne", "beq", "bcs", "bcc", "bhi", "bls", "bge",
    "blt", "bgt", "ble", "bmi", "bpl", "bvs", "bvc", "jmp", "rts", "jsr",
    "nop", "sleep", "andc", "orc", "xorc", "ldc", "bld",
}
H8_SINGLE_WRITE = {
    "inc", "dec", "shll", "shlr", "shal", "shar", "rotl", "rotr", "rotxl",
    "rotxr", "not", "neg", "extu", "exts",
}


class H8Backend(Backend):
    def parse_disasm_text(self, text: str) -> list[Instruction]:
        insns: list[Instruction] = []
        current = None
        for line in text.splitlines():
            m = H8_LINE_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = m.group(2).strip()
            mnemonic = (m.group(3) or "").strip()
            if mnemonic:
                if current is not None:
                    insns.append(Instruction(*current))
                current = [addr, raw, mnemonic]
            elif current is not None:
                current[1] += " " + raw
        if current is not None:
            insns.append(Instruction(*current))
        return insns

    @staticmethod
    def _reg_aliases(reg: str) -> set[str]:
        if reg == "r1":
            return {"r1", "r1l", "r1h"}
        if reg == "r2":
            return {"r2", "r2l", "r2h"}
        if reg == "er3":
            return {"er3", "r3", "r3l", "r3h"}
        return {reg}

    def writes_reg(self, text: str, reg: str) -> bool:
        text = text.strip()
        if not text:
            return False
        parts = text.split(None, 1)
        op = parts[0].lower().split(".")[0]
        rest = parts[1] if len(parts) > 1 else ""
        if op in H8_NO_WRITE:
            return False
        if re.search(rf"@{reg}\+", rest):
            return True
        aliases = self._reg_aliases(reg)
        if "," in rest:
            dest = rest.rsplit(",", 1)[1].strip()
        else:
            if op not in H8_SINGLE_WRITE:
                return False
            dest = rest.strip()
        return dest in aliases

    def _immediate_write(self, text: str, reg: str) -> Optional[Resolution]:
        m = re.match(r"^mov\.([bwl])\s+#0x([0-9a-f]+),\s*(\S+)$", text.strip())
        if not m:
            return None
        width, value_s, dest = m.group(1), m.group(2), m.group(3)
        value = int(value_s, 16)
        if dest not in self._reg_aliases(reg):
            return None
        if width == "b":
            return Resolution("partial", None, f"partial write: {text}")
        if reg in ("r1", "r2") and value > 0xFFFF:
            return Resolution("computed", None, f"wide value: {text}")
        return Resolution("immediate", value, text)

    def _function_start(self, insns, index, limit=0x400) -> Optional[int]:
        lower = max(0, index - limit)
        for j in range(index - 1, lower - 1, -1):
            if re.match(r"^(rts|jmp)\b", insns[j].text):
                return j + 1
        return 0 if lower == 0 else None

    def _is_parameter(self, insns, index, reg) -> bool:
        start = self._function_start(insns, index)
        if start is None:
            return False
        for j in range(start, index):
            if self.writes_reg(insns[j].text, reg):
                return False
        return True

    def _primitive_size(self, insns, index, target) -> Optional[int]:
        pass
        return None

    def resolve_register(self, insns, index, reg, primitives, max_back=120,
                         apply_effects=False) -> Resolution:
        offset = 0
        for j in range(index - 1, max(0, index - max_back) - 1, -1):
            text = insns[j].text
            if re.match(r"^(rts|jmp|bra|bne|beq|bcs|bcc|bhi|bls|bge|blt|bgt|ble|bmi|bpl|bvs|bvc)\b", text):
                break
            m = H8_JSR_RE.match(text)
            if m:
                target = int(m.group(1), 16)
                if apply_effects and target in primitives:
                    _, fixed = primitives[target]
                    size = fixed
                    if size is None:
                        r2 = self.resolve_register(insns, j, "r2", primitives)
                        size = r2.value if r2.kind == "immediate" else None
                    if size is None:
                        break
                    offset += size
                    continue
                break
            if not self.writes_reg(text, reg):
                continue
            imm = self._immediate_write(text, reg)
            if imm is not None:
                if imm.kind == "immediate" and imm.value is not None:
                    value = imm.value + offset
                    if value > 0xFFFF:
                        return Resolution("computed", None, f"wrapped value: {text}")
                    evidence = imm.evidence
                    if offset:
                        evidence = f"{evidence} (+0x{offset:X})"
                    return Resolution("immediate", value, evidence)
                return imm
            return Resolution("computed", None, f"{insns[j].addr:#06x}: {text}")
        if self._is_parameter(insns, index, reg):
            evidence = "function parameter"
            if offset:
                evidence += f" (+0x{offset:X})"
            return Resolution("parameter", None, evidence)
        return Resolution("unknown", None, "")

    def find_accesses(self, insns, primitives, wrappers, regions) -> list[Access]:
        accesses: list[Access] = []
        for index, ins in enumerate(insns):
            m = H8_JSR_RE.match(ins.text)
            if not m:
                continue
            target = int(m.group(1), 16)
            if target not in primitives:
                continue
            access_name, fixed_size = primitives[target]
            r1 = self.resolve_register(insns, index, "r1", primitives, apply_effects=True)
            base = r1.value if r1.kind == "immediate" else None
            if fixed_size is None:
                r2 = self.resolve_register(insns, index, "r2", primitives)
                size = r2.value if r2.kind == "immediate" else None
                size_resolution = r2.kind
                er3 = self.resolve_register(insns, index, "er3", primitives)
                ram_ptr = er3.value if er3.kind == "immediate" else None
                ram_resolution = er3.kind
                evidence = (f"r1<-{r1.evidence or r1.kind}; "
                            f"r2<-{r2.evidence or r2.kind}; "
                            f"er3<-{er3.evidence or er3.kind}")
            else:
                size = fixed_size
                size_resolution = "fixed"
                ram_ptr = None
                ram_resolution = "n/a"
                evidence = f"r1<-{r1.evidence or r1.kind}"
            region = region_for(regions, base) if base is not None else None
            accesses.append(Access(
                call_addr=ins.addr, primitive=target, access=access_name,
                base=base, size=size, ram_ptr=ram_ptr,
                base_resolution=r1.kind, size_resolution=size_resolution,
                ram_resolution=ram_resolution,
                region=region.name if region else "", evidence=evidence,
            ))
        return accesses


# ---------------------------------------------------------------- RX 后端


RX_LINE_RE = re.compile(r"^([0-9a-f]{8}):\t([0-9a-f ]+?)(?:\t+(.*))?$")
RX_CALL_RE = re.compile(r"^(bsr\.[aw])\s+0x([0-9a-f]+)$")
RX_IMM_RE = re.compile(r"^#(-?(?:0x[0-9a-f]+|\d+))$")
RX_REG_RE = re.compile(r"^r(\d+)$")

RX_NO_WRITE = {
    "cmp", "cmpu", "btst", "bclr", "bset", "bnot", "bra", "beq", "bne",
    "bcs", "bcc", "bhi", "bls", "bge", "blt", "bgt", "ble", "bmi", "bpl",
    "bvs", "bvc", "bsr", "jmp", "rts", "rtsd", "rte", "brk", "int", "nop",
    "scmpu", "smovf", "smovb", "sstr", "suntil", "wait", "sync", "mvtc",
    "mvfc", "push", "pop", "pushm", "popm", "setpsw", "clrpsw", "fsetpm",
}
RX_BRANCH_RE = re.compile(
    r"^(bra|beq|bne|bcs|bcc|bhi|bls|bge|blt|bgt|ble|bmi|bpl|bvs|bvc|"
    r"bsr|jmp|rts|rtsd|rte|brk|int)\b"
)


class RxBackend(Backend):
    def parse_disasm_text(self, text: str) -> list[Instruction]:
        insns: list[Instruction] = []
        for line in text.splitlines():
            m = RX_LINE_RE.match(line)
            if not m:
                continue
            insns.append(Instruction(
                int(m.group(1), 16), m.group(2).strip(), (m.group(3) or "").strip()))
        return insns

    @staticmethod
    def _value(token: str) -> Optional[int]:
        m = RX_IMM_RE.match(token.strip())
        if not m:
            return None
        text = m.group(1)
        return int(text, 16) if text.lower().startswith(("0x", "-0x")) else int(text)

    @staticmethod
    def _split_operands(text: str) -> list[str]:
        parts, depth, current = [], 0, []
        for ch in text:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append("".join(current).strip())
                current = []
            else:
                current.append(ch)
        if current:
            parts.append("".join(current).strip())
        return parts

    def writes_reg(self, text: str, reg: str) -> bool:
        if not text:
            return False
        op = text.split(None, 1)[0].split(".")[0]
        if op in RX_NO_WRITE:
            return False
        rest = text[len(text.split(None, 1)[0]):].strip()
        operands = self._split_operands(rest)
        if not operands:
            return False
        return operands[-1] == reg

    def _immediate_write(self, text: str, reg: str, resolve) -> Optional[Resolution]:
        op = text.split(None, 1)[0]
        rest = text[len(op):].strip()
        operands = self._split_operands(rest)
        if op.startswith("mov."):
            if len(operands) != 2 or operands[1] != reg:
                return None
            width = op.split(".")[1]
            value = self._value(operands[0])
            if value is None:
                return None
            if width == "b":
                return Resolution("partial", None, f"partial write: {text}")
            if value < 0 or value > 0xFFFFFFFF:
                return Resolution("computed", None, f"wide value: {text}")
            if reg in ("r1", "r2", "r3") and value > 0xFFFF:
                return Resolution("computed", None, f"wide value: {text}")
            return Resolution("immediate", value, text)
        if op in ("add", "sub"):
            if len(operands) == 2:
                if operands[1] != reg:
                    return None
                imm = self._value(operands[0])
                if imm is None:
                    return None
                base = resolve(reg)
                source_text = f"{reg} before {text}"
            elif len(operands) == 3:
                _, src, dest = operands
                if dest != reg:
                    return None
                imm = self._value(operands[0])
                if imm is None:
                    return None
                base = resolve(src)
                source_text = f"{text} (from {base.evidence})"
            else:
                return None
            if base.kind != "immediate" or base.value is None:
                return Resolution("computed", None, f"{source_text} (base {base.kind})")
            value = base.value + imm if op == "add" else base.value - imm
            if value < 0 or value > 0xFFFF:
                return Resolution("computed", None, f"wrapped value: {text}")
            return Resolution("immediate", value, source_text if len(operands) == 2
                              else f"{text} (from {base.evidence})")
        return None

    def _function_start(self, insns, index, limit=0x400) -> int:
        lower = max(0, index - limit)
        for j in range(index - 1, lower - 1, -1):
            if re.match(r"^rts", insns[j].text):
                return j + 1
        return 0 if lower == 0 else lower

    def _is_parameter(self, insns, index, reg) -> bool:
        start = self._function_start(insns, index)
        for j in range(start, index):
            if self.writes_reg(insns[j].text, reg):
                return False
        return True

    def resolve_register(self, insns, index, reg, max_back=120, depth=0) -> Resolution:
        if depth > 4:
            return Resolution("computed", None, "recursion limit")
        for j in range(index - 1, max(0, index - max_back) - 1, -1):
            text = insns[j].text
            if RX_BRANCH_RE.match(text):
                break
            if RX_CALL_RE.match(text):
                break
            if not self.writes_reg(text, reg):
                continue
            imm = self._immediate_write(
                text, reg, lambda r: self.resolve_register(insns, j, r, max_back, depth + 1))
            if imm is not None:
                return imm
            op = text.split(None, 1)[0]
            if op.startswith("mov."):
                operands = self._split_operands(text[len(op):].strip())
                if len(operands) == 2 and operands[1] == reg and RX_REG_RE.match(operands[0]):
                    base = self.resolve_register(insns, j, operands[0], max_back, depth + 1)
                    if base.kind == "immediate":
                        return Resolution("immediate", base.value,
                                          f"{text} (from {base.evidence})")
            return Resolution("computed", None, f"{insns[j].addr:08X}: {text}")
        if self._is_parameter(insns, index, reg):
            return Resolution("parameter", None, "function parameter")
        return Resolution("unknown", None, "")

    def find_accesses(self, insns, primitives, wrappers, regions) -> list[Access]:
        accesses: list[Access] = []
        for index, ins in enumerate(insns):
            m = RX_CALL_RE.match(ins.text)
            if not m:
                continue
            target = int(m.group(2), 16)
            if target in primitives:
                access_name, fixed_size = primitives[target]
                r1 = self.resolve_register(insns, index, "r1")
                base = r1.value if r1.kind == "immediate" else None
                if fixed_size is None:
                    r3 = self.resolve_register(insns, index, "r3")
                    size = r3.value if r3.kind == "immediate" else None
                    r2 = self.resolve_register(insns, index, "r2")
                    ram_ptr = r2.value if r2.kind == "immediate" else None
                    r2_kind = r2.kind
                    evidence = (f"r1<-{r1.evidence or r1.kind}; "
                                f"r2<-{r2.evidence or r2.kind}; "
                                f"r3<-{r3.evidence or r3.kind}")
                    size_resolution = r3.kind
                else:
                    size = fixed_size
                    size_resolution = "fixed"
                    ram_ptr = None
                    r2_kind = "n/a"
                    evidence = f"r1<-{r1.evidence or r1.kind}"
                region = region_for(regions, base) if base is not None else None
                accesses.append(Access(
                    call_addr=ins.addr, primitive=target, access=access_name,
                    base=base, size=size, ram_ptr=ram_ptr,
                    base_resolution=r1.kind, size_resolution=size_resolution,
                    ram_resolution=r2_kind,
                    region=region.name if region else "", evidence=evidence,
                ))
            elif target in wrappers:
                accesses.append(Access(
                    call_addr=ins.addr, primitive=target, access=wrappers[target],
                    base=None, size=None, ram_ptr=None,
                    base_resolution="parameter", size_resolution="parameter",
                    ram_resolution="parameter", region="",
                    evidence="wrapper forwards r1/r2/r3 from caller",
                ))
        return accesses


# ---------------------------------------------------------------- CSV 输出


def _addr_fmt(value: int, arch: str) -> str:
    return f"0x{value:08X}" if arch == "rx" else f"0x{value:04X}"


def write_access_csv(accesses: Iterable[Access], path: Path, arch: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow([
            "call_addr", "primitive", "access", "base", "size", "ram_ptr",
            "base_resolution", "size_resolution", "ram_resolution", "region", "evidence",
        ])
        for a in sorted(accesses, key=lambda x: x.call_addr):
            writer.writerow([
                _addr_fmt(a.call_addr, arch),
                _addr_fmt(a.primitive, arch),
                a.access,
                f"0x{a.base:04X}" if a.base is not None else "",
                a.size if a.size is not None else "",
                f"0x{a.ram_ptr:08X}" if a.ram_ptr is not None else "",
                a.base_resolution, a.size_resolution, a.ram_resolution,
                a.region, re.sub(r"\s+", " ", a.evidence).strip(),
            ])


def write_region_csv(regions: Iterable[Region], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["start", "end", "size", "name", "ram_mirror", "confidence", "evidence"])
        for r in regions:
            writer.writerow([
                f"0x{r.start:04X}", f"0x{r.end:04X}", r.size, r.name,
                r.ram_mirror, r.confidence, r.evidence,
            ])


def access_summary(accesses: Sequence[Access]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for a in accesses:
        summary[a.access] = summary.get(a.access, 0) + 1
    return summary


def resolution_summary(accesses: Sequence[Access]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for a in accesses:
        summary[a.base_resolution] = summary.get(a.base_resolution, 0) + 1
    return summary


# ---------------------------------------------------------------- CLI


def _resolve(profile: dict, rel: str) -> Path:
    return REPO_ROOT / profile.get("root", "") / rel


def build_parser():
    p = argparse.ArgumentParser(description="静态 FRAM/EEPROM 访问扫描器")
    add_model_argument(p)
    p.add_argument("--disasm", type=Path, nargs="+", default=None,
                   help="反汇编清单（默认取机型内置值）")
    p.add_argument("--firmware", type=Path, default=None,
                   help="固件镜像（仅用于打印 SHA-256；默认取机型内置值）")
    p.add_argument("--out", type=Path, default=None,
                   help="访问点 CSV（默认取机型内置值）")
    p.add_argument("--map", type=Path, default=None,
                   help="FRAM 分区 CSV（默认取机型内置值）")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    profile = get_model(args.model)
    arch = profile.get("cpu")
    if arch not in ("rx", "h8"):
        print(f"机型 {args.model} 未声明 cpu（rx/h8），无法扫描", file=sys.stderr)
        return 2

    fram = profile["fram"]
    primitives = {int(k, 16): (v[0], v[1]) for k, v in fram["primitives"].items()}
    wrappers = {int(k, 16): v for k, v in fram.get("wrappers", {}).items()}
    regions = _regions_from(profile)

    disasm_paths = ([Path(p) for p in args.disasm] if args.disasm
                    else [_resolve(profile, p) for p in fram.get("disasm", [])])
    out_path = args.out or _resolve(profile, fram.get("out", "fram/evidence/access_sites.csv"))
    map_path = args.map or _resolve(profile, fram.get("map", "fram/fram_map.csv"))
    fw_path = args.firmware or (_resolve(profile, fram["bin"]) if fram.get("bin") else None)

    for path in disasm_paths:
        if not path.exists():
            print(f"error: 反汇编文件不存在: {path}", file=sys.stderr)
            return 2

    backend: Backend = RxBackend() if arch == "rx" else H8Backend()
    insns: list[Instruction] = []
    for path in disasm_paths:
        insns.extend(backend.parse_disasm_text(path.read_text(encoding="utf-8", errors="replace")))
    if arch == "rx":
        insns.sort(key=lambda ins: ins.addr)
    accesses = backend.find_accesses(insns, primitives, wrappers, regions)

    write_access_csv(accesses, out_path, arch)
    write_region_csv(regions, map_path)

    print(f"model           : {args.model} ({profile.get('name', '')})  cpu={arch}")
    if fw_path and fw_path.exists():
        data = fw_path.read_bytes()
        print(f"firmware        : {fw_path}")
        print(f"sha256          : {hashlib.sha256(data).hexdigest()}")
        print(f"size            : {len(data)} bytes (0x{len(data):X})")
    print(f"instructions    : {len(insns)}")
    print(f"FRAM call sites : {len(accesses)}")
    print(f"by access       : {access_summary(accesses)}")
    print(f"base resolution : {resolution_summary(accesses)}")
    immediate = [a.base for a in accesses if a.base is not None]
    print(f"max base        : 0x{max(immediate):04X}" if immediate else "max base        : n/a")
    print(f"wrote           : {out_path}")
    print(f"wrote           : {map_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
