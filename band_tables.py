#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""区域 ID → TX 频段表提取（RX 系机型，如 FT-710）。

从解出的 S-record 直接按地址读取：

* 区域名表：定长字符串池（首地址/步长/条数内置）。
* 每个区域的频段表：连续 u32 LE ``{start_hz, end_hz}`` 对；条目数由
  相邻表地址差精确推出（``contiguous_next`` 自检表首尾相接）。

输出 CSV（明细）与 Markdown（汇总），供报告直接引用。

用法::

    python3 band_tables.py --model ft710
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sfl  # noqa: E402

# ---------------------------------------------------------------- 机型常量
MODELS = {'ft710': {'name': 'Yaesu FT-710 (MAIN V01-12)',
           'root': 'FT-710',
           'fram': {'bin': 'decoded/firmware/FT-710_MAIN_V0112.srec'},
           'band': {'region_names_addr': '0xFFF8EC34',
                    'region_name_stride': 15,
                    'region_name_count': 15,
                    'contiguous_next': {'0xFFF8884C': '0xFFF888A4',
                                        '0xFFF888A4': '0xFFF8894C',
                                        '0xFFF8894C': '0xFFF88964',
                                        '0xFFF88964': '0xFFF889B4',
                                        '0xFFF889B4': '0xFFF88A0C',
                                        '0xFFF88A0C': '0xFFF88A6C'},
                    'regions': [['0x4380', 'B2(EU)', '0xFFF8884C', 11, '11 段；与 0x60E6/0x020B 共用'],
                                ['0x60E6', 'C2(UK)', '0xFFF8884C', 11, '11 段；与 0x4380/0x020B 共用'],
                                ['0x020B',
                                 'unconfirmed',
                                 '0xFFF8884C',
                                 11,
                                 '11 段；与 0x4380/0x60E6 共用'],
                                ['0x315B', 'USA_MC', '0xFFF888A4', 21, '美国业余段 + 11 个 60 m 信道'],
                                ['0x306F', 'USA / wide', '0xFFF8894C', 3, '3 段宽表'],
                                ['0x50E2',
                                 'unconfirmed / wide',
                                 '0xFFF8894C',
                                 3,
                                 '3 段宽表；旧报告误标 CHINA/10 段'],
                                ['0x9CF7', 'unconfirmed / wide', '0xFFF8894C', 3, '3 段宽表'],
                                ['0xA4C5', 'unconfirmed / wide', '0xFFF8894C', 3, '3 段宽表'],
                                ['0xB5A7', 'unconfirmed / wide', '0xFFF8894C', 3, '3 段宽表'],
                                ['0x7753',
                                 'unconfirmed / 10-row',
                                 '0xFFF88964',
                                 10,
                                 '10 段；US-style，无 60 m'],
                                ['0xD32D',
                                 'unconfirmed / 10-row',
                                 '0xFFF88964',
                                 10,
                                 '10 段；US-style，无 60 m'],
                                ['0xA983',
                                 'unconfirmed / 11-row',
                                 '0xFFF889B4',
                                 11,
                                 '11 段；含 5.3515–5.3665 MHz 与 50–52 MHz'],
                                ['0xD950',
                                 'unconfirmed / 12-row',
                                 '0xFFF88A0C',
                                 12,
                                 '12 段；含 5.25–5.4065 MHz 与 70–70.5 MHz'],
                                ['0x1CB9', 'DEV', '0xFFF88A6C', 1, '1 段：30 kHz–75 MHz']]}},
  'ftx1': {'name': 'Yaesu FTX-1 (MAIN V01-13)', 'root': 'FTX-1',
           'fram': {'bin': 'decoded/firmware/FTX-1_MAIN_V0113.srec'},
           'band': {'region_names_addr': '0xFFE9CC5A',
                    'region_name_stride': 6, 'region_name_offset': 2,
                    'region_name_count': 13, 'entry_stride': 16,
                    'source_note': '从 `FTX-1_MAIN_V0113.SFL` 解码后直接读取（32-bit Hz）。',
                    'dispatch_note': '区域码 → 表地址来自 `0xFFEC7C2B` 的 cmp 链；区域码由 `0xFFEC85CC` 读取。',
                    'region_names_note': '每项前缀 2 B 即区域码，名称与区域 ID 一一对应。',
                    'notes': [
                        '- 区域码 = `(FRAM[0x0109]<<8)|FRAM[0x010A]`；`0xFFEC85CC` 读取，`0xFFEC85F6` 写入。',
                        '- `0xFFEC7C2B` 分派链：`0x4380/0x25BA→0xFFE963A4`；`0x315B/0x50E2→0xFFE962E4`；`0xA983/0xB5A7/0xD32D→0xFFE96414`；`0xD950/0xA4C5→0xFFE963C4`；`0x6DA0/0x7753→0xFFE96434`。',
                        '- `0x1CB9`(DEV) 无对应表，固件不额外限制；`0x268D` 为未定义。',
                        '- 表项 16 B：u32 start_hz、u32 end_hz、u8 band、3 B 填充、u32 附加参数；本工具只取前 8 B。'],
                    'regions': [
                        ['0x4380', 'JPN', '0xFFE963A4', 2, '日本：29.61-29.70 / 439.00-440.00 MHz'],
                        ['0x25BA', 'JPN', '0xFFE963A4', 2, '日本（第二码）：同上'],
                        ['0x315B', 'USA', '0xFFE962E4', 12, '美国：含 60 m 信道与 1.25 m'],
                        ['0x50E2', 'USA', '0xFFE962E4', 12, '美国（第二码）：同上'],
                        ['0xD32D', 'CHN', '0xFFE96414', 2, '中国：145.6-145.8 / 438.2-439.45 MHz'],
                        ['0xA983', 'EU ', '0xFFE96414', 2, '欧洲 B2：同上'],
                        ['0xB5A7', 'EU ', '0xFFE96414', 2, '欧洲 B2（第二码）：同上'],
                        ['0xD950', 'UK ', '0xFFE963C4', 5, '英国 C2：29.66-29.69 / 50.72-50.86 / 145.6-145.8 / 433.0-433.4 / 434.6-435.0'],
                        ['0xA4C5', 'UK ', '0xFFE963C4', 5, '英国 C2（第二码）：同上'],
                        ['0x7753', 'AUS', '0xFFE96434', 4, '澳洲：146.6-147.0 / 147.0-147.4 / 438.0-438.75 / 439.75-440.0'],
                        ['0x6DA0', 'EXP', '0xFFE96434', 4, 'EXP(B3)：同上'],
                        ['0x1CB9', 'DEV', '0x0', 0, '无 TX 限制表'],
                        ['0x268D', '---', '0x0', 0, '未定义区域']],
                    'contiguous_next': {'0xFFE962E4': '0xFFE963A4',
                                        '0xFFE963A4': '0xFFE963C4',
                                        '0xFFE963C4': '0xFFE96414',
                                        '0xFFE96414': '0xFFE96434'}}}}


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


def read_u32(memory, address):
    return int.from_bytes(bytes(memory.get(address + i, 0xFF) for i in range(4)), "little")


def read_cstring(memory, address, limit):
    raw = bytes(memory.get(address + i, 0x00) for i in range(limit))
    return raw.split(b"\x00", 1)[0].decode("ascii", "replace")


def load_memory(profile: dict, firmware: Path | None = None):
    path = firmware or _resolve(profile, profile["fram"]["bin"])
    raw = path.read_bytes()
    if raw.lstrip().startswith(b"S"):
        memory, _ = sfl.parse_srec(raw)
        return memory
    header, cipher, _, _, _ = sfl.validate_sfl(raw)
    framing = sfl.resolve_framing(cipher, sfl.FRAMING_AUTO, header)
    memory, _ = sfl.parse_srec(sfl.decode_payload(cipher, framing))
    return memory


def extract(profile: dict, memory):
    band = profile["band"]
    stride = band["region_name_stride"]
    offset = int(band.get("region_name_offset", 0))
    names = [
        read_cstring(memory, _int(band["region_names_addr"]) + stride * i + offset,
                     stride - offset)
        for i in range(band["region_name_count"])
    ]
    entry_stride = int(band.get("entry_stride", 8))
    contiguous = {_int(k): _int(v) for k, v in band.get("contiguous_next", {}).items()}
    tables = []
    for entry in band["regions"]:
        region_id, name, address, count, note = entry[:5]
        region_id, address, count = _int(region_id), _int(address), int(count)
        expected = contiguous.get(address)
        if expected is not None and address + entry_stride * count != expected:
            raise AssertionError(
                f"{name} 表条目数自检失败: 0x{address:08X} + {count}*{entry_stride} != 0x{expected:08X}")
        pairs = [(read_u32(memory, address + entry_stride * i),
                  read_u32(memory, address + entry_stride * i + 4))
                 for i in range(count)]
        tables.append({"region_id": region_id, "name": name, "address": address,
                       "note": note, "pairs": pairs})
    return names, tables


def write_csv(path, tables):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        # 沿用原始生成器的默认行尾（CRLF）。
        writer = csv.writer(fh, lineterminator="\r\n")
        writer.writerow(["region_id", "region", "table_address", "index",
                         "start_hz", "end_hz", "start_mhz", "end_mhz", "width_hz"])
        for table in tables:
            for index, (start, end) in enumerate(table["pairs"]):
                writer.writerow([
                    f"0x{table['region_id']:04X}", table["name"],
                    f"0x{table['address']:08X}", index, start, end,
                    f"{start / 1_000_000:.6f}", f"{end / 1_000_000:.6f}", end - start,
                ])


def write_markdown(path, profile, names, tables):
    band = profile["band"]
    name_addr = _int(band["region_names_addr"])
    stride = band["region_name_stride"]
    offset = int(band.get("region_name_offset", 0))
    entry_stride = int(band.get("entry_stride", 8))
    source = band.get("source_note") or f"从 `{profile['fram']['bin']}` 解码后直接读取。"
    dispatch = band.get("dispatch_note", "")
    # 同一张 ROM 表可能被多个区域 ID 共用；明细只写一次。
    unique, users = {}, {}
    for table in tables:
        key = (table["address"], len(table["pairs"]))
        unique.setdefault(key, table)
        users.setdefault(key, []).append(f"0x{table['region_id']:04X}")

    lines = [
        f"# {profile.get('name') or profile.get('id', '')} 区域频段表（自动生成）",
        "",
        source,
        f"每个表项为 u32 LE `{{start_hz, end_hz}}`（表项步长 {entry_stride} B）；"
        "`end` 通常为上限 + 1。",
        "",
    ]
    if dispatch:
        lines += [f"> {dispatch}", ""]
    lines += [
        "## 区域 ID → 表地址",
        "",
        "| 区域 ID | 名称 | 表地址 | 条目数 | 说明 |",
        "|---|---|---|---:|---|",
    ]
    for table in tables:
        addr = f"`0x{table['address']:08X}`" if table["pairs"] else "—"
        lines.append(f"| `0x{table['region_id']:04X}` | {table['name']} | "
                     f"{addr} | {len(table['pairs'])} | {table['note']} |")
    lines += ["", "## 频段明细", ""]
    for key, table in unique.items():
        if not table["pairs"]:
            continue
        ids = "、".join(users[key])
        lines += [f"### 表 `0x{table['address']:08X}`（{len(table['pairs'])} 段，区域 {ids}）", "",
                  "| # | start (Hz) | end (Hz) | 起始 MHz | 结束 MHz | 宽度 (Hz) |",
                  "|---:|---:|---:|---:|---:|---:|"]
        for index, (start, end) in enumerate(table["pairs"]):
            lines.append(f"| {index} | {start} | {end} | {start / 1e6:.6f} | "
                         f"{end / 1e6:.6f} | {end - start} |")
        lines.append("")
    lines += ["## 区域名表", "",
              f"首项地址 `0x{name_addr:08X}`，步长 {stride} 字节"
              + (f"，名称前跳过 {offset} B 的区域码。" if offset else "。"),
              band.get("region_names_note") or "名称与区域 ID 的对应关系未在固件中确认；本表只记录字符串顺序。", "",
              "| # | 地址 | 名称 |", "|---:|---|---|"]
    for index, name in enumerate(names):
        lines.append(f"| {index} | `0x{name_addr + stride * index + offset:08X}` | `{name}` |")
    notes = band.get("notes") or [
        "- 区域 ID 由 `FUN_fffb3b33` 从 EEPROM `0x10F`/`0x110` 读取并拼成 16-bit。",
        "- 区域 ID 到表地址的选择发生在代码分支中，ROM 内没有一张连续的分派表。",
        "- 未列出的区域 ID 得到 0 段，固件默认不允许发射（`0xFFFB3808`）。",
        "- 表后紧邻的浮点/其他数据不应按 `{start,end}` 继续解析；本工具使用显式条目数，避免越界。",
    ]
    lines += ["", "## 备注", ""]
    lines += [n if n.startswith("-") else f"- {n}" for n in notes]
    lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def build_parser():
    p = argparse.ArgumentParser(description="区域 ID → TX 频段表提取")
    add_model_argument(p)
    p.add_argument("--firmware", type=Path, default=None)
    p.add_argument("--csv", type=Path, default=None)
    p.add_argument("--markdown", type=Path, default=None)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    profile = get_model(args.model)
    if "band" not in profile:
        print(f"机型 {args.model} 未声明 band 表", file=sys.stderr)
        return 2
    memory = load_memory(profile, args.firmware)
    names, tables = extract(profile, memory)
    csv_path = args.csv or _resolve(profile, "report/region_tables.csv")
    md_path = args.markdown or _resolve(profile, "report/region_tables.md")
    write_csv(csv_path, tables)
    write_markdown(md_path, profile, names, tables)
    print(f"regions         : {len(tables)}")
    print(f"wrote           : {csv_path}")
    print(f"wrote           : {md_path}")
    for table in tables:
        print(f"  0x{table['region_id']:04X}  {table['name']:<10s} "
              f"0x{table['address']:08X}  {len(table['pairs']):>2d} 对")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
