#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Yaesu SFL 固件容器编解码：CRC/BIN/HEX/Motorola S-record。

支持两种容器格式：

* ``standard``（576 字节标头 + CRC32 + A6EC9E13 尾）—— FT-710、FTDX10、
  FTX-1 全部模块，以及 FT-710 的 DISPLAY/IFDSP/SDR。
* ``ah065``（416 字节 banner + ``[CHECK SUM]`` 字节和 + 0x60000 镜像）
  —— FT-891 的 MAIN/Panel。正文首行以字面量 ``VS`` 代替 ``S0``，
  其余行按 43 字节密钥流逐字节混淆（密钥下标跨行连续、模 43 回绕）。

standard 载荷有两种帧模式：

* ``continuous`` —— 整个载荷视为一条连续的密钥流。
* ``perline`` —— 载荷先按 CR 分割成块，每块独立重置密钥流；密文块以
  ``T5`` 开头（明文 ``S3``）时使用密钥偏移 17，其余块用偏移 0。

编码方向保持“文本载荷原文优先”：S-record / Intel HEX / 纯 HEX 文本按
原字节回打包，只有显式 ``--format hex`` 才把纯 HEX 解码成二进制，
从而解码→编码可得到与原始 SFL 完全一致的字节。

用法::

    python3 sfl.py decode --all <SFL 目录> -o decoded
    python3 sfl.py encode --template <原始.SFL> --plain <载荷> -o out.SFL
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

HEADER_LEN = 576
KEY = bytes([
    30, 39, 27, 18, 17, 22, 25, 23, 36, 37,
    41, 28, 13, 11, 6, 4, 3, 1, 2, 5,
    7, 12, 14, 15, 24, 29, 32, 34, 42, 43,
    8, 9, 10, 16, 19, 20, 21, 26, 31, 33, 40, 35, 38,
])
CRC_FIELD_OFFSET = 544
CRC_FIELD_LEN = 8

# CRC32 尾常数：CRC 覆盖“载荷密文 + 尾常数”。同一产品族共用一个常数。
#   FT-710 / FTDX10  A6EC9E13
#   FTX-1（主机模块） 8F93C635
#   SPA-1（外接功放） C86D6186
# 新产品未知时用 --trailer 显式指定；默认先按 [PRODUCT NAME] 查表，
# 查不到则在已知常数中试匹配。
CRC_TRAILERS: dict[str, bytes] = {
    "FT-710": bytes.fromhex("A6EC9E13"),
    "FTDX10": bytes.fromhex("A6EC9E13"),
    "FTX-1": bytes.fromhex("8F93C635"),
    "SPA-1": bytes.fromhex("C86D6186"),
}
DEFAULT_CRC_TRAILER = CRC_TRAILERS["FT-710"]

# AH065 容器（FT-891）
HEADER_LEN_AH065 = 416
IMAGE_SIZE_AH065 = 0x60000
AH065_CHECKSUM_RE = re.compile(rb"\[CHECK SUM\]\s+([0-9A-Fa-f]{8})")

SREC_ADDR_BYTES = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 7: 4, 8: 3, 9: 2}
HEX_CHARS = set(b"0123456789abcdefABCDEF \t\r\n,:;_-")

# standard 载荷帧模式
FRAMING_AUTO = "auto"
FRAMING_CONTINUOUS = "continuous"
FRAMING_PERLINE = "perline"
FRAMING_CHOICES = (FRAMING_AUTO, FRAMING_CONTINUOUS, FRAMING_PERLINE)
PERLINE_KEY_OFFSET = 17
PERLINE_T5_PREFIX = b"T5"
PERLINE_S3_PREFIX = b"S3"

HEX_TEXT_MIN = 4096


class SFLFormatError(ValueError):
    """Invalid SFL or payload format."""


def read_bytes(path):
    return Path(path).read_bytes()


# ---------------------------------------------------------------- 载荷帧


def _xor_decode(chunk, offset=0):
    return bytes((value - KEY[(offset + i) % len(KEY)]) & 0xFF
                 for i, value in enumerate(chunk))


def _xor_encode(chunk, offset=0):
    return bytes((value + KEY[(offset + i) % len(KEY)]) & 0xFF
                 for i, value in enumerate(chunk))


def decode_payload(cipher, framing=FRAMING_CONTINUOUS):
    if framing == FRAMING_PERLINE:
        return decode_payload_perline(cipher)
    return _xor_decode(cipher, 0)


def encode_payload(plain, framing=FRAMING_CONTINUOUS):
    if framing == FRAMING_PERLINE:
        return encode_payload_perline(plain)
    return _xor_encode(plain, 0)


def decode_payload_perline(cipher):
    """按 CR 分块解密；T5 块用密钥偏移 17，其余块用偏移 0。"""
    out = bytearray()
    for chunk in cipher.split(b"\r"):
        if not chunk:
            continue
        offset = PERLINE_KEY_OFFSET if chunk.startswith(PERLINE_T5_PREFIX) else 0
        out.extend(_xor_decode(chunk, offset))
    return bytes(out)


def _split_lone_cr(data):
    """按“孤 CR（后不接 LF）”切块，保留该 CR；线性扫描，避免 O(n²)。"""
    chunks = []
    start = 0
    for match in re.finditer(rb"\r(?!\n)", data):
        end = match.end()
        chunks.append(data[start:end])
        start = end
    if start < len(data):
        chunks.append(data[start:])
    return chunks


def encode_payload_perline(plain):
    """按“孤 CR（后不接 LF）”切回密文块，S3 块用偏移 17，块间以 CR 连接。"""
    chunks = _split_lone_cr(plain)
    return b"\r".join(
        _xor_encode(chunk, PERLINE_KEY_OFFSET
                    if chunk.startswith(PERLINE_S3_PREFIX) else 0)
        for chunk in chunks
    )


def _srec_score(data):
    """Return (valid, candidate) S-record line counts without raising."""
    valid = 0
    candidate = 0
    for line in re.split(rb"[\r\n]+", data):
        line = line.strip()
        if not re.fullmatch(rb"S[0-9][0-9A-Fa-f]+", line):
            continue
        if int(chr(line[1])) not in SREC_ADDR_BYTES:
            continue
        candidate += 1
        try:
            record = bytes.fromhex(line[2:].decode("ascii"))
        except ValueError:
            continue
        if (len(record) >= 2 and record[0] == len(record) - 1
                and (sum(record) & 0xFF) == 0xFF):
            valid += 1
    return valid, candidate


def _perline_is_valid(perline):
    perline_valid, perline_total = perline
    return perline_valid >= 8 and perline_valid >= perline_total * 0.9


def _perline_is_better(perline, continuous):
    perline_valid, _ = perline
    continuous_valid, _ = continuous
    return perline_valid > continuous_valid and _perline_is_valid(perline)


def detect_framing(cipher, header=b""):
    """在连续流与按行帧之间自动选择。

    官方 perline 文件的块长满足 ``(起始偏移 + 块长) % 43 == 16``，连续解密
    也能得到合法 S-record（边界为标准 CRLF）。因此先按标头产品名给一个
    先验，再用“按行解密结果是否明显更好”兜底；也可用 ``--framing``
    强制指定。
    """
    continuous = _srec_score(decode_payload(cipher, FRAMING_CONTINUOUS))
    perline = _srec_score(decode_payload(cipher, FRAMING_PERLINE))
    if "FT-710" in product_name_from_header(header):
        if _perline_is_valid(perline):
            return FRAMING_PERLINE
    if _perline_is_better(perline, continuous):
        return FRAMING_PERLINE
    return FRAMING_CONTINUOUS


def detect_plain_framing(plain, kind):
    """编码时根据明文判断帧模式；仅 S-record 文本可能按行分帧。"""
    if kind != "srec":
        return FRAMING_CONTINUOUS
    chunks = _split_lone_cr(plain)
    if len(chunks) < 2:
        return FRAMING_CONTINUOUS
    if all(chunk.startswith(b"S") for chunk in chunks):
        return FRAMING_PERLINE
    return FRAMING_CONTINUOUS


def resolve_framing(cipher, requested, header=b""):
    if requested not in FRAMING_CHOICES:
        raise SFLFormatError(f"未知帧模式: {requested}")
    if requested == FRAMING_AUTO:
        return detect_framing(cipher, header)
    return requested


# ---------------------------------------------------------------- AH065 载荷


def is_ah065(raw):
    """判断是否为 AH065 容器：416 字节 banner + [CHECK SUM] 行。"""
    return (
        len(raw) >= HEADER_LEN_AH065
        and raw[:HEADER_LEN_AH065].endswith(b"\r\n\r\n")
        and b"[CHECK SUM]" in raw[:HEADER_LEN_AH065]
    )


def decode_ah065_body(body):
    """逐行解密 AH065 混淆正文；首行 VS -> S0，密钥下标跨行连续、模 43 回绕。"""
    lines = re.split(rb"\r\n|\n", body)
    out, k, first = [], 0, True
    for line in lines:
        if not line:
            continue
        if first and line[:2] == b"VS":
            res, start = bytearray(b"S0"), 2
        else:
            res, start = bytearray(), 0
        first = False
        for c in line[start:]:
            res.append((c - KEY[k % len(KEY)]) & 0xFF)
            k += 1
        out.append(bytes(res))
    return b"\r\n".join(out) + b"\r\n"


def encode_ah065_body(plain):
    """decode_ah065_body 的逆：S0 -> 字面量 VS，其余从 KEY[0] 起加密。"""
    lines = re.split(rb"\r\n|\n", plain)
    out, k, first = [], 0, True
    for line in lines:
        if not line:
            continue
        if first and line[:2] == b"S0":
            enc, start = bytearray(b"VS"), 2
        else:
            enc, start = bytearray(), 0
        first = False
        for c in line[start:]:
            enc.append((c + KEY[k % len(KEY)]) & 0xFF)
            k += 1
        out.append(bytes(enc))
    return b"\r\n".join(out) + b"\r\n"


def ah065_image(memory, size=IMAGE_SIZE_AH065, fill=0xFF):
    image = bytearray([fill]) * size
    for addr, byte in memory.items():
        if addr >= size:
            raise SFLFormatError(f"地址 0x{addr:X} 超出镜像范围 0x{size:X}")
        image[addr] = byte
    return bytes(image)


# ---------------------------------------------------------------- standard 容器


def compute_crc(cipher, trailer=DEFAULT_CRC_TRAILER):
    import zlib
    return zlib.crc32(cipher + trailer) & 0xFFFFFFFF


def product_name_from_header(header):
    """从标头提取 [PRODUCT NAME]，用于选择默认帧模式与 CRC 尾常数。"""
    match = re.search(rb"\[PRODUCT NAME\]\s*:\s*([^\r\n*]+)", header)
    if not match:
        return ""
    return match.group(1).strip().decode("ascii", "ignore")


def resolve_crc_trailer(header, cipher, declared_crc, trailer=None):
    """确定 CRC 尾常数。

    优先用显式 ``trailer``；否则按 [PRODUCT NAME] 查 ``CRC_TRAILERS``，
    再退到逐个试匹配。全部不匹配时抛错（文件损坏或常数未知，
    用 ``--trailer`` 指定）。
    """
    if trailer is not None:
        if compute_crc(cipher, trailer) != declared_crc:
            raise SFLFormatError(
                f"CRC32 错误：标头={declared_crc:08X}，"
                f"按指定尾常数计算={compute_crc(cipher, trailer):08X}"
            )
        return trailer
    product = product_name_from_header(header)
    candidates = []
    if product in CRC_TRAILERS:
        candidates.append(CRC_TRAILERS[product])
    candidates += [v for k, v in CRC_TRAILERS.items() if v not in candidates]
    for candidate in candidates:
        if compute_crc(cipher, candidate) == declared_crc:
            return candidate
    raise SFLFormatError(
        f"CRC32 错误：标头={declared_crc:08X}，已知尾常数均不匹配"
        + (f"（产品名 {product}）" if product else "")
        + "。如为新机型，请用 --trailer 指定 4 字节尾常数"
    )


def parse_meta(header):
    """Return (type, size, crc, crc_offset) from the metadata line."""
    offset = 0
    for line in header.split(b"\r\n"):
        parts = line.split()
        if len(parts) == 3 and re.fullmatch(rb"[0-9A-Fa-f]{8}", parts[2]):
            try:
                kind = parts[0].decode("ascii")
                size = int(parts[1], 10)
                crc = int(parts[2], 16)
                relative = line.rfind(parts[2])
                return kind, size, crc, offset + relative
            except (UnicodeDecodeError, ValueError):
                pass
        offset += len(line) + 2
    return None


def validate_sfl(raw, skip_crc=False, trailer=None):
    """Validate SFL structural fields and stored-payload CRC before decoding."""
    if len(raw) < HEADER_LEN:
        raise SFLFormatError(
            f"文件只有 {len(raw)} 字节，小于标头长度 {HEADER_LEN}"
        )
    header, cipher = raw[:HEADER_LEN], raw[HEADER_LEN:]
    meta = parse_meta(header)
    if meta is None:
        raise SFLFormatError("576 字节标头内未找到有效的 TYPE SIZE CRC32 元数据行")
    kind, declared_size, declared_crc, crc_offset = meta
    if declared_size != len(raw):
        raise SFLFormatError(
            f"标头 SIZE={declared_size}，实际文件长度={len(raw)}；"
            "如这是有意修改过的模板，请先修正标头 SIZE"
        )
    if skip_crc:
        return header, cipher, meta, declared_crc, trailer or DEFAULT_CRC_TRAILER
    resolved = resolve_crc_trailer(header, cipher, declared_crc, trailer)
    return header, cipher, meta, declared_crc, resolved


def patch_metadata(header, total_size, crc):
    if len(header) != HEADER_LEN:
        raise SFLFormatError(f"标头必须恰好为 {HEADER_LEN} 字节")
    meta = parse_meta(header)
    if meta is None:
        raise SFLFormatError("标头中未找到有效的元数据行")
    _, old_size, _, crc_offset = meta
    # Replace fields in-place, preserving the fixed 576-byte header.
    line_start = header.rfind(b"\r\n", 0, crc_offset)
    line_start = 0 if line_start < 0 else line_start + 2
    line_end = header.find(b"\r\n", crc_offset)
    if line_end < 0:
        line_end = len(header)
    line = header[line_start:line_end]
    parts = list(re.finditer(rb"\S+", line))
    if len(parts) != 3:
        raise SFLFormatError("元数据行格式无效")
    size_match, crc_match = parts[1], parts[2]
    width = len(size_match.group())
    new_size_text = str(total_size)
    if len(new_size_text) > width:
        raise SFLFormatError(
            f"SIZE 字段宽度为 {width} 位，无法表示总长度 {total_size}"
        )
    new_size = new_size_text.zfill(width).encode("ascii")
    patched = bytearray(header)
    patched[line_start + size_match.start():line_start + size_match.end()] = new_size
    # Size has unchanged width, so CRC offsets remain unchanged.
    patched[line_start + crc_match.start():line_start + crc_match.end()] = f"{crc:08X}".encode()
    return bytes(patched)


# ---------------------------------------------------------------- S-record


def parse_srec(data, strict=True):
    """Parse Motorola S-records into (memory map, start address records).

    S1/S2/S3 data records are assembled by address. Records are checked for
    byte count and checksum. Gaps are not filled until image export.
    """
    memory = {}
    starts = []
    seen = 0
    for line_no, raw_line in enumerate(data.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if not re.fullmatch(rb"S[0-9][0-9A-Fa-f]+", line):
            if strict:
                raise SFLFormatError(f"S-record 第 {line_no} 行格式无效")
            continue
        typ = int(chr(line[1]))
        if typ not in SREC_ADDR_BYTES:
            if strict:
                raise SFLFormatError(f"S-record 第 {line_no} 行类型无效")
            continue
        try:
            record = bytes.fromhex(line[2:].decode("ascii"))
        except ValueError as exc:
            raise SFLFormatError(f"S-record 第 {line_no} 行不是有效十六进制") from exc
        if len(record) < 2 or record[0] != len(record) - 1:
            raise SFLFormatError(f"S-record 第 {line_no} 行 byte count 不匹配")
        if (sum(record) & 0xFF) != 0xFF:
            raise SFLFormatError(f"S-record 第 {line_no} 行 checksum 错误")
        address_len = SREC_ADDR_BYTES[typ]
        if len(record) < 1 + address_len + 1:
            raise SFLFormatError(f"S-record 第 {line_no} 行长度不足")
        address = int.from_bytes(record[1:1 + address_len], "big")
        payload = record[1 + address_len:-1]
        if typ in (1, 2, 3):
            seen += 1
            for i, byte in enumerate(payload):
                addr = address + i
                if addr in memory and memory[addr] != byte:
                    raise SFLFormatError(
                        f"S-record 地址冲突：0x{addr:X} 处出现不同数据"
                    )
                memory[addr] = byte
        elif typ in (7, 8, 9):
            starts.append(address)
    if not seen or not memory:
        raise SFLFormatError("S-record 中没有 S1/S2/S3 数据记录")
    return memory, starts


def memory_to_bin(memory, fill=0xFF, max_span=64 * 1024 * 1024):
    """Build a contiguous view; refuse pathological address gaps."""
    if not memory:
        return b"", 0, 0
    low, high = min(memory), max(memory)
    if high - low + 1 > max_span:
        raise SFLFormatError(
            f"地址跨度 {high - low + 1} 字节过大，拒绝生成填充 BIN；"
            "请使用地址型 S-record/Intel HEX"
        )
    return bytes(memory.get(addr, fill) for addr in range(low, high + 1)), low, high


def srec_to_bin(data):
    memory, _ = parse_srec(data)
    return memory_to_bin(memory)


def looks_like_srec(data):
    lines = [line.strip() for line in data.splitlines() if line.strip()]
    return bool(lines) and all(
        re.fullmatch(rb"S[0-9][0-9A-Fa-f]+", line) for line in lines
    ) and any(line.startswith((b"S1", b"S2", b"S3")) for line in lines)


# ---------------------------------------------------------------- Intel HEX


def parse_intel_hex(data):
    """严格解析 Intel HEX，返回 (地址->字节, 起始地址)。"""
    memory, upper, start_address = {}, 0, None
    lines = [line.strip() for line in data.splitlines() if line.strip()]
    if not lines:
        raise SFLFormatError("Intel HEX 文件为空")
    saw_eof = False
    for line_no, line in enumerate(lines, 1):
        if saw_eof:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行位于 EOF 记录之后")
        if not re.fullmatch(rb":[0-9A-Fa-f]+", line) or (len(line) - 1) % 2:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行格式错误")
        try:
            record = bytes.fromhex(line[1:].decode("ascii"))
        except ValueError as exc:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行十六进制格式错误") from exc
        if len(record) < 5 or record[0] != len(record) - 5:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行长度错误")
        if sum(record) & 0xFF:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行 checksum 错误")
        count, address, rectype = record[0], int.from_bytes(record[1:3], "big"), record[3]
        payload = record[4:-1]
        expected = {0: None, 1: 0, 2: 2, 3: 4, 4: 2, 5: 4}
        if rectype not in expected:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行记录类型 {rectype} 不支持")
        if expected[rectype] is not None and count != expected[rectype]:
            raise SFLFormatError(
                f"Intel HEX 第 {line_no} 行类型 {rectype} 的数据长度必须为 {expected[rectype]}"
            )
        if rectype != 0 and address != 0:
            raise SFLFormatError(f"Intel HEX 第 {line_no} 行类型 {rectype} 的地址字段必须为 0000")
        if rectype == 0:
            if address + count > 0x10000:
                raise SFLFormatError(f"Intel HEX 第 {line_no} 行数据跨越 64 KiB 边界")
            absolute = upper + address
            for i, value in enumerate(payload):
                addr = absolute + i
                if addr in memory and memory[addr] != value:
                    raise SFLFormatError(f"Intel HEX 地址冲突：0x{addr:X}")
                memory[addr] = value
        elif rectype == 1:
            saw_eof = True
        elif rectype == 2:
            upper = int.from_bytes(payload, "big") << 4
        elif rectype == 4:
            upper = int.from_bytes(payload, "big") << 16
        elif rectype == 3:
            start_address = (int.from_bytes(payload[:2], "big") << 4) + int.from_bytes(payload[2:], "big")
        elif rectype == 5:
            start_address = int.from_bytes(payload, "big")
    if not saw_eof:
        raise SFLFormatError("Intel HEX 缺少 EOF 记录")
    if not memory:
        raise SFLFormatError("Intel HEX 没有数据记录")
    return memory, start_address


def memory_to_ihex(memory, start_address=None, record_size=16):
    """Serialize an absolute-address memory map as valid Intel HEX (type 04)."""
    if not memory:
        raise SFLFormatError("没有可写入 Intel HEX 的数据")
    if not 1 <= record_size <= 255:
        raise SFLFormatError("Intel HEX record_size 必须在 1..255 之间")

    lines = []
    current_upper = None
    addresses = sorted(memory)
    index = 0
    while index < len(addresses):
        address = addresses[index]
        upper = address >> 16
        if upper > 0xFFFF:
            raise SFLFormatError(f"地址 0x{address:X} 超出 Intel HEX 32 位地址范围")
        if upper != current_upper:
            payload = upper.to_bytes(2, "big")
            record = bytes([2, 0, 0, 4]) + payload
            checksum = (-sum(record)) & 0xFF
            lines.append(":" + (record + bytes([checksum])).hex().upper())
            current_upper = upper

        # Emit contiguous bytes only; do not silently fill address gaps.
        chunk = bytearray([memory[address]])
        index += 1
        while (index < len(addresses) and len(chunk) < record_size
               and addresses[index] == address + len(chunk)
               and (addresses[index] >> 16) == upper):
            chunk.append(memory[addresses[index]])
            index += 1
        low = address & 0xFFFF
        record = bytes([len(chunk), (low >> 8) & 0xFF, low & 0xFF, 0]) + bytes(chunk)
        checksum = (-sum(record)) & 0xFF
        lines.append(":" + (record + bytes([checksum])).hex().upper())

    if start_address is not None:
        if not 0 <= start_address <= 0xFFFFFFFF:
            raise SFLFormatError("Intel HEX start address 超出 32 位范围")
        record = bytes([4, 0, 0, 5]) + start_address.to_bytes(4, "big")
        checksum = (-sum(record)) & 0xFF
        lines.append(":" + (record + bytes([checksum])).hex().upper())
    lines.append(":00000001FF")
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def contiguous_memory(data, base_address=0):
    """Map binary bytes to consecutive absolute addresses."""
    if base_address < 0 or base_address + len(data) > 0x100000000:
        raise SFLFormatError("BIN 起始地址或长度超出 Intel HEX 32 位地址范围")
    return {base_address + i: value for i, value in enumerate(data)}


# ---------------------------------------------------------------- 纯 HEX


def raw_hex_to_bin(data):
    """Parse a plain hex dump (not Intel HEX), allowing whitespace/punctuation."""
    stripped = data.strip()
    if not stripped:
        raise SFLFormatError("HEX 数据为空")
    if stripped.startswith(b":"):
        memory, _ = parse_intel_hex(stripped)
        image, low, high = memory_to_bin(memory)
        return image, low, high, "ihex"
    # Permit common hex dump separators; reject all other characters.
    if any(byte not in HEX_CHARS for byte in stripped):
        raise SFLFormatError("纯 HEX 文本含有非十六进制字符")
    compact = re.sub(rb"[\s,:;_\-]", b"", stripped)
    if not compact or not re.fullmatch(rb"[0-9A-Fa-f]+", compact):
        raise SFLFormatError("不是有效的纯 HEX 文本")
    if len(compact) % 2:
        raise SFLFormatError("纯 HEX 字符数为奇数")
    return bytes.fromhex(compact.decode("ascii")), 0, 0, "rawhex"


def looks_like_hex_text(data):
    """Detect a plain hex dump (no addresses), such as the SDR payload.

    A firmware-sized byte stream consisting only of hex digits/separators is
    not a realistic binary image, so this is safe with a size floor. Auto
    encode deliberately does *not* use this to convert to binary: a plain hex
    payload must be preserved as text to reproduce the original SFL.
    """
    if len(data) < HEX_TEXT_MIN:
        return False
    if any(byte not in HEX_CHARS for byte in data):
        return False
    compact = re.sub(rb"[\s,:;_-]", b"", data)
    return bool(compact) and len(compact) % 2 == 0


# ---------------------------------------------------------------- 载荷识别


def detect_payload(data, requested="auto"):
    """Return (kind, original/normalized bytes, optional binary image).

    Auto mode intentionally recognizes structured S-record/Intel HEX only;
    everything else is binary. Plain hex dumps are ambiguous with arbitrary
    binary bytes and therefore require --format hex.
    """
    if requested == "bin":
        return "bin", data, None
    if requested == "srec":
        memory, _ = parse_srec(data)
        image, low, high = memory_to_bin(memory)
        return "srec", data, (image, low, high)
    if requested == "hex":
        image, low, high, subtype = raw_hex_to_bin(data)
        return subtype, data, (image, low, high)

    if looks_like_srec(data):
        try:
            memory, _ = parse_srec(data)
        except SFLFormatError:
            # A binary payload can coincidentally contain printable S-record-like
            # lines; only classify it as SREC after full checksum/length validation.
            pass
        else:
            image, low, high = memory_to_bin(memory)
            return "srec", data, (image, low, high)
    stripped = data.lstrip()
    if stripped.startswith(b":"):
        try:
            image, low, high, subtype = raw_hex_to_bin(data)
        except SFLFormatError:
            # Do not misclassify arbitrary binary just because its first byte is ':'.
            pass
        else:
            return subtype, data, (image, low, high)
    return "bin", data, None


def classify_for_decode(data):
    """Classify decrypted payload; separate from encode's detect_payload."""
    kind, content, image_info = detect_payload(data, "auto")
    if kind == "bin" and looks_like_hex_text(data):
        image, _, _, _ = raw_hex_to_bin(data)
        return "hextext", content, (image, 0, max(len(image) - 1, 0))
    return kind, content, image_info


def load_plain(path, fmt):
    data = read_bytes(path)
    kind, content, image_info = detect_payload(data, fmt)
    if kind == "srec":
        # Preserve S-record text as the payload: its addresses and record
        # checksums are part of the original firmware representation.
        return content, kind
    if kind == "ihex":
        # Preserve Intel HEX records if explicitly supplied; their addresses
        # remain meaningful. A plain merged .hex dump becomes raw bytes.
        return content, kind
    if kind == "rawhex":
        image, _, _ = image_info
        return image, kind
    return data, "bin"


# ---------------------------------------------------------------- 解码


def _save(outdir, base, suffix, content):
    target = outdir / (base + suffix)
    target.write_bytes(content)
    print(f"    -> {target.name} ({len(content)} bytes)")


def decode_file_ah065(path, outdir):
    """解码 AH065 容器，缺失区域填 0xFF 组成 0x60000 镜像。"""
    raw = read_bytes(path)
    header = raw[:HEADER_LEN_AH065]
    plain = decode_ah065_body(raw[HEADER_LEN_AH065:])
    memory, starts = parse_srec(plain)
    image = ah065_image(memory)
    calc = sum(image) & 0xFFFFFFFF
    m = AH065_CHECKSUM_RE.search(header)
    declared = int(m.group(1), 16) if m else None
    low, high = min(memory), max(memory)

    outdir.mkdir(parents=True, exist_ok=True)
    base = Path(path).stem
    _save(outdir, base, ".srec", plain)
    _save(outdir, base, ".bin", image)

    print(f"[解码] {Path(path).name}: AH065, 数据记录 {len(memory)} 字节, "
          f"地址 0x{low:X}..0x{high:X}, "
          f"CHECK SUM 声明={declared if declared is None else format(declared, '08X')} "
          f"计算={calc:08X} {'OK' if declared == calc else 'MISMATCH'}")


def decode_file(path, outdir, skip_crc=False, hex_base=None, framing=FRAMING_AUTO,
                trailer=None):
    raw = read_bytes(path)
    if is_ah065(raw):
        decode_file_ah065(path, outdir)
        return
    header, cipher, meta, actual_crc, trailer = validate_sfl(
        raw, skip_crc=skip_crc, trailer=trailer)
    framing = resolve_framing(cipher, framing, header)
    plain = decode_payload(cipher, framing)
    kind, _, image_info = classify_for_decode(plain)
    outdir.mkdir(parents=True, exist_ok=True)
    base = Path(path).stem

    label, declared_size, declared_crc, _ = meta
    print(f"[解码] {Path(path).name}: TYPE={label}, CRC32={actual_crc:08X}"
          + (" (已跳过比较)" if skip_crc else " OK")
          + f", 帧模式={framing}, 尾常数={trailer.hex().upper()}")
    if kind == "srec":
        # S-record text carries its own absolute addresses; .bin is a derived
        # view. Preserve the text verbatim as the re-encodable payload.
        _save(outdir, base, ".srec", plain)
        memory, starts = parse_srec(plain)
        low, high = min(memory), max(memory)
        _save(outdir, base, ".ihex", memory_to_ihex(memory, starts[-1] if starts else None))
        try:
            image, _, _ = memory_to_bin(memory)
        except SFLFormatError as exc:
            print(f"    跳过连续 BIN 视图：{exc}")
        else:
            _save(outdir, base, ".bin", image)
        print(f"    S-record 地址范围: 0x{low:X}..0x{high:X}")
        print("    .srec 是回打包输入；.ihex 保留绝对地址；.bin（若生成）是连续视图")
    elif kind == "ihex":
        # The payload itself is Intel HEX text; keep it byte-exact.
        _save(outdir, base, ".ihex", plain)
        memory, start = parse_intel_hex(plain)
        low, high = min(memory), max(memory)
        try:
            image, _, _ = memory_to_bin(memory)
        except SFLFormatError as exc:
            print(f"    跳过连续 BIN 视图：{exc}")
        else:
            _save(outdir, base, ".bin", image)
        print(f"    Intel HEX 地址范围: 0x{low:X}..0x{high:X}")
        print("    .ihex 是回打包输入；.bin（若生成）是连续视图")
    elif kind == "hextext":
        # Plain hex text (SDR). The text is the actual payload; the binary is
        # a decoded view and is not by itself a faithful re-encode input.
        _save(outdir, base, ".rawhex", plain)
        image = image_info[0]
        _save(outdir, base, ".bin", image)
        print("    HEX 文本载荷（无地址信息）；.bin 为解码视图")
        print("    回打包请用 .rawhex 原文，.bin 仅用于查看/分析")
        if hex_base is not None:
            _save(outdir, base, ".ihex", memory_to_ihex(contiguous_memory(image, hex_base)))
            print(f"    Intel HEX 起始地址: 0x{hex_base:X}（显式指定）")
    else:
        _save(outdir, base, ".bin", plain)
        if hex_base is not None:
            _save(outdir, base, ".hex", memory_to_ihex(contiguous_memory(plain, hex_base)))
            print(f"    Intel HEX 起始地址: 0x{hex_base:X}（显式指定）")
        else:
            print("    按 BIN 处理；SFL 未记录地址，未生成 Intel HEX"
                  "（如需请显式指定 --hex-base）")


# ---------------------------------------------------------------- 编码


def encode_file_ah065(template, plain_path, out):
    """AH065 回打包：输入为解码得到的 .srec，重算 CHECK SUM 后重新混淆。"""
    template_data = read_bytes(template)
    plain = read_bytes(plain_path)
    if plain[:2] != b"S0":
        raise SFLFormatError("AH065 编码输入必须是首行为 S0 的 .srec")
    memory, _ = parse_srec(plain)
    calc = sum(ah065_image(memory)) & 0xFFFFFFFF
    header = re.sub(rb"(\[CHECK SUM\]\s+)[0-9A-Fa-f]{8}",
                    lambda m: m.group(1) + f"{calc:08X}".encode(),
                    template_data[:HEADER_LEN_AH065])
    result = header + encode_ah065_body(plain)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(result)
    print(f"[编码] AH065: {plain_path} -> {out}，长度 {len(result)}，"
          f"CHECK SUM={calc:08X}")


def cmd_decode(args):
    paths = collect_inputs(args.inputs, args.all)
    if not paths:
        raise SFLFormatError("请指定输入文件，或使用 decode --all DIR")
    args.outdir.mkdir(parents=True, exist_ok=True)
    failures = 0
    for path in paths:
        try:
            decode_file(path, args.outdir, args.skip_crc, args.hex_base,
                        args.framing, args.trailer)
        except (OSError, ValueError) as exc:
            failures += 1
            print(f"[错误] {path}: {exc}", file=sys.stderr)
    print(f"[完成] {len(paths) - failures} 成功，{failures} 失败")
    return 2 if failures else 0


def cmd_encode(args):
    if args.template:
        template_data = read_bytes(args.template)
        if is_ah065(template_data):
            encode_file_ah065(args.template, args.plain, args.out)
            return 0
        if len(template_data) < HEADER_LEN:
            raise SFLFormatError("模板文件短于 576 字节")
        header = template_data[:HEADER_LEN]
    else:
        header = read_bytes(args.header)
        if len(header) != HEADER_LEN:
            raise SFLFormatError("独立标头必须恰好为 576 字节")
    plain, kind = load_plain(args.plain, args.format)
    framing = args.framing
    if framing == FRAMING_AUTO:
        framing = detect_plain_framing(plain, kind)
    cipher = encode_payload(plain, framing)
    # 尾常数：显式 --trailer 优先；否则按模板产品名查表，最后退回默认。
    if args.trailer is not None:
        trailer = args.trailer
    else:
        product = product_name_from_header(header)
        trailer = CRC_TRAILERS.get(product, DEFAULT_CRC_TRAILER)
    crc = compute_crc(cipher, trailer)
    total_size = HEADER_LEN + len(cipher)
    if args.patch_size:
        header = patch_metadata(header, total_size, crc)
    else:
        # Always patch CRC. SIZE must already match unless user explicitly
        # requests --patch-size; otherwise output would fail strict decoding.
        meta = parse_meta(header)
        if meta is None:
            raise SFLFormatError("标头中没有有效元数据")
        if meta[1] != total_size:
            raise SFLFormatError(
                f"模板 SIZE={meta[1]}，新文件长度={total_size}。"
                "请使用 --patch-size 更新 SIZE"
            )
        header = patch_metadata(header, total_size, crc)
    result = header + cipher
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(result)
    print(f"[编码] 输入格式={kind}, 帧模式={framing}, 输出={args.out}, 总长度={len(result)}")
    print(f"       数据={len(plain)} 字节, 尾常数={trailer.hex().upper()}, CRC32={crc:08X}")
    return 0


def collect_inputs(files, directory):
    paths = [Path(item) for item in files]
    if directory:
        paths.extend(sorted(
            p for p in Path(directory).iterdir()
            if p.is_file() and p.suffix.upper() == ".SFL"
        ))
    # Preserve order while deduplicating.
    return list(dict.fromkeys(paths))


def _parse_trailer(text):
    raw = bytes.fromhex(text.strip().replace(" ", ""))
    if len(raw) != 4:
        raise argparse.ArgumentTypeError("尾常数必须是 4 字节（8 位十六进制）")
    return raw


def build_parser():
    parser = argparse.ArgumentParser(description="Yaesu SFL 固件容器编解码工具")
    sub = parser.add_subparsers(dest="command", required=True)
    dec = sub.add_parser("decode", help="解码 SFL，默认校验 CRC32")
    dec.add_argument("inputs", nargs="*", help="SFL 文件")
    dec.add_argument("--all", metavar="DIR", help="批量处理目录（非递归）")
    dec.add_argument("-o", "--outdir", type=Path, default=Path("decoded"),
                     help="解码输出目录（默认 ./decoded）")
    dec.add_argument("--skip-crc", action="store_true",
                     help="跳过 CRC32 比较；仍检查标头和 SIZE")
    dec.add_argument("--hex-base", "--base-address", dest="hex_base",
                     type=lambda x: int(x, 0), default=None,
                     help="仅当需要 Intel HEX 时显式指定起始地址；"
                          "SFL 本身不记录地址，默认不生成 .hex")
    dec.add_argument("--framing", choices=FRAMING_CHOICES, default=FRAMING_AUTO,
                     help="standard 载荷帧模式：auto 自动识别（默认）；"
                          "continuous 连续密钥流；perline 按 CR 分块")
    dec.add_argument("--trailer", type=_parse_trailer, default=None,
                     metavar="HEX8",
                     help="CRC32 尾常数（4 字节十六进制）；默认按产品名自动解析")
    enc = sub.add_parser("encode", help="将 BIN/HEX/S-record 打包为 SFL")
    source = enc.add_mutually_exclusive_group(required=True)
    source.add_argument("--template", help="原始 SFL 模板（含标头与格式信息）")
    source.add_argument("--header", help="恰好 576 字节的标头文件（standard）")
    enc.add_argument("--plain", required=True, type=Path,
                     help="输入数据：BIN、纯 HEX、Intel HEX 或 Motorola S-record；"
                          "auto 保留文本载荷原文（保证往返），其它按 BIN")
    enc.add_argument("-o", "--out", required=True, type=Path)
    enc.add_argument("--format", choices=("auto", "bin", "hex", "srec"),
                     default="auto",
                     help="输入格式；auto 保留文本载荷原文；"
                          "--format hex 才会把纯 HEX 文本解码为二进制后打包")
    enc.add_argument("--patch-size", action="store_true",
                     help="按输出长度更新元数据 SIZE")
    enc.add_argument("--framing", choices=FRAMING_CHOICES, default=FRAMING_AUTO,
                     help="standard 载荷帧模式；auto 按明文判断")
    enc.add_argument("--trailer", type=_parse_trailer, default=None,
                     metavar="HEX8",
                     help="CRC32 尾常数（4 字节十六进制）；默认按模板产品名解析")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "decode":
            return cmd_decode(args)
        if args.command == "encode":
            return cmd_encode(args)
    except (OSError, ValueError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
