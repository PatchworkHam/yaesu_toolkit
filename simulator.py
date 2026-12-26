#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Virtual Yaesu CAT serial port for webYPTC / yaesu_hedden_cat.

Usage:
    python3 simulator.py [--id 0670] [--verbose]

It prints ``PORT=/dev/pts/N``.  Chrome's Web Serial picker lists ttyS*,
not pts; expose the PTY with root:
    sudo pty_link.sh /dev/pts/N          # /dev/ttyS31 -> PTY
    sudo pty_link.sh --restore           # undo
Then select ttyS31 in the browser picker.
The reported CAT ID selects the behavior; default is 0670 (FT-991A).
An unknown ID keeps the default behavior and is reported as-is, so clients
can be tested for rejecting unknown models.  FRAM is 32 KiB in memory.
"""
import argparse
import fcntl
import os
import pty
import select
import sys
import termios
import tty

MODELS = {
    "0650": dict(name="FT-891", ve=30, ver=b"V01-10", sp="pair", b1=0x18,
                 jp=15, code="0891", e0=227, e8=10570, spm=14, spn=7, settings=302),
    "0670": dict(name="FT-991A", ve=47, ver=b"V02-07", sp="pair", b1=0x60,
                 jp=15, code="0991", e0=227, e8=None, spm=14, spn=None, settings=259),
    "0761": dict(name="FTDX10", ve=48, ver=b"V01-15", sp="pair", b1=0x18,
                 jp=25, code="0010", e0=229, e8=10573, spm=14, spn=7, settings=371),
    "0800": dict(name="FT-710", ve=8, ver=b"V01-12", sp="single", b1=0,
                 jp=25, code="0710", e0=None, e8=10674, spm=41, spn=None,
                 settings=261, region=0x010F),
    "0840": dict(name="FTX-1", ve=8, ver=b"V01-13", sp="single", b1=0,
                 jp=25, code="0001", e0=None, e8=None, spm=16, spn=6,
                 settings=255, region=0x0109),
}


def sum8(data):
    return sum(data) & 0xFF


def framed(body):
    return b"SP" + body + bytes([sum8(b"SP" + body)]) + b";"


def padded(prefix, length):
    body = prefix[: length - 1]
    return body.ljust(length - 1, b" ") + b";"


class Radio:
    def __init__(self, key, reported_id):
        self.key = key
        self.reported_id = reported_id
        self.cfg = MODELS[key]
        self.pair = self.cfg["sp"] == "pair"
        self.fram = bytearray(0x8000)
        self.fram[2:6] = b"\xA5\x5A\xA5\x5A"
        self.fram[8] = 0xA5
        self.fram[7] = self.cfg["b1"]
        if "region" in self.cfg:
            self.set_region(0x4380)
        self.settings = bytearray(self.fram[0x0A:0x0A + self.cfg["settings"]])
        self.cursor = 0
        self.service = False
        self.ai = 0

    def region_addr(self):
        return self.cfg.get("region")

    def set_region(self, code):
        addr = self.region_addr()
        self.fram[addr] = code >> 8
        self.fram[addr + 1] = code & 0xFF

    def get_region(self):
        addr = self.region_addr()
        return (self.fram[addr] << 8) | self.fram[addr + 1]

    def config_value(self):
        if self.region_addr():
            return self.get_region()
        return (self.fram[6] << 8) | self.fram[7]

    def set_config_value(self, value):
        if self.region_addr():
            self.set_region(value)
        else:
            self.fram[6] = value >> 8
            self.fram[7] = value & 0xFF

    def feed(self, data):
        self.buf = getattr(self, "buf", bytearray()) + data
        out = b""
        while True:
            frame, used = self.take()
            if not frame:
                break
            out += self.handle(frame)
            del self.buf[:used]
        return out

    def take(self):
        b = self.buf
        if len(b) < 2:
            return None, 0
        if b[:2] == b"SP":
            if len(b) < 3:
                return None, 0
            cmd = b[2]
            if cmd in (0x52, 0x72):          # SPR / SPr
                n = 7
            elif cmd == 0x57:                # SPW
                n = 9 if self.pair else 8
            elif cmd == 0x77:                # SPw
                n = 9 if self.pair else 8
            elif b[:5] in (b"SPAWE", b"SPARD", b"SPACL") or b[:5] == b"SPMTR":
                n = 7
            elif b[:3] in (b"SPN", b"SPI"):
                i = b.find(b";")
                if i < 0:
                    return None, 0
                n = i + 1
            else:
                i = b.find(b";")
                if i < 0:
                    return None, 0
                n = i + 1
            if len(b) < n:
                return None, 0
            return bytes(b[:n]), n
        i = b.find(b";")
        if i < 0:
            return None, 0
        return bytes(b[:i + 1]), i + 1

    def handle(self, f):
        if f[:2] == b"SP":
            return self.handle_sp(f)
        return self.handle_text(f)

    def handle_sp(self, f):
        if f[2] in (0x52, 0x72):
            addr = (f[3] << 8) | f[4]
            if self.pair:
                d = bytes((self.fram[addr], self.fram[addr + 1]))
                body = f[:3] + f[3:5] + d
                return body + bytes([sum8(body)]) + b";"
            return f[:3] + f[3:5] + bytes((self.fram[addr], sum8(f[:5] + bytes((self.fram[addr],))), 0x3B))

        if f[2] == 0x57:                    # SPW / SPW single
            addr = (f[3] << 8) | f[4]
            if self.pair:
                self.fram[addr:addr + 2] = f[5:7]
                return b"A;"
            self.fram[addr] = f[5]
            return b""

        if f[2] == 0x77:                    # SPw: settings buffer
            addr = (f[3] << 8) | f[4]
            value = f[6] if self.pair else f[5]
            idx = addr - 0x0A
            if 0 <= idx < len(self.settings):
                self.settings[idx] = value
            return b"A;" if self.pair else b""

        if f[:5] == b"SPAWE":
            self.fram[2:6] = b"\xA5\x5A\xA5\x5A"
            self.fram[8] = 0xA5
            return b"A;"
        if f[:5] == b"SPACL":
            self.settings[:] = b"\x00" * len(self.settings)
            return b"A;"
        if f[:5] == b"SPARD":
            body = b"SPARD" + bytes(self.settings)
            return body + bytes([sum8(body)]) + b";"
        if f[:5] == b"SPMTR":
            return padded(b"SPMTR", self.cfg["spm"])
        if f[:3] == b"SPN":
            if self.cfg["spn"] is None:
                return b"?;"
            if f[3:5] == b"\xff\xff":       # read request
                hi, lo = divmod(self.cursor, 256)
                if self.cfg["spn"] == 6:
                    return b"SPN" + bytes((hi, sum8(b"SPN" + bytes((hi,))), 0x3B))
                body = b"SPN" + bytes((hi, lo))
                return body + bytes([sum8(body)]) + b";"
            value = (f[3] << 8) | f[4]
            self.cursor = value
            return b"A;"
        return b"?;"

    def handle_text(self, f):
        cmd = f[:-1]
        if cmd == b"ID":
            return b"ID" + self.reported_id.encode() + b";"
        if cmd.startswith(b"VE"):
            return padded(b"RM " + self.cfg["ver"], self.cfg["ve"])
        if cmd == b"AI":
            return b"AI%d;" % self.ai
        if cmd in (b"AI0", b"AI1"):        # set: no answer, like the rig
            self.ai = int(cmd[2:3])
            return b""
        if cmd == b"PS":
            return b"PS1;"
        if cmd == b"PC":
            return b"PC100;"
        if cmd.startswith(b"EX"):
            return b"?;"
        if cmd.startswith(b"JP"):
            return self.handle_jp(cmd)
        if cmd.startswith(b"ZZ"):
            self.service = True
            return b""
        if cmd == b"E0" and self.cfg["e0"]:
            return padded(b"E0", self.cfg["e0"])
        if cmd == b"E8" and self.cfg["e8"]:
            return padded(b"E8", self.cfg["e8"])
        return b"?;"

    def handle_jp(self, cmd):
        if len(cmd) < 6:
            return b"?;"
        code = cmd[2:6].decode("ascii", "replace")
        value = self.config_value()
        if len(cmd) == 6:
            hex8 = f"{value:04X}{value ^ 0xFFFF:04X}".encode()
            return padded(b"JP" + code.encode() + hex8, self.cfg["jp"])
        if len(cmd) == 14:
            try:
                v = int(cmd[6:10], 16)
                w = int(cmd[10:14], 16)
            except ValueError:
                return b"?;"
            if (v ^ w) != 0xFFFF:
                return b"?;"
            self.set_config_value(v)
        return b""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", default="0670", help="reported CAT ID, 4 hex (default 0670)")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    rid = args.id.strip().upper()
    if len(rid) != 4 or any(c not in "0123456789ABCDEF" for c in rid):
        ap.error("--id must be 4 hex characters")
    known = rid in MODELS
    if not known:
        print(f"WARN unknown ID {rid}: using default FT-991A behavior", file=sys.stderr)
    key = rid if known else "0670"
    radio = Radio(key, rid)
    master, slave = pty.openpty()
    tty.setraw(slave)
    print(f"PORT={os.ttyname(slave)}", flush=True)
    def clear_exclusive():
        # Chrome leaves TIOCEXCL behind after it closes a port; drop it so the
        # next Web Serial session can open the PTY again.
        try:
            fcntl.ioctl(slave, termios.TIOCNXCL)
        except OSError:
            pass

    try:
        while True:
            ready, _, _ = select.select([master], [], [], 1.0)
            clear_exclusive()
            if master not in ready:
                continue
            data = os.read(master, 4096)
            if not data:
                break
            if args.verbose:
                print("RX", data.hex(" "), flush=True)
            out = radio.feed(data)
            if out:
                os.write(master, out)
                if args.verbose:
                    print("TX", out.hex(" "), flush=True)
    except (KeyboardInterrupt, OSError):
        pass
    finally:
        os.close(master)
        os.close(slave)


if __name__ == "__main__":
    main()
