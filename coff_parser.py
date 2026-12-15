#!/usr/bin/env python3
"""
coff_to_carray.py

Read a Microsoft COFF/PE Dumper (.obj dump) text file and emit the raw
machine-code bytes as a C-style byte array:

    unsigned char buf[] = {
        0x48, 0xba, 0x11, ...,
    };

Usage:
    python coff_to_carray.py <dump.txt>
"""

import re
import sys


def parse_dump(text):
    """Extract the machine-code bytes from the dumper text."""
    data = bytearray()
    started = False
    for line in text.splitlines():
        if line.strip().startswith("Summary"):
            break

        # Instruction line: address, colon, hex bytes, then asm
        m = re.match(r"^\s*([0-9A-Fa-f]+):\s+((?:[0-9A-Fa-f]{2}\s+)+)", line)
        if m:
            for b in m.group(2).split():
                data.append(int(b, 16))
            started = True
            continue

        # Continuation line: indented hex bytes only
        if started:
            m2 = re.match(r"^\s+((?:[0-9A-Fa-f]{2}\s+)+)\s*$", line)
            if m2:
                for b in m2.group(1).split():
                    data.append(int(b, 16))
    return bytes(data)


def format_c_array(data, per_line=12):
    """Format raw bytes as a C `unsigned char` array, 12 bytes per line."""
    lines = ["unsigned char buf[] = {"]
    for i in range(0, len(data), per_line):
        chunk = data[i:i + per_line]          # 12 bytes starting at i
        hexes = ", ".join(f"0x{b:02x}" for b in chunk)
        lines.append(f"    {hexes},")
    lines.append("};")
    return "\n".join(lines)


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <dump.txt>", file=sys.stderr)
        sys.exit(1)

    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    data = parse_dump(text)
    print(f"// {len(data)} bytes", file=sys.stderr)
    print(format_c_array(data))


if __name__ == "__main__":
    main()
