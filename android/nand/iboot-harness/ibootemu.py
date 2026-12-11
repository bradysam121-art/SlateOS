#!/usr/bin/env python3
"""Run pieces of iBoot (iPad2,2 13G36, iBoot-2817.60.2) under Unicorn.

The iBoot image is decrypted locally and never committed; pass its path.
iBoot's own code runs as-is; only these are replaced by Python:

    malloc, calloc, memalign, free   -> a checked heap (see below)
    panic, printf, stack_chk_fail    -> recorded, panic/stack_chk stop the run
    enter/exit critical, task_yield  -> no-ops
    block device read (bdev+0x24)    -> served from a Python bytes image

The heap works like a page-granular ASan, with no per-access hooks (a
memory hook inside a Thumb IT block leaves stale IT state in Unicorn 2.1.4,
so the instructions after the block are skipped):  each block ends flush
against an unmapped guard page, with another guard page before it; the few
bytes of alignment slack after the end hold a canary that is checked after
every call and on free; freed blocks are unmapped.  So an access past
either end faults (R or W finding with the PC), a write into the slack is
caught by its canary, and any use after free faults.  iBoot's code is
mapped read-only, so a write to it faults too.  A stack canary failure is
a W finding.
"""
import struct
from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                     UC_HOOK_MEM_INVALID, UC_HOOK_BLOCK, UC_MEM_WRITE_UNMAPPED,
                     UC_MEM_WRITE_PROT, UC_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_PROT,
                     UC_PROT_ALL, UC_PROT_READ, UC_PROT_EXEC)
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_PC, UC_ARM_REG_CPSR)

BASE = 0x9ff00000
TEXT_END = 0x9ff3b000          # code ends where the strings start (0x9ff3af09)
IMG_MAP = 0x200000             # image + bss
STACK, STACK_SIZE = 0x80000000, 0x100000
HEAP, HEAP_SIZE = 0x40000000, 0x10000000
DEV = 0x30000000               # fake bdev struct + its read stub
RET = 0x31000000               # return sentinel

F = dict(malloc=0x9ff34b44, calloc=0x9ff34c34, memalign=0x9ff3511c, amalloc=0x9ff34f20,
         free=0x9ff34d98, panic=0x9ff1bb4c, printf=0x9ff3596c,
         printf2=0x9ff35930, stack_chk=0x9ff1bc74, crit_in=0x9ff1bd6c,
         crit_out=0x9ff1bdd4, yield_=0x9ff1c44c, rng=0x9ff39c0c)

R = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]


class Stop(Exception):
    pass


class Emu:
    def __init__(self, iboot_path, cover=None):
        self.image = open(iboot_path, 'rb').read()
        u = self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(BASE, IMG_MAP)
        u.mem_map(STACK - STACK_SIZE, STACK_SIZE)
        u.mem_map(DEV, 0x2000)
        u.mem_write(DEV + 0x1100, b'\x70\x47' * 0x80)      # stub slots: bx lr
        u.mem_map(RET, 0x1000)
        u.mem_write(DEV + 0x1000, b'\x70\x47' * 8)          # bx lr
        u.mem_write(RET, b'\x70\x47' * 8)
        for name, addr in F.items():
            u.hook_add(UC_HOOK_CODE, getattr(self, '_' + name.rstrip('_').rstrip('2')),
                       begin=addr, end=addr)
        u.hook_add(UC_HOOK_CODE, self._dev_read, begin=DEV + 0x1000, end=DEV + 0x1000)
        u.hook_add(UC_HOOK_MEM_INVALID, self._invalid)
        self.cover = cover
        if cover is not None:
            u.hook_add(UC_HOOK_BLOCK, self._block, begin=cover[0], end=cover[1])
        self.disk = b''
        self.findings = []
        self.reset()

    # ---------------------------------------------------------------- state
    def reset(self):
        u = self.uc
        u.mem_protect(BASE, IMG_MAP, UC_PROT_ALL)
        u.mem_write(BASE, self.image)
        u.mem_write(BASE + len(self.image), bytes(IMG_MAP - len(self.image)))
        u.mem_protect(BASE, TEXT_END - BASE, UC_PROT_READ | UC_PROT_EXEC)
        for b in getattr(self, 'live', []):
            u.mem_unmap(b[3], b[4])
        self.live = []         # [start, size, live, map_base, map_size, slack]
        self.blocks = {}       # page -> block, for its mapped pages and guards
        self.next = HEAP
        self.findings = []
        self.reads = 0
        self.edges = set()
        self.prev = 0
        self.stopped = None
        # bdev: +0x24 read
        dev = bytearray(0x100)
        struct.pack_into('<I', dev, 0x24, DEV + 0x1000 | 1)
        u.mem_write(DEV, bytes(dev))

    def alloc(self, size, align=8):
        size = max(size, 1)
        a = max(8, align)
        body = -(-size // a) * a                            # size + slack
        span = -(-body // max(0x1000, a)) * max(0x1000, a)  # mapped bytes
        base = -(-(self.next + 0x1000) // max(0x1000, a)) * max(0x1000, a)
        self.next = base + span + 0x1000                    # guard after
        if self.next > HEAP + HEAP_SIZE:
            raise Stop('heap exhausted')
        start = base + span - body
        self.uc.mem_map(base, span)
        b = [start, size, True, base, span, body - size]
        self.live.append(b)
        for pg in range((base >> 12) - 1, (base + span >> 12) + 1):
            self.blocks[pg] = b
        if body > size:
            self.uc.mem_write(start + size, b'\xa5' * (body - size))
        return start

    def _canary(self, b):
        n = b[5]
        if n and self.read(b[0] + b[1], n) != b'\xa5' * n:
            self.note('W', 'write past the end of block %#x+%#x (into its slack)' % (b[0], b[1]))
            return False
        return True

    def sweep(self):
        for b in self.live:
            if b[2] and not self._canary(b):
                self.stopped = self.stopped or 'heap overflow write'

    def find(self, addr):
        return self.blocks.get(addr >> 12)

    def note(self, kind, msg):
        pc = self.uc.reg_read(UC_ARM_REG_PC)
        lr = self.uc.reg_read(UC_ARM_REG_LR)
        self.findings.append((kind, pc, lr, msg))

    # ---------------------------------------------------------------- calls
    def call(self, fn, *args, stack_args=(), budget=5_000_000):
        u = self.uc
        sp = STACK - 0x1000
        if stack_args:
            sp -= 4 * len(stack_args)
            u.mem_write(sp, b''.join(struct.pack('<I', a & 0xffffffff) for a in stack_args))
        for r, a in zip(R, args):
            u.reg_write(r, a & 0xffffffff)
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, RET | 1)
        try:
            u.emu_start(fn | 1, RET, count=budget)
        except Stop as e:
            self.stopped = str(e)
        except UcError as e:
            if not self.stopped:
                self.stopped = 'fault: %s at %#x' % (e, u.reg_read(UC_ARM_REG_PC))
        if not self.stopped and u.reg_read(UC_ARM_REG_PC) & ~1 != RET:
            self.stopped = 'budget (%d instructions) at %#x' % (budget, u.reg_read(UC_ARM_REG_PC))
        self.sweep()
        return u.reg_read(UC_ARM_REG_R0)

    def _ret(self, value=None):
        u = self.uc
        if value is not None:
            u.reg_write(UC_ARM_REG_R0, value & 0xffffffff)
        lr = u.reg_read(UC_ARM_REG_LR)
        u.reg_write(UC_ARM_REG_PC, lr)        # Thumb bit in lr keeps Thumb mode

    def _halt(self, why):
        self.stopped = why
        self.uc.emu_stop()

    # ---------------------------------------------------------------- stubs
    def _malloc(self, uc, addr, size, _):
        n = uc.reg_read(UC_ARM_REG_R0)
        if n == 0 or n > 0x4000000:
            return self._halt('panic: malloc(%#x)' % n)
        self._ret(self.alloc(n))

    def _amalloc(self, uc, addr, size, _):
        n, align = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
        if n == 0 or n > 0x4000000 or align & (align - 1):
            return self._halt('panic: aligned malloc(%#x, %#x)' % (n, align))
        self._ret(self.alloc(n))

    def _rng(self, uc, addr, size, _):
        buf, n = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
        if self.check(buf, n, True, 'rng dst'):
            uc.mem_write(buf, bytes(n))
        self._ret(0)

    def stub(self, addr, fn):
        """Replace the code at addr (a Thumb address in iBoot or a slot in
        the DEV page) with fn(emu) -> return value (None: keep r0)."""
        def hook(uc, a, size, _):
            if self.stopped:
                return
            self._ret(fn(self))
        self.uc.hook_add(UC_HOOK_CODE, hook, begin=addr, end=addr)

    def watch(self, addr, fn):
        """Call fn(emu) when addr is reached, then run the real code."""
        self.uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, _: fn(self), begin=addr, end=addr)

    def args(self, n):
        """The first n 32-bit arguments (r0-r3, then the stack)."""
        u = self.uc
        a = [u.reg_read(r) for r in R[:min(n, 4)]]
        if n > 4:
            sp = u.reg_read(UC_ARM_REG_SP)
            a += list(struct.unpack('<%dI' % (n - 4), u.mem_read(sp, 4 * (n - 4))))
        return a

    def _calloc(self, uc, addr, size, _):
        a, b = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
        if a * b == 0 or a * b > 0x4000000:
            return self._halt('panic: calloc(%#x, %#x)' % (a, b))
        self._ret(self.alloc(a * b))

    def _memalign(self, uc, addr, size, _):
        pp, align, n = (uc.reg_read(r) for r in R[:3])
        if n == 0 or align & (align - 1) or n > 0x4000000:
            return self._halt('panic: memalign(%#x, %#x)' % (align, n))
        p = self.alloc(n)
        self.check(pp, 4, True, 'memalign out')
        uc.mem_write(pp, struct.pack('<I', p))
        self._ret(0)

    def _free(self, uc, addr, size, _):
        p = uc.reg_read(UC_ARM_REG_R0)
        if p:
            b = self.find(p)
            if not b or b[0] != p:
                self.note('W', 'free of non-heap pointer %#x' % p)
                return self._halt('bad free')
            if not b[2]:
                self.note('W', 'double free %#x' % p)
                return self._halt('double free')
            self._canary(b)
            b[2] = False
            self.uc.mem_unmap(b[3], b[4])
            self.live.remove(b)
        self._ret(0)

    def _panic(self, uc, addr, size, _):
        self._halt('panic (lr %#x)' % uc.reg_read(UC_ARM_REG_LR))

    def _stack_chk(self, uc, addr, size, _):
        self.note('W', 'stack canary smashed')
        self._halt('stack_chk_fail')

    def _printf(self, uc, addr, size, _):
        self._ret(0)

    def _crit_in(self, uc, addr, size, _):
        self._ret(0)

    _crit_out = _crit_in

    def _yield(self, uc, addr, size, _):
        self._halt('task_yield: lock held (deadlock in emulation)')

    def _dev_read(self, uc, addr, size, _):
        bdev, buf, lo, hi = (uc.reg_read(r) for r in R)
        sp = uc.reg_read(UC_ARM_REG_SP)
        n, = struct.unpack('<I', uc.mem_read(sp, 4))
        off = lo | hi << 32
        self.reads += 1
        if self.reads > 20000:
            return self._halt('too many reads (loop?)')
        data = self.disk[off:off + n] if off < len(self.disk) else b''
        data = data.ljust(n, b'\0') if n < 0x4000000 else data
        if self.check(buf, n, True, 'bdev read dst'):
            uc.mem_write(buf, bytes(data))
        self._ret(n)

    # ---------------------------------------------------------------- checks
    def check(self, addr, n, write, what):
        """Check a range done by a stub (the hooks don't see mem_write)."""
        if STACK - STACK_SIZE <= addr and addr + n <= STACK:
            return True
        if BASE + (TEXT_END - BASE) <= addr and addr + n <= BASE + IMG_MAP:
            return True
        b = self.find(addr)
        if b and b[2] and addr + n <= b[0] + b[1]:
            return True
        self.note('W' if write else 'R', '%s %#x+%#x outside its block %s' %
                  (what, addr, n, '(%#x+%#x)' % (b[0], b[1]) if b else '(no block)'))
        self._halt('overflow in ' + what)
        return False

    def _invalid(self, uc, access, addr, size, value, _):
        w = access in (UC_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_PROT)
        b = self.find(addr)
        if b is None:
            where = 'iBoot text' if BASE <= addr < TEXT_END else 'unmapped'
        elif not b[2]:
            where = 'use after free of block %#x+%#x' % (b[0], b[1])
        elif addr < b[0]:
            where = '%d bytes before block %#x+%#x' % (b[0] - addr, b[0], b[1])
        else:
            where = '%d bytes past block %#x+%#x' % (addr - b[0] - b[1], b[0], b[1])
        if access in (UC_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_PROT):
            self.note('W', 'jump to %#x' % addr)
        else:
            self.note('W' if w else 'R', '%s %#x (%s)' % ('write' if w else 'read', addr, where))
        self.stopped = 'invalid access %#x' % addr
        return False

    def _block(self, uc, addr, size, _):
        self.edges.add((self.prev, addr))
        self.prev = addr

    # ---------------------------------------------------------------- helpers
    def cstr(self, s):
        p = self.alloc(len(s) + 1)
        self.uc.mem_write(p, s + b'\0')
        return p

    def read(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))
