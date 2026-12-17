
## bender mapping loop: call list comparison (measured)

The mapper is at 0x215580 (and a variant at 0x215600); it takes
  rdi = page-table page, rsi = base (physical), rcx = length, rdx = flags.
It is entered via an indirect call at 0x215d1f (inside the function starting at 0x215c00), whose
caller chain on the stack is 0x215d21 -> 0x21d30e.

qemu gdbstub (hbreak 0x215600, all 10 calls in order):
  rdi=0x632b000 rsi=0x10000000 rcx=0x1000
  rdi=0x632b000 rsi=0x10001000 rcx=0x203000
  rdi=0x632f000 rsi=0x200000   rcx=0x244000
  rdi=0x6331000 rsi=0x30000000 rcx=0x10000     <-- builds PD[0x180]
  rdi=0x6331000 rsi=0x30020000 rcx=0x8000
  rdi=0x632b000 rsi=0x30000000 rcx=0x1000
  rdi=0x632b000 rsi=0x30002000 rcx=0x1000
  rdi=0x632b000 rsi=0x30004000 rcx=0x1000
  rdi=0x632b000 rsi=0x30006000 rcx=0x1000
  rdi=0x632b000 rsi=0x30008000 rcx=0x1000
  rdi=0x6334000 rsi=0            rcx=0x12c000
  rdi=0x6334000 rsi=0            rcx=0x1000
  rdi=0x6334000 rsi=0x12c000     rcx=0x26c000
  rdi=0x6331000 rsi=0            rcx=0x1000

ehyp (EHYP_SINGLESTEP 0x215000-0x216000, 20545 steps):
  first step rbp=0x10001000 r8=0x74, then one 0x215660 hit with rbp=0x10200000 r8=0x81,
  and one 0x215898 hit with rbp=0x12c000 r8=0x0.
  No step has rbp/rsi = 0x30000000; the 0x30000000 group never happens.

So on qemu bender maps an extra region at physical 0x30000000..0x30030000 (0x180/0x181/0x182 in
the PD/PDPT index math) which is what fills PD[0x180]. That group still has to be traced back to
the structure the caller at 0x215c00 iterates (not yet identified).

### PDPT-level mapper 0x215c00 call list (qemu gdbstub)

  0x215c00 rdi=0x632a000 rsi=0x6010000000 rdx=0x100000   rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6010001000 rdx=0x632a000  rcx=0x203000
  0x215c00 rdi=0x632e000 rsi=0x200000     rdx=0x200000   rcx=0x244000
  0x215c00 rdi=0x632a000 rsi=0x6070000000 rdx=0x2000     rcx=0x10000   <-- PD[0x180]
  0x215c00 rdi=0x632a000 rsi=0x6070020000 rdx=0x12000    rcx=0x8000
  0x215c00 rdi=0x632a000 rsi=0x6030000000 rdx=0          rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030002000 rdx=0xfee00000 rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030004000 rdx=0xfec00000 rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030006000 rdx=0x101000   rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x6030008000 rdx=0x3ffe2000 rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x4000000000 rdx=0x445000   rcx=0x12c000
  0x215c00 rdi=0x632a000 rsi=0x4000000000 rdx=0x445000   rcx=0x1000
  0x215c00 rdi=0x632a000 rsi=0x400012c000 rdx=0x652d000  rcx=0x26c000
  0x215c00 rdi=0x632a000 rsi=0x6040000000 rdx=0x1a000    rcx=0x1000

rsi is a virtual address whose PDPT/PD indices are (rsi>>30)&0x1ff / (rsi>>21)&0x1ff:
0x6070000000 -> PDPT 0x181, PD 0x180. So the range that builds PD[0x180] is
"virtual 0x6070000000 <- physical 0x2000, len 0x10000" plus 0x6070020000 <- phys 0x12000,
len 0x8000. On ehyp the 0x215c00 trace (and therefore this range) never occurs; what feeds
these (rsi, rdx, rcx) triples is the next thing to identify.


### 0x216160 (per-VA-base mapping entry) call list, qemu gdbstub

  rsi (virtual base)                rdx  rcx          ret
  0xffffffe010000000                 1    0x200000000  0x216929
  0xffffffe010001000                 2    0x200000000  0x21697c
  0x200000                           3    0x200000000  0x21732f
  0x4                                0    0x23c508     0x2179ca
  0x1                                0    0x10000      0x217a3a
  0xffffffe030000000                 4    0x1          0x217460
  0xffffffe030002000                 5    0x1          0x217460
  0xffffffe030004000                 6    0x1          0x217460
  0xffffffe030006000                 7    0x1          0x217460
  0xffffffe030008000                 8    0x1          0x217460
  0xffffffc000000000                 9    0x200000000  0x216d02
  0xffffffc000000000                 10   0x200000000  0x216e87
  0xffffffc00012c000                 11   0x200000000  0x216d02
  0xffffffe040000000                 12   0x200000000  0x217577

The last call is the one whose mapping covers 0xffffffe070000000 (rsi=0xffffffe040000000 with
0x200000000 length). ehyp EHYP_SINGLESTEP run over 0x215000-0x217000 never hit 0x216160 itself
(it hit the body 0x2167e8..0x2168b7 and the small helper 0x220d50 which returns
0xffffffe010000000), so the list of VA regions it iterates differs.
