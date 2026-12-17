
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
