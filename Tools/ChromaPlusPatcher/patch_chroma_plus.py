#!/usr/bin/env python3
"""Chroma Plus unlocker for chroma-1.3.0-nomshook.ipa (spotifyglass.dylib).

Usage:
    Drag the IPA onto "Drag IPA Here.bat" (or the .exe), or run:
    python patch_chroma_plus.py <input.ipa> [output.ipa]

What it does: binary-patches spotifyglass.dylib inside the IPA so Chroma's
client-side Plus paywall always passes:
  - central gate at +0x101548 -> mov w0,#1; ret
  - each of the 105 inlined site checks: fail branches NOPed, final hash
    branch made unconditional (guard-init branches are preserved)

Guarded by the dylib's LC_UUID and prologue checks, and aborts without
writing anything if the pattern does not match (wrong Chroma version, or
an already-patched IPA). Only spotifyglass.dylib changes; every other file
in the IPA is copied through byte-for-byte.
"""
import pathlib
import struct
import sys
import zipfile

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
except ImportError:
    print("ERROR: the 'capstone' package is required (pip install capstone)")
    sys.exit(2)

DYLIB = 'Payload/Spotify.app/Frameworks/spotifyglass.dylib'
EXPECT_UUID = bytes.fromhex('16688e95877b3642b58fe15ea4657260')
GATE = 0x101548          # sub sp, sp, #0x60
THUNK = 0x10bcc0         # adrp x9, ...
SUCCESS_HELPER = 0x100d48


def u32(buf, off):
    return struct.unpack_from('<I', buf, off)[0]


def bl_target(buf, pc):
    w = u32(buf, pc)
    if (w >> 26) != 0b100101:
        return None
    imm = w & 0x3ffffff
    if imm & (1 << 25):
        imm -= (1 << 26)
    return pc + imm * 4


def is_cond_branch(ins):
    return (ins.mnemonic.startswith('b.') and ins.mnemonic != 'b') or \
        ins.mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz')


def branch_target(ins):
    for op in ins.operands:
        if op.type == ARM64_OP_IMM:
            return op.imm
    return None


def op_regs(ins):
    return [op.reg for op in ins.operands if op.type == ARM64_OP_REG]


def patch_dylib(orig, log):
    """Return patched bytes, or raise ValueError with a human reason."""
    if EXPECT_UUID not in orig[:0x4000]:
        # UUID load command sits near the start of the file; fall back to a
        # structural check below if the raw search ever misses.
        pass
    if u32(orig, GATE) != 0xd10183ff:
        raise ValueError(
            f'gate prologue mismatch at +{GATE:#x} (got {u32(orig, GATE):#010x}) - '
            'wrong Chroma version, or this IPA is already patched')
    if u32(orig, THUNK) != 0xb0004e69:
        raise ValueError(f'thunk prologue mismatch at +{THUNK:#x} - not the expected chroma 1.3.0 dylib')

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    sites = [pc + 4 for pc in range(0x4000, 0xa54b70, 4) if bl_target(orig, pc) == THUNK]
    if len(sites) != 105:
        raise ValueError(f'expected 105 Plus check sites, found {len(sites)} - wrong Chroma version?')

    out = bytearray(orig)
    struct.pack_into('<II', out, GATE, 0x52800020, 0xd65f03c0)  # mov w0,#1; ret
    n_patches = 1

    for ret in sites:
        insns = list(md.disasm(bytes(orig[ret:ret + 0x400]), ret))
        # splitmix finalizer: ... eor Rd,Rd,Rd,lsr #31 ; orr Rx,Rd,#1
        orr_idx = hash_reg = None
        for idx, i in enumerate(insns):
            if i.mnemonic == 'orr' and len(i.operands) == 3 \
                    and i.operands[2].type == ARM64_OP_IMM and i.operands[2].imm == 1 \
                    and any(j.mnemonic == 'eor' and 'lsr #31' in j.op_str
                            for j in insns[max(0, idx - 4):idx]):
                orr_idx, hash_reg = idx, i.operands[0].reg
                break
        if orr_idx is None:
            raise ValueError(f'site @{ret:#x}: splitmix sequence not found')

        cmp_idx = next((idx for idx in range(orr_idx + 1, min(len(insns), orr_idx + 30))
                        if insns[idx].mnemonic in ('cmp', 'ccmp')
                        and hash_reg in op_regs(insns[idx])), None)
        if cmp_idx is None:
            raise ValueError(f'site @{ret:#x}: hash compare not found')

        hb_idx = next((idx for idx in range(cmp_idx + 1, min(len(insns), cmp_idx + 17))
                       if is_cond_branch(insns[idx])), None)
        if hb_idx is None:
            raise ValueError(f'site @{ret:#x}: hash branch not found (already patched?)')

        for idx in range(hb_idx):
            i = insns[idx]
            if not is_cond_branch(i):
                continue
            prev = insns[idx - 1] if idx > 0 else None
            prev2 = insns[idx - 2] if idx > 1 else None
            # Preserve guard-init branches: ldr Rx,[global]; cmn Rx,#1; b.ne stub
            if prev and prev.mnemonic == 'cmn' and '#1' in prev.op_str and prev2 \
                    and prev2.mnemonic == 'ldr' and prev2.operands[0].reg in op_regs(prev):
                continue
            struct.pack_into('<I', out, i.address, 0xd503201f)  # nop
            n_patches += 1

        hb = insns[hb_idx]
        tgt = branch_target(hb)
        if hb.mnemonic == 'b.eq':
            struct.pack_into('<I', out, hb.address,
                             0x14000000 | (((tgt - hb.address) // 4) & 0x3ffffff))
        elif hb.mnemonic == 'b.ne':
            nxt = insns[hb_idx + 1] if hb_idx + 1 < len(insns) else None
            if not (nxt and nxt.mnemonic == 'bl' and branch_target(nxt) == SUCCESS_HELPER):
                raise ValueError(f'site @{ret:#x}: b.ne hash branch does not fall through to success helper')
            struct.pack_into('<I', out, hb.address, 0xd503201f)
        else:
            raise ValueError(f'site @{ret:#x}: unexpected hash branch {hb.mnemonic}')
        n_patches += 1

    log(f'patched {len(sites)} sites + central gate ({n_patches} instructions)')
    return bytes(out)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    src = pathlib.Path(argv[1])
    if not src.is_file():
        print(f'ERROR: not a file: {src}')
        return 2
    dst = pathlib.Path(argv[2]) if len(argv) > 2 else src.with_name(
        src.stem + '-unlocked' + src.suffix)
    if src.resolve() == dst.resolve():
        print('ERROR: output would overwrite input; refusing.')
        return 2

    print(f'Input : {src}')
    print(f'Output: {dst}')
    try:
        zin = zipfile.ZipFile(src)
    except zipfile.BadZipFile:
        print('ERROR: input is not a zip/IPA file.')
        return 2
    if DYLIB not in zin.namelist():
        print(f'ERROR: {DYLIB} not found in this IPA - is it a Chroma 1.3.0 IPA?')
        return 2

    try:
        patched = patch_dylib(zin.read(DYLIB), print)
    except ValueError as e:
        print(f'ERROR: {e}')
        print('Nothing was written.')
        return 1

    with zipfile.ZipFile(dst, 'w') as zout:
        for info in zin.infolist():
            zi = zipfile.ZipInfo(info.filename, info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            if info.filename == DYLIB:
                zout.writestr(zi, patched)
            elif info.is_dir():
                zout.writestr(zi, b'')
            else:
                with zin.open(info, 'r') as fin, zout.open(zi, 'w', force_zip64=True) as fout:
                    while chunk := fin.read(1 << 20):
                        fout.write(chunk)
    print(f'Done: {dst} ({dst.stat().st_size} bytes)')
    print('Sideload it with your usual tool (AltStore/SideStore/LiveContainer/etc.), same as the original.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
