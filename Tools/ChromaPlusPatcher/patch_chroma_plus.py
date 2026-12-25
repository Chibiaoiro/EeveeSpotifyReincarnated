#!/usr/bin/env python3
"""Combined Chroma patcher: Plus unlock + LiveContainer safety.

Usage (drag-and-drop on Windows, or CLI):
    Drag the IPA onto "Drag IPA Here.bat" / ChromaPlusPatcher.exe, or run:
    python patch_chroma_plus.py <input.ipa> [output.ipa]
                                [--plus-only | --livecontainer-only] [--force]

By default both patches are applied in one pass (output
"<name>-unlocked-livecontainer.ipa"):

Plus unlock (chromapluspatcher, spotifyglass 1.3.0 only)
    Binary-patches the client-side Plus paywall out of spotifyglass.dylib:
    central gate at +0x101548 forced to return verified, and each of the
    105 inlined site checks has its fail branches NOPed / final hash
    branch made unconditional (guard-init branches preserved). Guarded
    by the dylib UUID and prologues; aborts if they do not match.

LiveContainer safety (merged from Tools/Chroma-LiveContainer-Patcher)
    Chroma looks up CydiaSubstrate's MSHookFunction/MSHookMemory via
    dlsym(); in combined Chroma+Eevee IPAs Eevee bundles that substrate,
    so Chroma inline-hooks signed code pages and LiveContainer kills the
    app (CODESIGNING / Invalid Page). Renames those lookup strings to
    same-length nonexistent symbols (NoHookFunction/NoHookMemory) so
    Chroma safely skips the hooks, and removes LC_CODE_SIGNATURE from
    the edited dylib. Works across Chroma rebuilds; already-safe dylibs
    are left as a no-op.

Only spotifyglass dylibs change; every other file is copied through.
"""
import argparse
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

PRIMARY_DYLIB_SUFFIX = 'Frameworks/spotifyglass.dylib'
EXPECT_UUID = bytes.fromhex('16688e95877b3642b58fe15ea4657260')
GATE = 0x101548          # sub sp, sp, #0x60
THUNK = 0x10bcc0         # adrp x9, ...
SUCCESS_HELPER = 0x100d48

LC_CODE_SIGNATURE = 0x1D
MH_MAGIC_64_LE = b"\xcf\xfa\xed\xfe"
FAT_MAGIC = b"\xca\xfe\xba\xbe"
FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"
SYMBOL_RENAMES = (
    (b"MSHookFunction\x00", b"NoHookFunction\x00"),
    (b"MSHookMemory\x00", b"NoHookMemory\x00"),
)


class PatchError(Exception):
    pass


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


# ---------------------------------------------------------------------------
# Plus unlock (chromapluspatcher)
# ---------------------------------------------------------------------------

def patch_plus(orig, log):
    """Patch the Plus paywall out of one spotifyglass.dylib (thin arm64)."""
    if u32(orig, GATE) != 0xd10183ff:
        raise PatchError(
            f'gate prologue mismatch at +{GATE:#x} (got {u32(orig, GATE):#010x}) - '
            'wrong Chroma version, or this IPA is already patched')
    if u32(orig, THUNK) != 0xb0004e69:
        raise PatchError(f'thunk prologue mismatch at +{THUNK:#x} - not the expected chroma 1.3.0 dylib')

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    sites = [pc + 4 for pc in range(0x4000, 0xa54b70, 4) if bl_target(orig, pc) == THUNK]
    if len(sites) != 105:
        raise PatchError(f'expected 105 Plus check sites, found {len(sites)} - wrong Chroma version?')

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
            raise PatchError(f'site @{ret:#x}: splitmix sequence not found')

        cmp_idx = next((idx for idx in range(orr_idx + 1, min(len(insns), orr_idx + 30))
                        if insns[idx].mnemonic in ('cmp', 'ccmp')
                        and hash_reg in op_regs(insns[idx])), None)
        if cmp_idx is None:
            raise PatchError(f'site @{ret:#x}: hash compare not found')

        hb_idx = next((idx for idx in range(cmp_idx + 1, min(len(insns), cmp_idx + 17))
                       if is_cond_branch(insns[idx])), None)
        if hb_idx is None:
            raise PatchError(f'site @{ret:#x}: hash branch not found (already patched?)')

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
                raise PatchError(f'site @{ret:#x}: b.ne hash branch does not fall through to success helper')
            struct.pack_into('<I', out, hb.address, 0xd503201f)
        else:
            raise PatchError(f'site @{ret:#x}: unexpected hash branch {hb.mnemonic}')
        n_patches += 1

    log(f'  Plus: patched {len(sites)} sites + central gate ({n_patches} instructions)')
    return bytes(out)


# ---------------------------------------------------------------------------
# LiveContainer safety (merged from Tools/Chroma-LiveContainer-Patcher)
# ---------------------------------------------------------------------------

def macho_slices(data):
    """Return (file_offset, size) for each Mach-O slice."""
    if len(data) < 4:
        raise PatchError("dylib is too small to be a Mach-O file")
    magic = data[:4]
    if magic == MH_MAGIC_64_LE:
        return [(0, len(data))]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        if len(data) < 8:
            raise PatchError("truncated fat Mach-O header")
        nfat = struct.unpack_from(">I", data, 4)[0]
        if not 1 <= nfat <= 32:
            raise PatchError(f"unsupported fat Mach-O slice count: {nfat}")
        off = 8
        slices = []
        for _ in range(nfat):
            if magic == FAT_MAGIC_64:
                if off + 32 > len(data):
                    raise PatchError("truncated fat64 Mach-O header")
                _cpu, _sub, slice_off, slice_size, _align, _res = struct.unpack_from(
                    ">IIQQII", data, off)
                off += 32
            else:
                if off + 20 > len(data):
                    raise PatchError("truncated fat Mach-O header")
                _cpu, _sub, slice_off, slice_size, _align = struct.unpack_from(
                    ">IIIII", data, off)
                off += 20
            if slice_off + slice_size > len(data) or slice_size < 32:
                raise PatchError("fat Mach-O slice is outside the file")
            if data[slice_off:slice_off + 4] != MH_MAGIC_64_LE:
                raise PatchError("only 64-bit little-endian arm64 Mach-O is supported")
            slices.append((slice_off, slice_size))
        return slices
    raise PatchError(
        "unsupported Mach-O magic "
        f"{magic.hex()} (expected arm64 Mach-O; decrypt/unpack the IPA first)")


def remove_code_signature(buf, base, size):
    """Remove LC_CODE_SIGNATURE load commands from one Mach-O slice."""
    if buf[base:base + 4] != MH_MAGIC_64_LE:
        raise PatchError("unexpected Mach-O slice magic")
    ncmds, sizeofcmds = struct.unpack_from("<II", buf, base + 16)
    cmds_start = base + 32
    cmds_end = cmds_start + sizeofcmds
    if cmds_end > base + size:
        raise PatchError("Mach-O load commands extend past the end of the slice")

    p = cmds_start
    commands = []
    for _ in range(ncmds):
        if p + 8 > cmds_end:
            raise PatchError("malformed Mach-O load command table")
        cmd, cmdsize = struct.unpack_from("<II", buf, p)
        if cmdsize < 8 or p + cmdsize > cmds_end:
            raise PatchError("invalid Mach-O load command size")
        commands.append((p, cmd, cmdsize))
        p += cmdsize
    if p > cmds_end:
        raise PatchError("Malformed Mach-O load command table")

    sigs = [c for c in commands if c[1] == LC_CODE_SIGNATURE]
    for off, _cmd, cmdsize in reversed(sigs):
        tail_len = cmds_end - (off + cmdsize)
        if tail_len:
            buf[off:off + tail_len] = buf[off + cmdsize:cmds_end]
        buf[off + tail_len:cmds_end] = b"\x00" * cmdsize
        cmds_end -= cmdsize
        ncmds -= 1
        sizeofcmds -= cmdsize
    if sigs:
        struct.pack_into("<II", buf, base + 16, ncmds, sizeofcmds)
    return len(sigs)


def patch_livecontainer(data, log, name):
    """Rename MSHook* dlsym strings; strip LC_CODE_SIGNATURE. Returns bytes."""
    buf = bytearray(data)
    counts = {}
    for old, new in SYMBOL_RENAMES:
        counts[old] = buf.count(old)
        if counts[old]:
            buf = bytearray(bytes(buf).replace(old, new))
    sigs = 0
    for base, size in macho_slices(bytes(buf)):
        sigs += remove_code_signature(buf, base, size)
    renamed = sum(counts.values())
    decoy = any(new in data for _old, new in SYMBOL_RENAMES)
    if renamed == 0 and sigs == 0 and decoy:
        log(f'  LiveContainer: {name} already safe (no changes)')
    else:
        for old, new in SYMBOL_RENAMES:
            if counts.get(old):
                log(f'  LiveContainer: {new[:-1].decode()} x{counts[old]} (was {old[:-1].decode()}) in {name}')
        log(f'  LiveContainer: LC_CODE_SIGNATURE removed x{sigs} in {name}')
    return bytes(buf)


# ---------------------------------------------------------------------------

def find_app_root(names):
    apps = sorted({n.split('/')[1] for n in names
                   if len(n.split('/')) == 3 and n.split('/')[0] == 'Payload'
                   and n.split('/')[1].endswith('.app') and n.split('/')[2] == 'Info.plist'})
    if not apps:
        raise PatchError("no Payload/*.app/Info.plist found; this is not an IPA")
    if "Spotify.app" in apps:
        return "Spotify.app"
    if len(apps) == 1:
        return apps[0]
    raise PatchError(f"multiple app bundles found ({', '.join(apps)}); expected Spotify.app")


def find_chroma_dylibs(names, app):
    prefix = f"Payload/{app}/Frameworks/"
    candidates = [n for n in names if n.startswith(prefix) and not n.endswith('/')
                  and 'spotifyglass' in n.rsplit('/', 1)[-1].lower()
                  and (n.lower().endswith('.dylib') or '.' not in n.rsplit('/', 1)[-1])]
    if not candidates:
        raise PatchError(
            f"no spotifyglass dylib found under Payload/{app}/Frameworks; "
            "this does not look like a Chroma IPA")
    return candidates


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Patch a Chroma+Eevee Spotify IPA: unlock Chroma Plus and/or make it LiveContainer-safe.")
    parser.add_argument("ipa", type=pathlib.Path, help="input Chroma+Eevee Spotify .ipa")
    parser.add_argument("output", type=pathlib.Path, nargs="?", default=None,
                        help="output .ipa path (optional; default name depends on mode)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plus-only", action="store_true", help="only the Plus unlock")
    mode.add_argument("--livecontainer-only", action="store_true",
                      help="only the LiveContainer patch (works on any Chroma version)")
    parser.add_argument("--force", action="store_true", help="overwrite existing output")
    args = parser.parse_args(argv)

    plus = not args.livecontainer_only
    livecontainer = not args.plus_only

    src = args.ipa.resolve()
    if not src.is_file():
        print(f'ERROR: input file not found: {src}')
        return 2
    if src.suffix.lower() != '.ipa':
        print('ERROR: input file must be an .ipa')
        return 2

    suffix = '-livecontainer' if args.livecontainer_only else \
        '-unlocked' if args.plus_only else '-unlocked-livecontainer'
    dst = (args.output or src.with_name(src.stem + suffix + '.ipa')).resolve()
    if dst == src:
        print('ERROR: output path must differ from the input IPA')
        return 2
    if dst.exists() and not args.force:
        print(f'ERROR: output already exists: {dst} (use --force to overwrite)')
        return 2

    print(f'Input : {src}')
    print(f'Output: {dst}')
    print(f'Mode  : {"+".join(p for p, on in [("Plus unlock", plus), ("LiveContainer", livecontainer)] if on)}')

    try:
        zin = zipfile.ZipFile(src)
    except zipfile.BadZipFile:
        print('ERROR: input is not a zip/IPA file.')
        return 2

    try:
        names = zin.namelist()
        app = find_app_root(names)
        candidates = find_chroma_dylibs(names, app)
        primary = f"Payload/{app}/{PRIMARY_DYLIB_SUFFIX}"
        if plus and primary not in candidates:
            raise PatchError(f'{primary} not found; the Plus unlock only targets chroma 1.3.0\'s spotifyglass.dylib')

        patched_payloads = {}
        lc_touched_any = False
        for rel in candidates:
            original = zin.read(rel)
            data = original
            if plus and rel == primary:
                if EXPECT_UUID not in data[:0x4000]:
                    raise PatchError('spotifyglass UUID mismatch - not the chroma 1.3.0 build; '
                                     'use --livecontainer-only for other versions')
                data = patch_plus(data, print)
            if livecontainer:
                has_old = any(old in data for old, _n in SYMBOL_RENAMES)
                has_new = any(new in data for _o, new in SYMBOL_RENAMES)
                if has_old or has_new:
                    lc_touched_any = True
                    data = patch_livecontainer(data, print, rel)
            if data != original:
                patched_payloads[rel] = data
        if livecontainer and not lc_touched_any:
            raise PatchError(
                "no Chroma dylib contains MSHookFunction/MSHookMemory or their "
                "renames. A future Chroma may have changed its hooking mechanism; "
                "do not install this IPA unpatched into LiveContainer.")
        if not patched_payloads:
            print('Already patched for the selected mode(s); nothing to change, no new IPA written.')
            return 0
    except (PatchError, struct.error) as e:
        print(f'ERROR: {e}')
        print('Nothing was written.')
        return 1

    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dst, 'w') as zout:
        for item in zin.infolist():
            zi = zipfile.ZipInfo(item.filename, date_time=item.date_time)
            zi.compress_type = item.compress_type
            zi.external_attr = item.external_attr
            zi.internal_attr = item.internal_attr
            zi.create_system = item.create_system
            zi.comment = item.comment
            zi.extra = item.extra
            if item.filename in patched_payloads:
                zout.writestr(zi, patched_payloads[item.filename])
            elif item.is_dir():
                zout.writestr(zi, b'')
            else:
                with zin.open(item, 'r') as fin, zout.open(zi, 'w', force_zip64=True) as fout:
                    while chunk := fin.read(1 << 20):
                        fout.write(chunk)

    with zipfile.ZipFile(dst, 'r') as zcheck:
        bad = zcheck.testzip()
        if bad is not None:
            print(f'ERROR: output ZIP CRC failure in {bad}')
            return 1
        if zcheck.namelist() != names:
            print('ERROR: output IPA entry list differs from input')
            return 1

    print(f'Done: {dst} ({dst.stat().st_size} bytes)')
    if livecontainer:
        print('Next: delete the old Spotify entry/container in LiveContainer, then import this IPA.')
    else:
        print('Sideload it with your usual tool (AltStore/SideStore/LiveContainer/etc.), same as the original.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
