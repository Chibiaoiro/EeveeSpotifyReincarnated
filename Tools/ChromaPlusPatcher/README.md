# Chroma Patcher (Plus unlock + LiveContainer safety)

Drag a combined Chroma + Eevee Spotify IPA onto `ChromaPlusPatcher.exe`
(or `Drag IPA Here.bat`) and it writes one output IPA next to the input
with both patches applied:

- **Chroma Plus unlock** — patches `spotifyglass.dylib` so Chroma's
  client-side Plus paywall always passes: central gate forced verified
  and all 105 inlined site checks made to succeed. Only for Chroma 1.3.0
  (guarded by the dylib UUID; aborts cleanly on other versions).
- **LiveContainer safety** (merged from `Tools/Chroma-LiveContainer-Patcher`) —
  renames Chroma's `MSHookFunction`/`MSHookMemory` dlsym strings to
  nonexistent same-length names so Chroma skips the code-page inline
  hooks that LiveContainer kills with CODESIGNING / Invalid Page, and
  strips `LC_CODE_SIGNATURE` from the edited dylib. Works across Chroma
  versions; already-safe dylibs are a no-op.

Default output: `<name>-unlocked-livecontainer.ipa`.
Modes: `--plus-only` (`<name>-unlocked.ipa`), `--livecontainer-only`
(`<name>-livecontainer.ipa`, any Chroma version), `--force` to overwrite.

`patch_chroma_plus.py` is the same tool in source form
(`python patch_chroma_plus.py <input.ipa> [output.ipa] [flags]`, needs
`pip install capstone`); the `.exe` is a standalone build of it.
The old `Tools/Chroma-LiveContainer-Patcher` bat forwards here with
`--livecontainer-only`, so that workflow keeps working.

Safety: the patcher verifies the dylib build before touching anything
and refuses to write output on mismatch (wrong version, or an
already-patched IPA). Only spotifyglass dylibs change; every other file
is copied byte-for-byte, and the output ZIP/entry list is verified.

Sideload the resulting IPA with your usual tool, same as the original.
For LiveContainer: delete the old Spotify entry/container first, then
import. Anything Chroma's servers authorize directly (account/device
checks on chroma.pw) still needs a real Plus account.
