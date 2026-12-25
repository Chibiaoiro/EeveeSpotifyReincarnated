# Chroma Plus Patcher

Drag a Chroma 1.3.0 IPA (`chroma-1.3.0-nomshook.ipa`) onto
`ChromaPlusPatcher.exe` (or `Drag IPA Here.bat`) and it writes a
`<name>-unlocked.ipa` next to the original with Chroma's client-side
Plus paywall patched out of `spotifyglass.dylib`:

- central Plus gate (`+0x101548`) forced to return verified
- all 105 inlined Plus checks: fail branches NOPed, final hash branch
  made unconditional (guard-init branches preserved)

`patch_chroma_plus.py` is the same tool in source form
(`python patch_chroma_plus.py <input.ipa> [output.ipa]`, needs
`pip install capstone`); the `.exe` is a standalone build of it.

Safety: the patcher verifies the dylib's expected build before touching
anything and refuses to write output on mismatch (wrong Chroma version,
or an already-patched IPA). Only `spotifyglass.dylib` changes between
input and output; every other file is copied byte-for-byte.

Sideload the resulting `-unlocked.ipa` with your usual tool, same as
the original. Anything Chroma's servers authorize directly (account /
device checks on chroma.pw) still needs a real Plus account.
