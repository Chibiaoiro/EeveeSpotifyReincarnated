Chroma + Eevee LiveContainer patcher
====================================

MERGED: this tool now lives in Tools/ChromaPlusPatcher as the
--livecontainer-only mode of the combined patcher (which by default
also applies the Chroma Plus unlock in the same pass). This folder
and its .bat are kept so the old drag-and-drop workflow keeps working;
the logic is no longer duplicated here.

Use this whenever you get a new combined Chroma + Eevee Spotify IPA
(new Chroma, new Eevee, new Spotify version, etc.):

1. Drag the new .ipa onto:
   Patch-Chroma-For-LiveContainer.bat

   Or run the combined patcher directly:
   py patch_chroma_plus.py --livecontainer-only "C:\path\to\chroma-new.ipa"

2. It creates:
   <original-name>-livecontainer.ipa
   in the same folder as the input IPA.

3. In LiveContainer, delete the old Spotify entry/container, then import
   the new *-livecontainer.ipa and launch it.

What it fixes:
- Chroma's spotifyglass.dylib looks up CydiaSubstrate's MSHookFunction
  through dlsym(). In a combined IPA, Eevee bundles CydiaSubstrate, so
  Chroma finds it and inline-hooks libc++. That modifies a signed code
  page; LiveContainer later kills the app with CODESIGNING / Invalid Page.
- The patcher renames the dlsym lookup strings to nonexistent same-length
  names, so Chroma safely skips those inline hooks, and strips the stale
  LC_CODE_SIGNATURE from the edited Chroma dylib.

It does not touch Eevee or modify any hardcoded binary offsets.
If a future Chroma changes its hooking mechanism so the expected strings
are missing, the patcher stops with an error and does not make a broken IPA.
