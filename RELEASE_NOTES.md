# 2.0.0

Fixes for bugs that could corrupt memory or miss matches, and a lot of new features. Please update from any older version.

`fatigue` and `sekiropatcher` are now single files without dependencies, for any 64-bit x86 Linux. Download one, make it
executable with `chmod +x`, and run it.

**Sekiro patcher:** this version has not been checked against the actual game. Only the shared code changed, but if it
doesn't work for you, please open an issue and use the one from 1.4.1. It is planned to move to a new repository, with its
own releases.

## New

- Undo: the original bytes are saved before every patch, and `--undo` restores them
- Patch files: `--apply` applies all of the patches in a file, or none if any of them doesn't fit
- `--expect` only patches if the right bytes are there, and `--match` chooses between several matches
- Native Linux programs: `--symbol` finds functions and variables by name, `--section` works, and `--show-sections` and
  `--show-symbols` list what is there
- `--json` output and documented exit codes, for scripts

## Fixed

- `--ptrace` overwrote up to 7 bytes after a patch
- Only the main thread was stopped while patching, so others could run half-written code
- Some matches for patterns with wildcards were missed
- Games in folders with spaces, or with names over 15 characters, were not found
- `--cmdline` could find fatigue itself
- Several crashes, including patches near the edge of a section

## Changes that can affect scripts

- Patching is refused if the pattern has more than one match, unless `--match` is used
- `--read` now uses `--offset`
- Failures have different exit codes instead of always 1, and answering no to a confirmation is a failure
- `--pid` doesn't wait 1 second by default
- For native programs, the default section is `.text` instead of everything. The old behavior is `--section loaded`
- `libmemoryfatigue.so` is no longer included in releases, but can still be built
