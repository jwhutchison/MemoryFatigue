# 2.1.0

Find values in a game yourself, find them again after a restart, and run your own code in it. Everything from 2.0.0 still
works the same way.

Download `fatigue`, make it executable with `chmod +x`, and run it. It is a single file without dependencies, for any
64-bit x86 Linux.

## New

- **Search memory:** `--scan int32:1337` finds a value everywhere in a game, while it keeps running
- **Narrow it down:** save a scan with `--results`, change the number in the game, and keep what fits with `--next`. That
  can be a value, a range, `changed`, `unchanged`, `increased` or `decreased`, and `--back` goes back a step. For
  something you can't see as a number, like a health bar, start with every value of a type
- **Find several values at once:** `--within` searches for values that are close together
- **Find it again after a restart:** `--find-pointers` finds chains of pointers that lead to an address, and
  `--check-pointers` keeps the ones that still work. `--follow` uses a chain to read or patch, also in patch files
- **Values instead of hex:** `int32:1337`, `float:0.5` or `utf16:Hello` work in patches, patterns and scans, and
  `--read-as` shows them
- **Hooks:** run extra code at some place in a game, with `--hook` or in a patch file, for changes that don't fit in the
  code that is there. See `docs/patch-files.md`. The code has to be assembled already
- `--absolute` uses an exact address, and `--section loaded` works for Windows programs, for addresses like
  `game.exe+0x3C5A8`

The README explains how to find a number in a game step by step.

## Good to know

- **Using this with online games or anti-cheat software can get you banned**, and hooks are the easiest to notice. Please
  read the [disclaimer](https://github.com/jwhutchison/MemoryFatigue#disclaimer) first
- Tested with real 64-bit Windows games in Proton. 32-bit games have only been tested with dummy programs, and hooks don't
  work in those
- A scan for every value of a type saves a file that can be as large as the memory of the game. Delete it when you are done
- After undoing a hook, a small piece of memory stays in the game until it is closed
- Patch files that use `follow`, `hook` or values like `int32:1337` need at least this version

**Sekiro patcher:** nothing changed in the patcher itself. Its patterns are still found in the current version of the
game, but the patches have not been tested there. It is still planned to move to a new repository.
