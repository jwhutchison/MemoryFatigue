# MemoryFatigue

General purpose memory pattern and patch utility for Linux. Will work with any process that can be
read or modified via `/proc/pid`, but primarily was developed to make memory patching Windows games
running in Linux easier and more consistent. Native (64-bit Elf) processes are supported too, including looking up
functions and variables by name.

## Disclaimer

> [!CAUTION]
> This software reads and changes the memory of running programs, and can run extra code inside of them. That can crash
> them, corrupt saves and other data, and **get your accounts banned**. Back up anything you care about, and use it at
> your own risk.

**Bans.** Don't use this with online games, or with anything that has anti-cheat software or a service that watches for
changes, unless you have permission.

- Hooks (`--hook`, or `hook` in a patch file) are the easiest to notice. They create executable memory in the program
  and replace some of its code with a jump, and that is what anti-cheat software looks for
- Patches change the program too, and even reading or scanning attaches to it, which can be detected
- Undo doesn't hide anything. The change may have been noticed already, and the memory of a hook stays until the program
  exits
- Playing offline helps, but isn't a guarantee. Changed saves, scores or achievements can be noticed when you go online again
- This software doesn't try to hide from any of this

**Your responsibility.** You decide what to use this on, and have to make sure that you are allowed to. That includes the
law where you live, and the terms of any game, program or service.

**No warranty, no liability.** This software is provided "as is", without warranty of any kind. To the fullest extent the
law allows, its authors, maintainers and contributors are not liable for any claim, damage or loss that comes from using
it or being unable to use it. That includes lost data or saves, damaged software or hardware, and suspended or banned
accounts, along with anything bought or earned on them. This also applies to patch files, including ones from other people.

**Indemnity.** By using this software, you release its authors, maintainers and contributors from those claims. You also
agree to indemnify them and hold them harmless against claims by others that come from how you use it.

See [LICENSE](LICENSE) for the license, which also applies.

## Fatigue CLI

There is a simple CLI command to make one off memory patches or to dry-run finding processes by various
names. Download `fatigue` from [releases](https://github.com/jwhutchison/MemoryFatigue/releases), make it executable
with `chmod +x fatigue`, and run `./fatigue --help` for usage. It is a single file without dependencies, for any 64-bit
x86 Linux.

This CLI tool works with PE files in Linux memory (e.g. Windows games running in Wine) and native 64-bit Elf files.
Patching Elf files is still experimental, so it asks for confirmation unless you use `--yes`.

When invoking the command you can specify the following:

- Process (must choose one)
  - `-p` or `--pid` - Use this exact process ID
  - `-c` or `--cmdline` - Find PID by whole or partial cmdline (/proc/{pid}/cmdline)
  - `-s` or `--status` - Find PID by Name field of status (/proc/{pid}/status)
  - `-m` or `--map` - If specified find the process map to use by whole or partial name
                      Useful for accessing dll or so files, or if the process name is wildly different
- Address & Pattern
  - `--section` - Memory section to use, usually '.text' or '.data' (defaults to '.text')
                  Note: 'map' or 'header' can be used here _for read only_ to read the process headers.
                  'loaded' is the whole file as it is in memory, so that addresses like `game.dll+0x123` can be used
                  as `--map game.dll --section loaded --address 0x123`
  - `--address` - Use this exact address, relative to the start of the section (cannot be combined with pattern).
                  Decimal or hex (`0x73cece`)
  - `--pattern` - Search for a given memory pattern in the section (see examples)
  - `--symbol` - Use a function or variable by name, optionally with an offset, e.g. `main+0x10` (Elf only)
  - `--absolute` - Use this exact address in the memory of the process. It is usually different every time
  - `--follow` - Follow pointers from the location, e.g. `0x10,0x48` (see below)
  - `--offset` - Offset in bytes from the pattern or symbol to read or patch, can be negative
  - `--match` - Which match to use if the pattern or symbol is found more than once, starting at 1. Without it, a patch is
                refused if there is more than one match
- Actions (may choose one)
  - `--read` - Read and display this many bytes
  - `--read-as` - Read and display a [value](#values), e.g. `float`. Use `--count` for more than one, or for the most
                  characters of text
  - `--patch` - Write the specified hex bytes or [value](#values) (see warning)
  - `--hook` - Run this code (hex bytes) instead of the bytes in `--expect`, for changes that need more room. See
               [hooks](docs/patch-files.md#hooks). 64-bit only
  - `--scan` - Search all writable memory for hex bytes, a [value](#values), or a range (see below)
  - `--next` - Narrow down the results of a scan that was saved with `--results`, or go back a step with `--back`
  - `--find-pointers` - Find pointers that lead to an `--absolute` address, so that it can be found again after a
                       restart (see below)
  - `--check-pointers` - Keep the ones that still lead to the right place
  - `--expect` - With `--patch` or `--hook`, only write if these bytes are there now (wildcards allowed)
  - `--apply` - Apply all of the patches in a [patch file](docs/patch-files.md), or none if any of them doesn't fit.
                The process options are optional with it, and override the ones in the file
  - `--undo` - Undo a patch with the undo file that was saved for it (see below)
  - `--show-maps` - Show a list of process maps for the pid and exit; value can be 'file', 'all', or filter text
                    If 'file', only maps associated with real files will be shown. If 'all', literally all
                    maps, including psuedo and anonymous maps will be shown (you probably don't want this).
                    Any other text will filter to show only maps with names containing that text.
  - `--show-sections` - Show the sections of the process, or of the file chosen with `--map`
  - `--show-symbols` - Show functions and variables with names that contain this text (Elf only)
- Flags
  - `-d` or `--dry-run` - Will display information about the address and patch to be applied without actually writing it
  - `-i` or `--interactive` - Will prompt you to continue before searching and patching (gives you an opportunity to abort)
  - `-y` or `--yes` - Don't ask for confirmation
  - `-j` or `--json` - Output one JSON object (see below); fails instead of asking for confirmation
  - `--no-undo` - Don't save an undo file
  - `-v` or `--verbose` - Display extra information during patch (default on for read, dry-run, and interactive)
- Operational
  - `-P` or `--ptrace` - Use PTRACE for memory operations (do not use this)
  - `-T` or `--timeout` - Wait for n seconds for the process to start
  - `-D` or `--delay` - Wait for n milliseconds after finding the process before attaching to it (increase to avoid some errors).
                      Defaults to 1000, or 0 with `--pid`

Examples:

Find the sekiro exe by status name, locate pattern and apply patch at offset, with verbose output:

```fatigue -s "sekiro.exe" --pattern "C6 86 ?? ?? 00 00 ?? F3 0F 10 8E ?? ?? 00 00" --offset 6 --patch "00" -v```

Get process by pid 523340, print basic information and exit:

```fatigue -p 523340```

Find a process by cmdline portion, find a pattern and show patch information, but do not apply it (dry run):

```fatigue -c "games\\sekiro.exe" --pattern "C6 86 ?? ??" --offset 6 --patch "00" -d```

Find a process by status name, search for a pattern, show information and exit:

```fatigue -s "sekiro.exe" --pattern "C6 86 ?? ??"```

Find a process by status name, search for a pattern, read 32 bytes from the address:

```fatigue -s "sekiro.exe" --pattern "C6 86 ?? ?? 00 00 ?? F3 0F 10 8E ?? ?? 00 00" --offset 6 --read 32```

Find a process, read 15 bytes from a static address (using hex):

```fatigue -s "sekiro.exe" --address 0x73cece --read 15```

Read the process headers directly from the map:

```fatigue -p 17770 --section map --address 0 --read 64```

Read the ELF process headers from a loaded .so in the process:

```fatigue -p 17770 --map "steamoverlayvulkanlayer.so" --section header --address 0 --read 64```

Patch only if the current byte is what you expect:

```fatigue -s "sekiro.exe" --pattern "C6 86 ?? ?? 00 00 ?? F3 0F 10 8E ?? ?? 00 00" --offset 6 --expect 01 --patch 00```

Find a function in a library that a native process uses, and read the start of it:

```fatigue -p 17770 --map libc.so --show-symbols put```

```fatigue -p 17770 --map libc.so --symbol puts --read 16```

Check whether a patch file would work, and then apply it:

```fatigue --apply autoloot.mfpatch --dry-run```

```fatigue --apply autoloot.mfpatch```

### Values

`--patch`, `--expect`, `--pattern` and `--scan` can use `type:value` instead of hex bytes, for example `int32:1337`,
`float:0.5` or `utf16:Hello`. Whole numbers can also be hex, like `uint32:0xBEEF`.

| Types | |
|---|---|
| `int8`, `int16`, `int32`, `int64` | Whole numbers. `int32` is the most common |
| `uint8`, `uint16`, `uint32`, `uint64` | Whole numbers that can't be negative |
| `float`, `double` | Numbers with a fraction. Games mostly use `float` |
| `utf8`, `utf16` | Text. Windows programs often use `utf16`. A null isn't added to the end |

Read a number, and change it only if it is still 60:

```fatigue -s game.exe --section .data --address 0x1234 --read-as float```

```fatigue -s game.exe --section .data --address 0x1234 --expect float:60 --patch float:120```

### Pointers

Most values are in a different place every time a game runs, but can be found by following pointers from a place that
doesn't change. `--follow` reads a pointer at the location and adds the first offset, then does the same from there for
each of the other offsets. Then `--read`, `--read-as` and `--patch` use the last address. Pointers are 4 bytes in 32-bit Windows programs.

This is the same as the address `"game.exe"+0x3C5A8` with the offsets 10 and 48 in Cheat Engine. Note that Cheat Engine
shows the offsets as hex, and the first one at the bottom:

```fatigue -s game.exe --section loaded --address 0x3C5A8 --follow 0x10,0x48 --read-as int32```

### Scan

`--scan` finds every place in writable memory that has a value. The process keeps running during the scan.

```fatigue -s game.exe --scan int32:1337```

```fatigue -s game.exe --scan float:99.5..100.5```

- Numbers are only found at multiples of their size, because that is where compilers put them. Use `--align 1` to search
  everywhere
- Numbers with a fraction are rarely exactly what a game displays, so use a range. It includes both ends
- The first 100 results are shown, use `--limit` for more. Results in a file are shown like `game.exe+0x3C5A8`, and
  usually stay the same until the game is updated. Use `--absolute` for the others

### Finding a number in a game

One scan usually finds thousands of places. To find the right one, save the results, change the number in the game, and
keep only the places that changed in the same way:

```fatigue -s game.exe --scan int32:2307 --results gold```

```fatigue --next 2462 --results gold```

Repeat `--next` until only a few are left. It can be:

- A value or a range, like `2462` or `2400..2500`
- `changed` or `unchanged` since the last step
- `increased` or `decreased` since the last step

If you can't see the number, like for a health bar, scan for only a type to save all of the memory, and then use
`decreased`, `unchanged`, and so on. The file can be as large as the memory that the game uses:

```fatigue -s game.exe --scan float --results health```

Things to know:

- Many games count up to a new number on the screen, but have the final one in memory right away. Wait until it stops
- If nothing is left after a step, it isn't saved, so you can try again. If a step was wrong, `--back` undoes it
- Often there are a few copies of a number, and only one of them matters
- Results only work until the game is closed. Delete the file when you are done. It contains memory of the game, so only
  you can read it, and it isn't overwritten by another scan

If you can see several numbers that belong together, like different resources, try searching for all of them at once.
They are often next to each other in memory, and then one scan can be enough. `--within` is the most bytes between the
first and the last one, and they can be in any order:

```fatigue -s game.exe --scan int32:2462,14124,19726,16135 --within 64```

### Finding pointers

The address of a number usually changes when a game restarts. To find a way to it that always works, search for chains
of pointers that start in one of the files of the game:

```fatigue -s game.exe --find-pointers --absolute 0x733f0720 --results gold1```

This can find millions of chains, and most of them only work by accident. Restart the game, and keep the ones that lead
to the number that you see now. You don't have to scan for it again:

```fatigue -s game.exe --check-pointers gold1 --expect int32:69 --results gold2```

Repeat this with the new file, until only chains that work every time are left. The number should be something unusual,
because 0 or 1 is almost everywhere. `--expect` can also be a range like `float:99.5..100.5`, and if you did scan for
the number, `--absolute` with its new address is even better.

The results look like `game.exe+0x3c5a8 0x10,0x48`. That is `--map game.exe --section loaded --address 0x3c5a8 --follow
0x10,0x48`, or in a [patch file](docs/patch-files.md) `section = loaded`, `address = 0x3c5a8` and `follow = 0x10, 0x48` (and `map` for a dll).

- The most likely chains are first: short ones, with small offsets, from files in the folder of the game
- Prefer a chain that also works in another level, or after loading another save
- An update of the game usually breaks them
- If the right one isn't found, try a higher `--depth` (the most pointers in a chain, 6 by default) or `--max-offset`
  (0x1000 by default). At most 2 million chains are saved, so a lower value can help too if there are more

### Elf sections and symbols

These are read from the file on disk, because they usually aren't in memory. The file is compared with the process
first, and refused if it was replaced since the process started (e.g. by an update); `--section loaded` still works
then. Stripped files only have the symbols that other files can use, and may have none at all. C++ functions can be
given by their full readable name, like `demo::add(int, int)`.

### Undo

Before patching, the original bytes are saved to a file in `~/.local/state/fatigue/undo` (or `$XDG_STATE_HOME`), and
the command to undo it is printed. `--undo` refuses to do anything if the process has exited or restarted, or if the
bytes have changed since. Undo files are not deleted automatically; they are useless once the process exits. They use
the [patch file format](docs/patch-files.md).

### JSON

`--json` prints a single object to stdout. Warnings and errors may also be printed to stderr. `ok` is always there; if
it is false there is an `error` with a `code` and `message`, along with anything that was found before the error.
Addresses are hex strings: `address` is absolute, `offset` and `matches` are relative to the start of `region`. At most
100 matches or symbols are listed (or `--limit` for scans), but `matchCount` or `symbolCount` is the real number. `values`
are numbers or strings; use a 64-bit type for numbers when parsing it. For scans, `matches` are objects with an absolute
`address`, and a `module` and `offset` if it is in a file. If the results are saved, they also have the `value` as a
string, and `step` is the number of steps in the file. For pointers, `chains` are objects with a `module`, `offset`,
`follow` (numbers), and the absolute `address` they lead to, and `chainCount` is the real number.

```json
{"process":{"pid":523340,"name":"sekiro.exe","cmdline":"..."},"action":"read","region":{"name":".text","start":"0x140001000","end":"0x142a00000"},"offset":"0x100","address":"0x140001100","size":2,"bytes":"A0A1","ok":true}
```

### Exit codes

| Exit code | JSON error code | Meaning |
|---|---|---|
| 0 | | Success |
| 1 | `error` | Anything else, e.g. an undo file that can't be read or saved |
| 2 | `usage` | Invalid arguments |
| 3 | `process_not_found` | No such process, or it has exited |
| 4 | `attach_failed` | Not allowed to attach to the process |
| 5 | `not_found` | Map, section, symbol, or pattern not found |
| 6 | `ambiguous` | Pattern or symbol found more than once, use `--match` |
| 7 | `mismatch` | The bytes are not what `--expect` or the undo file says |
| 8 | `memory` | Memory can't be read or written, or is out of bounds |
| 9 | `cancelled` | Not confirmed |

## Sekiro: Shadows Die Twice Game Patcher

Also included in releases is a patcher specifically for patching Sekiro in Linux to unlock FPS and some
other handy features. See [patchers/sekiro/README.md] for details.

## Library

For more complex patch tasks, you will need to build the tool you want. The code is fairly well documented
and simple, and have a look at demo.cpp or patchers/**/main.cpp for more examples.

Note, this is meant for Linux, and for my use case in particular. It may or may not work in other
environments that support the `/proc/pid` interface and PTRACE. I welcome contributions.

Basic library use:

1. Locate process PID, usually by executable name
2. Attach to process
3. Find the process memory map corresponding to the actual executable
4. Using memory segments, find offsets using patterns and patch as needed
5. Detach

## Building

See `CMakeLists.txt` and `demo.cpp` for a good example. Use `-DFATIGUE_STATIC=ON` to build tools that run on any
distribution.

To make a release, change the version in `CMakeLists.txt`, write `RELEASE_NOTES.md`, and push a tag with the same
version, like `v2.0.0`. CI builds and tests the files, and adds them to a draft release.

## Testing

```
cmake -S . -B build -DFATIGUE_SANITIZE=ON
cmake --build build -j
ctest --test-dir build -j --output-on-failure
```

Tests only touch small dummy processes that they start themselves; Wine is not needed. `-DFATIGUE_SANITIZE=ON`
adds AddressSanitizer and UndefinedBehaviorSanitizer. The CLI tests need Python 3.

## TODO

- Tools for other games (?)

## Credits

Heavily based on the amazing work of others:
- [SekiroFpsUnlockAndMore](https://github.com/uberhalit/SekiroFpsUnlockAndMore)
- [sekirofpsunlock](https://github.com/Lahvuun/sekirofpsunlock)
- [KittyMemoryEx](https://github.com/MJx0/KittyMemoryEx)
