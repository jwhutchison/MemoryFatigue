# Patch files

A small text format that describes how to find and change bytes in a process.

Apply one with `fatigue --apply <file>`. Every patch is located and checked before anything is written; if one doesn't
fit, or a write fails, nothing is changed. A single undo file is saved for all of them. Patches in a file can't overlap.

```ini
# Lines that start with # are comments
format = 1
name = Example game: enable autoloot
description = Pick up items without holding the button
source = https://example.com/where-this-came-from

[process]
status = game.exe

[patch autoloot]
section = .text
pattern = C6 86 ?? ?? 00 00 ?? F3 0F 10 8E
offset = 6
expect = 01
patch = 00
```

Parsing is strict. Unknown, repeated, or empty settings are errors, because ignoring a typo could write the wrong thing
to a running process. There is no quoting or escaping, and comments can't follow a value. Numbers are decimal or `0x` hex.

## Settings

`format` must come first, and is always `1`. `name`, `description`, and `source` are optional.

### `[process]`

| Setting | Meaning |
|---|---|
| `status` or `cmdline` | How to find the process, like `--status` and `--cmdline`. Exactly one is required |
| `map` | Which file in the process to patch, like `--map`. Defaults to the main executable |

### `[patch]` or `[patch name]`

One for each change.

| Setting | Meaning |
|---|---|
| `section` | Defaults to `.text`. Not used with `symbol` |
| `pattern`, `symbol`, or `address` | Where to patch. Exactly one is required. `symbol` is a function or variable in an Elf file, like `--symbol`. `address` is relative to the start of the section |
| `match` | Which match to use, starting at 1. Without it, there must be exactly one |
| `offset` | Offset from the pattern or symbol, can be negative |
| `follow` | Pointers to follow from there, as a list of offsets like `0x10, 0x48`. Same as `--follow` |
| `expect` | Bytes that must be there now, wildcards allowed. Recommended |
| `patch` | Bytes to write. Either this or `hook` is required |
| `hook` | Code to run instead of the bytes in `expect`, see below |

`pattern`, `expect` and `patch` can also be a value with a type, like `int32:1337` or `float:0.5`. The types are listed in
the [README](../README.md#values).

## Hooks

A hook runs extra code at some place in a program, when there is no room to change the code that is there. Only for
64-bit programs.

```ini
# Multiply by 100 instead of adding 0x11223344
[patch multiply]
pattern = 89 F8 05 44 33 22 11
expect = 89 F8 05 44 33 22 11
hook = 6B C7 64
```

**This can get you banned.** Anti-cheat software looks for exactly this kind of change. Don't use hooks with online games or
services, see the [disclaimer](../README.md#disclaimer).

Memory is created for the code in `hook`, and everything in `expect` is replaced by a jump to it. After the last
instruction it jumps back to what is after the replaced code. `hook` is already assembled, like all other bytes:

- `expect` is required, and must be whole instructions with at least 5 bytes together. Other code must not jump to the
  middle of them, and a call can only be the last one
- The replaced instructions don't run anymore. Repeat them in the hook if they are still needed
- Save and restore every register and flag that the hook changes, unless that is the point
- The address of the hook is different every time. Relative jumps and data have to stay inside of the hook
- The memory can be written, so variables can be part of the code if it jumps past them. The address of the hook is
  printed with `--verbose` or `--json`

Threads that are at the replaced code are moved past it first. If something would return to the middle of it, nothing is
changed. After an undo the memory of the hook stays until the program exits, because a thread could still be using it.

## Undo files

An undo file is for one exact process, so it uses different settings that can't be combined with the ones above.

| Section | Setting | Meaning |
|---|---|---|
| `[process]` | `pid`, `start-time`, `boot-id` | Identify the process, even if its PID is reused later |
| `[patch]` | `absolute` | Absolute address |
| `[patch]` | `expect` | The bytes that were written |
| `[patch]` | `patch` | The original bytes |

## Not possible yet

- Values chosen by the user, like an FPS limit or resolution
- Following a relative offset in the code, like the Sekiro speed fix does
- Alternatives for different versions of a game
