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
| `patch` | Bytes to write. Required |

`pattern`, `expect` and `patch` can also be a value with a type, like `int32:1337` or `float:0.5`. The types are listed in
the [README](../README.md#values).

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
