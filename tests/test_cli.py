"""Run the fatigue executable against dummy processes and check what it says and does."""

import json
import os
import platform
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import unittest
import uuid

FATIGUE = os.environ["FATIGUE"]
TARGET = os.environ["TARGET"]
TARGET_NOPIE = os.environ["TARGET_NOPIE"]


OK, ERROR, USAGE, PROCESS_NOT_FOUND, ATTACH_FAILED, NOT_FOUND, AMBIGUOUS, MISMATCH, MEMORY, CANCELLED = range(10)


def fake_exe(magic=0x20B):
    """A minimal PE file with .text at 0x1000 and .data at 0x2000"""
    data = bytearray(0x3000)
    data[0:2] = b"MZ"
    struct.pack_into("<i", data, 0x3C, 0x80)
    struct.pack_into("<IHHIIIHH", data, 0x80, 0x4550, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", data, 0x98, magic)
    struct.pack_into("<I", data, 0x98 + 56, 0x3000)
    for i, (name, address) in enumerate(((b".text", 0x1000), (b".data", 0x2000))):
        struct.pack_into("<8sII", data, 0x98 + 0xF0 + i * 40, name, 0x1000, address)
    data[0x1000:0x3000] = b"\x11" * 0x2000
    for section in (0x1000, 0x2000):
        data[section + 0x100:section + 0x110] = bytes(range(0xA0, 0xB0))
        data[section + 0x200:section + 0x204] = b"\xC1\xC1\x00\xC3"
    return bytes(data)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="fatigue test ")  # yes, with spaces
        self.addCleanup(shutil.rmtree, self.dir)
        self.state = os.path.join(self.dir, "state")
        self.env = {**os.environ, "XDG_STATE_HOME": self.state}

    def start(self, *command, **env):
        process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env={**os.environ, **env})
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        process.address = int(process.stdout.readline(), 16)
        return process

    def start_exe(self, path="fake.exe", magic=0x20B, **env):
        path = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(fake_exe(magic))
        return self.start(TARGET, path, **env)

    def fatigue(self, *args, code=0, **options):
        options.setdefault("input", b"")
        result = subprocess.run(
            [FATIGUE, "-D", "0", *map(str, args)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, env=self.env, **options)
        output = result.stdout.decode(errors="replace")
        self.assertEqual(result.returncode, code, output)
        return output

    def json(self, *args, code=0):
        """Run with --json, and check that stdout is one JSON object that agrees with the exit code"""
        result = subprocess.run(
            [FATIGUE, "-D", "0", "--json", *map(str, args)],
            capture_output=True, stdin=subprocess.DEVNULL, timeout=30, env=self.env)
        self.assertEqual(result.returncode, code, result)
        output = json.loads(result.stdout)
        self.assertEqual(output["ok"], code == 0)
        self.assertEqual("error" in output, code != 0)
        return output

    def undo_files(self):
        folder = os.path.join(self.state, "fatigue", "undo")
        return [os.path.join(folder, name) for name in os.listdir(folder)] if os.path.exists(folder) else []

    def exe(self, process, *args, **options):
        return self.fatigue("-p", process.pid, "-m", "fake.exe", *args, **options)

    def memory(self, process, offset, size):
        with open(f"/proc/{process.pid}/mem", "rb") as file:
            file.seek(process.address + offset)
            return file.read(size)


class Reading(CliTest):
    def test_read(self):
        process = self.start_exe()
        for flags in ([], ["-P"]):
            self.assertIn("A0 A1 A2 A3 ", self.exe(process, "--address", 256, "--read", 4, *flags))
        self.assertIn("A0 A1 A2 A3 ", self.exe(process, "--address", "0x100", "--read", 4))
        self.assertIn("A0 A1 A2 A3 ", self.exe(process, "--section", "data", "--address", 256, "--read", 4))
        self.assertIn("4D 5A ", self.exe(process, "--section", "header", "--address", 0, "--read", 2))

    def test_read_at_pattern_offset(self):
        process = self.start_exe()
        self.assertIn(" A4 A5  ", self.exe(process, "--pattern", "A0 A1", "--offset", 4, "--read", 2))
        self.assertIn(" 11 11  ", self.exe(process, "--pattern", "A0 A1", "--offset", -2, "--read", 2))

    def test_read_past_the_end(self):
        self.assertIn("past end", self.exe(self.start_exe(), "--address", 4090, "--read", 64, code=MEMORY))


class Patching(CliTest):
    def test_only_the_patched_bytes_change(self):
        for flags in ([], ["-P"]):
            for section, base in (("text", 0x1000), ("data", 0x2000)):
                with self.subTest(flags=flags, section=section):
                    process = self.start_exe()
                    expected = bytearray(self.memory(process, 0, 0x3000))
                    expected[base + 0x103] = 0x90
                    self.exe(process, "--section", section, "--address", 0x103, "--patch", "90", *flags)
                    self.assertEqual(self.memory(process, 0, 0x3000), expected)

    def test_section_edges(self):
        process = self.start_exe()
        self.exe(process, "--address", 0, "--patch", "90")
        self.exe(process, "--address", 0xFFF, "--patch", "91")
        self.assertEqual(self.memory(process, 0xFFF, 2), b"\x00\x90")
        self.assertEqual(self.memory(process, 0x1FFF, 2), b"\x91\x11")

    def test_nothing_is_written(self):
        process = self.start_exe()
        before = self.memory(process, 0, 0x3000)
        self.exe(process, "--address", 256, "--patch", "90", "--dry-run")
        self.exe(process, "--address", 256, "--patch", "9", code=USAGE)
        self.exe(process, "--address", 256, "--patch", "9?", code=USAGE)
        self.exe(process, "--address", 0xFFF, "--patch", "90 90", code=MEMORY)
        self.exe(process, "--address", 0x1000, "--patch", "90", code=MEMORY)
        self.assertEqual(self.memory(process, 0, 0x3000), before)
        self.assertEqual(self.undo_files(), [])


class Patterns(CliTest):
    def test_patterns(self):
        process = self.start_exe()
        self.assertIn("0x201:", self.exe(process, "--pattern", "C1 ?? C3"))
        self.assertIn("0x100:", self.exe(process, "--pattern", "A0 ?? A2"))
        self.assertIn("not found", self.exe(process, "--pattern", "11 11 22", code=NOT_FOUND))
        self.assertIn("valid hex", self.exe(process, "--pattern", "C1 ?", code=USAGE))


class Finding(CliTest):
    def test_path_with_spaces(self):
        process = self.start_exe("ELDEN RING/fake.exe")
        self.assertIn("A0 ", self.exe(process, "--address", 256, "--read", 1))

    def test_file_names_win_over_folder_names(self):
        # Both are mapped, and the folder of the target contains the name of the other file
        folder = os.path.join(self.dir, "libc.so_Data")
        os.mkdir(folder)
        process = self.start(shutil.copy(TARGET, folder))
        output = self.fatigue("-p", process.pid, "-m", "libc.so", "--section", "map", "--address", 0, "--read", 4)
        self.assertNotIn("libc.so_Data", output.split("in region")[1])

    def test_long_name(self):
        name = f"t{uuid.uuid4().hex[:12]}_longer_than_15"  # unique, so that another test run can't match
        process = self.start(shutil.copy(TARGET, os.path.join(self.dir, name)))
        for find in (["-p", process.pid], ["-s", name], ["-c", self.dir]):
            with self.subTest(find=find[0]):
                self.assertIn("7F 45 4C 46", self.fatigue(*find, "--section", "header", "--address", 0, "--read", 4))

    def test_show_maps_ignores_case(self):
        self.assertIn("ELDEN RING/fake.exe", self.fatigue("-p", self.start_exe("ELDEN RING/fake.exe").pid, "--show-maps", "elden RING"))

    def test_cmdline_does_not_match_itself(self):
        name = f"no_such_process_{uuid.uuid4().hex}"  # unique, so that another test run can't match either
        self.assertIn("Failed to find process", self.fatigue("-T", 0, "-c", name, code=PROCESS_NOT_FOUND))
        # ...or whatever launched it
        result = subprocess.run(
            ["sh", "-c", f'"$0" -T 0 -c {name}; exit $?', FATIGUE], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, PROCESS_NOT_FOUND, result.stdout)


class Elf(CliTest):
    def test_pattern(self):
        for target in (TARGET, TARGET_NOPIE):
            with self.subTest(target=target):
                process = self.start(target)
                output = self.fatigue("-p", process.pid, "--section", "loaded", "--pattern", "DE AD BE EF 13 37 CA FE")
                start = int(output.split("Loaded Regions 0x")[1].split("-")[0], 16)
                self.assertIn(f"{process.address - start:#x}:", output)

    def test_sections(self):
        for target in (TARGET, TARGET_NOPIE):
            with self.subTest(target=target):
                process = self.start(target)
                sections = {section["name"]: section for section in self.json("-p", process.pid, "--show-sections")["sections"]}
                self.assertLessEqual({".text", ".data", ".bss", ".rodata"}, set(sections))
                self.assertTrue(int(sections[".data"]["start"], 16) <= process.address < int(sections[".data"]["end"], 16))
                output = self.json("-p", process.pid, "--section", "data", "--pattern", "DE AD BE EF 13 37 CA FE", "--read", 8)
                self.assertEqual(int(output["address"], 16), process.address)
                # .text is the default, like for PE
                self.json("-p", process.pid, "--pattern", "DE AD BE EF 13 37 CA FE", code=NOT_FOUND)
                self.json("-p", process.pid, "--section", ".nope", "--address", 0, code=NOT_FOUND)

    def test_symbols(self):
        for target in (TARGET, TARGET_NOPIE):
            with self.subTest(target=target):
                process = self.start(target)
                output = self.json("-p", process.pid, "--symbol", "needle", "--read", 4)
                self.assertEqual((int(output["address"], 16), output["bytes"]), (process.address, "DEADBEEF"))
                for args in (["--symbol", "needle+0x4"], ["--symbol", "needle", "--offset", 4], ["--symbol", "needle+6", "--offset", -2]):
                    self.assertEqual(self.json("-p", process.pid, *args, "--read", 2)["bytes"], "1337")
                by_name = self.json("-p", process.pid, "--symbol", "demo::add(int, int)")
                self.assertEqual(by_name["region"]["name"], ".text")
                self.assertEqual(self.json("-p", process.pid, "--symbol", "_ZN4demo3addEii")["address"], by_name["address"])
                listed = self.json("-p", process.pid, "--show-symbols", "DEMO::")["symbols"]
                self.assertIn("demo::add(int, int)", [symbol.get("demangled") for symbol in listed])
                self.json("-p", process.pid, "--symbol", "nope", code=NOT_FOUND)
                self.json("-p", process.pid, "--symbol", "needle+0x7FFFFFF0", code=MEMORY)
                self.json("-p", process.pid, "--symbol", "needle+1z", code=USAGE)

    def test_symbols_in_libraries(self):
        process = self.start(TARGET)
        output = self.json("-p", process.pid, "-m", "libc.so", "--symbol", "puts")
        self.assertEqual(output["region"]["name"], ".text")
        self.json("-p", process.pid, "-m", "libc.so", "--section", "header", "--address", 0, "--read", 4)

    def test_ambiguous_symbols(self):
        process = self.start(TARGET)
        output = self.json("-p", process.pid, "--symbol", "duplicate", "--patch", "00", "--yes", code=AMBIGUOUS)
        self.assertEqual(output["matchCount"], 2)
        values = {self.json("-p", process.pid, "--symbol", "duplicate", "--match", n, "--read", 1)["bytes"] for n in (1, 2)}
        self.assertEqual(values, {"B1", "B2"})
        self.json("-p", process.pid, "--symbol", "duplicate", "--match", 3, "--read", 1, code=NOT_FOUND)

    @unittest.skipUnless(platform.machine() == "x86_64", "the patch is x86 code")
    def test_patched_code_runs(self):
        def ask(process):
            process.send_signal(signal.SIGUSR1)
            return process.stdout.readline().strip()

        for target in (TARGET, TARGET_NOPIE):
            for flags in ([], ["-P"]):
                with self.subTest(target=target, flags=flags):
                    process = self.start(target)
                    self.assertEqual(ask(process), "42")
                    # mov eax, 43; ret
                    path = os.path.join(self.dir, "answer.mfpatch")
                    with open(path, "w") as file:
                        file.write("format = 1\n[process]\nstatus = target\n[patch]\nsymbol = answer\npatch = B8 2B 00 00 00 C3\n")
                    undo = self.json("--apply", path, "-p", process.pid, "--yes", *flags)["undoFile"]
                    self.assertEqual(ask(process), "43")
                    self.fatigue("--undo", undo, *flags)
                    self.assertEqual(ask(process), "42")

    def test_file_that_changed(self):
        path = shutil.copy(TARGET, os.path.join(self.dir, "program"))
        process = self.start(path)
        os.unlink(path)
        for replacement in (None, TARGET_NOPIE):
            if replacement:
                shutil.copy(replacement, path)
            output = self.json("-p", process.pid, "--symbol", "needle", "--read", 1, code=NOT_FOUND)
            self.assertIn("changed" if replacement else "open", output["error"]["message"])
            self.json("-p", process.pid, "--section", "loaded", "--pattern", "DE AD BE EF 13 37 CA FE")

    def test_damaged_file(self):
        """Damage the section headers, which aren't in memory, so the file still looks like the same one"""
        path = shutil.copy(TARGET, os.path.join(self.dir, "program"))
        with open(path, "rb") as file:
            original = file.read()
        start, = struct.unpack_from("<Q", original, 0x28)
        process = self.start(path)
        os.unlink(path)  # the running file can't be written
        for junk in (b"\xFF" * (len(original) - start), b"\x00" * (len(original) - start), b""):
            with open(path, "wb") as file:
                file.write(original[:start] + junk)
            for args in (["--show-sections"], ["--show-symbols", "e"], ["--symbol", "needle"]):
                result = subprocess.run([FATIGUE, "-p", str(process.pid), *args], capture_output=True, timeout=30)
                self.assertIn(result.returncode, (OK, NOT_FOUND, MEMORY), result)


    def test_patching_needs_confirmation(self):
        process = self.start(TARGET)
        find = ("-p", process.pid, "--section", "data", "--pattern", "DE AD BE EF 13 37 CA FE", "--patch", "90")
        self.assertEqual(self.json(*find, code=CANCELLED)["error"]["code"], "cancelled")
        self.fatigue(*find, code=CANCELLED)
        self.fatigue(*find, code=CANCELLED, input=b"n\n")
        self.assertEqual(self.memory(process, 0, 2), b"\xDE\xAD")
        self.fatigue(*find, input=b"y\n")
        self.assertEqual(self.memory(process, 0, 2), b"\x90\xAD")
        self.fatigue("-p", process.pid, "--section", "data", "--pattern", "90 AD BE EF 13 37 CA FE", "--patch", "91", "--yes")
        self.assertEqual(self.memory(process, 0, 2), b"\x91\xAD")


class Selecting(CliTest):
    """Making sure that a patch goes where it should: --match and --expect"""

    def test_ambiguous_patterns_are_not_patched(self):
        process = self.start_exe()
        before = self.memory(process, 0, 0x3000)
        output = self.json("-p", process.pid, "-m", "fake.exe", "--pattern", "11 11 11 11", "--patch", "90", code=AMBIGUOUS)
        self.assertGreater(output["matchCount"], 100)
        self.assertEqual(len(output["matches"]), 100)
        self.exe(process, "--pattern", "11 11 11 11", "--patch", "90", "--dry-run", code=AMBIGUOUS)
        self.assertEqual(self.memory(process, 0, 0x3000), before)

    def test_match(self):
        process = self.start_exe()
        self.assertIn("match 3 of", self.exe(process, "--pattern", "11 11", "--match", 3, "--patch", "90", "-v"))
        self.assertEqual(self.memory(process, 0x1000, 4), b"\x11\x11\x90\x11")
        self.exe(process, "--pattern", "A0 A1", "--match", 2, "--patch", "90", code=NOT_FOUND)

    def test_expect(self):
        process = self.start_exe()
        self.assertIn("A0 A1", self.exe(process, "--address", 256, "--expect", "A0 A2", "--patch", "90", code=MISMATCH))
        self.exe(process, "--address", 256, "--expect", "A0 A2", "--patch", "90", "--dry-run", code=MISMATCH)
        self.assertEqual(self.memory(process, 0x1100, 2), b"\xA0\xA1")
        self.exe(process, "--address", 256, "--expect", "A0 ?? A2", "--patch", "90")
        self.assertEqual(self.memory(process, 0x1100, 2), b"\x90\xA1")


class Json(CliTest):
    def test_read(self):
        process = self.start_exe()
        output = self.json("-p", process.pid, "-m", "fake.exe", "--pattern", "A0 A1", "--offset", 2, "--read", 3)
        self.assertEqual(output["action"], "read")
        self.assertEqual(output["process"]["pid"], process.pid)
        self.assertEqual(output["region"]["name"], ".text")
        self.assertEqual(int(output["address"], 16), process.address + 0x1102)
        self.assertEqual((output["offset"], output["size"], output["bytes"]), ("0x102", 3, "A2A3A4"))

    def test_patch(self):
        process = self.start_exe()
        args = ("-p", process.pid, "-m", "fake.exe", "--address", 256, "--patch", "90 91")
        output = self.json(*args, "--dry-run")
        self.assertEqual((output["original"], output["patch"], output["dryRun"]), ("A0A1", "9091", True))
        self.assertNotIn("undoFile", output)
        output = self.json(*args)
        self.assertEqual(self.undo_files(), [output["undoFile"]])

    def test_search_and_maps(self):
        process = self.start_exe('odd "name\\ \u00e9/fake.exe')
        self.assertEqual(self.json("-p", process.pid, "-m", "fake.exe", "--pattern", "A0 A1")["matches"], ["0x100"])
        maps = self.json("-p", process.pid, "--show-maps", "fake.exe")["maps"]
        self.assertEqual([entry["perms"] for entry in maps], ["r--p", "r-xp", "rw-p"])
        self.assertTrue(maps[0]["name"].endswith('odd "name\\ \u00e9/fake.exe'))
        self.assertEqual(self.json("-p", process.pid)["action"], "find-process")

    def test_invalid_utf8(self):
        path = os.path.join(self.dir.encode(), b"bad\xff")
        process = self.start(shutil.copy(TARGET.encode(), path))
        self.assertTrue(self.json("-p", process.pid)["process"]["cmdline"].endswith("bad\ufffd"))

    def test_errors(self):
        self.assertEqual(self.json("--nope", code=USAGE)["error"]["code"], "usage")
        self.assertEqual(self.json("-p", 999999999, code=PROCESS_NOT_FOUND)["error"]["code"], "process_not_found")
        self.assertEqual(self.json("-p", self.start_exe().pid, "-m", "nope", "--address", 0, code=NOT_FOUND)["error"]["code"], "not_found")


class Undo(CliTest):
    def patch(self, process, *args):
        return self.json("-p", process.pid, "-m", "fake.exe", *args)["undoFile"]

    def test_undo(self):
        for flags in ([], ["-P"]):
            process = self.start_exe()
            before = self.memory(process, 0, 0x3000)
            first = self.patch(process, "--address", 0x103, "--patch", "90 91 92")
            second = self.patch(process, "--section", "data", "--address", 0, "--patch", "93")
            self.fatigue("--undo", first, "--dry-run", *flags)
            self.assertNotEqual(self.memory(process, 0x1103, 3), before[0x1103:0x1106])
            self.fatigue("--undo", first, *flags)
            self.assertEqual(self.json("--undo", second, *flags)["changes"][0]["patch"], "11")
            self.assertEqual(self.memory(process, 0, 0x3000), before)
            self.fatigue("--undo", first, *flags, code=MISMATCH)  # already undone

    def test_file_is_private(self):
        path = self.patch(self.start_exe(), "--address", 0, "--patch", "90")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_changed_bytes_are_left_alone(self):
        process = self.start_exe()
        path = self.patch(process, "--address", 256, "--patch", "90 91")
        self.exe(process, "--address", 257, "--patch", "77")
        self.fatigue("--undo", path, code=MISMATCH)
        self.assertEqual(self.memory(process, 0x1100, 2), b"\x90\x77")

    def test_other_process(self):
        process = self.start_exe()
        path = self.patch(process, "--address", 256, "--patch", "90")
        with open(path) as file:
            text = file.read()
        # The same PID, but started at another time or boot
        for key in ("start-time", "boot-id"):
            changed = os.path.join(self.dir, "changed")
            with open(changed, "w") as file:
                file.write("\n".join(f"{key} = 1" if line.startswith(key) else line for line in text.splitlines()))
            self.fatigue("--undo", changed, code=PROCESS_NOT_FOUND)
        self.assertEqual(self.memory(process, 0x1100, 1), b"\x90")
        process.kill()
        process.wait()
        self.fatigue("--undo", path, code=PROCESS_NOT_FOUND)

    def test_no_patch_without_undo_file(self):
        with open(self.state, "w"):
            pass  # a file where the folder should be
        process = self.start_exe()
        self.exe(process, "--address", 256, "--patch", "90", code=ERROR)
        self.assertEqual(self.memory(process, 0x1100, 1), b"\xA0")
        self.exe(process, "--address", 256, "--patch", "90", "--no-undo")
        self.assertEqual(self.memory(process, 0x1100, 1), b"\x90")

    def test_invalid_files(self):
        self.fatigue("--undo", os.path.join(self.dir, "missing"), code=ERROR)
        self.fatigue("--undo", self.dir, code=ERROR)
        self.assertIn("line 1", self.fatigue("--undo", TARGET, code=ERROR))


class Apply(CliTest):
    HEADER = "format = 1\nname = Test\n[process]\nstatus = target\nmap = fake.exe\n"
    FIRST = "[patch first]\npattern = A0 A1 A2\noffset = 1\nexpect = A1\npatch = 90 91\n"
    SECOND = "[patch]\nsection = .data\naddress = 0x10\npatch = 92\n"

    def file(self, *parts):
        path = os.path.join(self.dir, "test.mfpatch")
        with open(path, "w") as file:
            file.write("".join(parts))
        return path

    def assert_refused(self, process, code, *parts):
        before = self.memory(process, 0, 0x3000)
        output = self.json("--apply", self.file(*parts), "-p", process.pid, code=code)
        self.assertEqual(self.memory(process, 0, 0x3000), before)
        self.assertEqual(self.undo_files(), [])
        return output

    def test_apply_and_undo(self):
        for flags in ([], ["-P"]):
            process = self.start_exe()
            before = self.memory(process, 0, 0x3000)
            expected = bytearray(before)
            expected[0x1101:0x1103] = b"\x90\x91"
            expected[0x2010] = 0x92
            path = self.file(self.HEADER, self.FIRST, self.SECOND)
            self.fatigue("--apply", path, "-p", process.pid, "--dry-run", *flags)
            self.assertEqual(self.memory(process, 0, 0x3000), before)
            output = self.json("--apply", path, "-p", process.pid, *flags)
            self.assertEqual([patch["name"] for patch in output["patches"]], ["first", "2"])
            self.assertEqual(self.memory(process, 0, 0x3000), expected)
            self.fatigue("--undo", output["undoFile"], *flags)
            self.assertEqual(self.memory(process, 0, 0x3000), before)

    def test_process_from_file(self):
        name = "t" + uuid.uuid4().hex[:12]  # unique, so that another test run can't match
        exe = os.path.join(self.dir, "fake.exe")
        with open(exe, "wb") as file:
            file.write(fake_exe())
        process = self.start(shutil.copy(TARGET, os.path.join(self.dir, name)), exe)
        self.fatigue("--apply", self.file(self.HEADER.replace("target", name), self.FIRST))
        self.assertEqual(self.memory(process, 0x1101, 2), b"\x90\x91")

    def test_nothing_changes_if_one_patch_is_wrong(self):
        process = self.start_exe()
        for code, bad in (
            (MISMATCH, self.SECOND + "expect = 12\n"),
            (NOT_FOUND, self.SECOND.replace(".data", ".nope")),
            (NOT_FOUND, "[patch]\npattern = 77 78\npatch = 00\n"),
            (AMBIGUOUS, "[patch]\npattern = 11 11\npatch = 00\n"),
            (MEMORY, self.SECOND.replace("0x10", "0x1000")),
            (ERROR, "[patch]\naddress = 0x102\npatch = 00\n"),  # overlaps the first
            (ERROR, "[patch]\naddress = 0x102\n"),
        ):
            with self.subTest(bad=bad):
                self.assert_refused(process, code, self.HEADER, self.FIRST, bad)
        output = self.assert_refused(process, MISMATCH, self.HEADER, self.FIRST, self.SECOND, "expect = 12\n")
        self.assertIn("Patch 2", output["error"]["message"])
        self.assertEqual(len(output["patches"]), 2)

    def test_failed_write_is_rolled_back(self):
        process = self.start_exe(UNWRITABLE_DATA="1")
        output = self.assert_refused(process, MEMORY, self.HEADER, self.FIRST, self.SECOND)
        self.assertIn("nothing was changed", output["error"]["message"])

    def test_adjacent_patches_are_allowed(self):
        process = self.start_exe()
        path = self.file(self.HEADER, "[patch]\naddress = 0x100\npatch = 90\n[patch]\naddress = 0x101\npatch = 91\n")
        self.fatigue("--apply", path, "-p", process.pid)
        self.assertEqual(self.memory(process, 0x1100, 3), b"\x90\x91\xA2")

    def test_undo_and_patch_files_are_not_mixed_up(self):
        process = self.start_exe()
        path = self.file(self.HEADER, self.FIRST)
        undo = self.json("--apply", path, "-p", process.pid)["undoFile"]
        self.fatigue("--undo", path, code=ERROR)
        self.fatigue("--apply", undo, code=ERROR)
        self.fatigue("--apply", path, "--patch", "90", code=USAGE)
        self.fatigue("--apply", path, "--undo", undo, code=USAGE)


class Sections(CliTest):
    def test_show_pe_sections(self):
        process = self.start_exe()
        sections = self.json("-p", process.pid, "-m", "fake.exe", "--show-sections")["sections"]
        self.assertEqual([section["name"] for section in sections], [".text", ".data"])
        self.assertEqual(int(sections[0]["start"], 16), process.address + 0x1000)
        self.json("-p", process.pid, "-m", "fake.exe", "--symbol", "main", code=NOT_FOUND)


class Values(CliTest):
    def test_write_and_read(self):
        process = self.start_exe()
        at = ("-p", process.pid, "-m", "fake.exe", "--section", "data", "--address", 0x20)
        for kind, value, data in (
            ("int8", -2, "FE"), ("uint16", 0xBEEF, "EFBE"), ("int32", -1337, "C7FAFFFF"), ("uint64", 2**64 - 1, "FF" * 8),
            ("float", 0.5, "0000003F"), ("double", -1e300, None), ("utf8", "h\u00e9", "68C3A9"), ("utf16", "\U0001F600", "3DD800DE"),
        ):
            with self.subTest(kind=kind):
                output = self.json(*at, "--patch", f"{kind}:{value}")
                if data:
                    self.assertEqual(output["patch"], data)
                count = {"utf8": ("--count", 3), "utf16": ("--count", 2)}.get(kind, ())
                self.assertEqual(self.json(*at, "--read-as", kind, *count)["values"], [value])
                self.json(*at, "--expect", f"{kind}:{value}", "--patch", "00", "--dry-run")
                self.json(*at, "--expect", "77", "--patch", f"{kind}:{value}", code=MISMATCH)

    def test_arrays_and_edges(self):
        process = self.start_exe()
        args = ("-p", process.pid, "-m", "fake.exe", "--address")
        self.assertEqual(self.json(*args, 0x100, "--read-as", "uint8", "--count", 3)["values"], [0xA0, 0xA1, 0xA2])
        self.json(*args, 0xFFE, "--read-as", "int32", code=MEMORY)
        # Text ends at the end of the section
        self.assertEqual(self.json(*args, 0xFFE, "--read-as", "utf8")["values"], ["\x11\x11"])
        self.assertIn("inf", str(self.json(*args, 0x100, "--patch", "float:inf")) + str(self.json(*args, 0x100, "--read-as", "float")["values"]))
        self.assertEqual(self.json(*args, 0, "--section", "loaded", "--read-as", "utf8", "--count", 2)["values"], ["MZ"])

    def test_pattern(self):
        process = self.start_exe()
        self.assertEqual(self.json("-p", process.pid, "-m", "fake.exe", "--pattern", "uint32:0xA3A2A1A0")["matches"], ["0x100"])

    def test_invalid(self):
        for args in (["--patch", "int8:128"], ["--patch", "uint8:-1"], ["--patch", "int32:"], ["--patch", "int32:1.5"], ["--patch", "int32:0x-1"],
                     ["--patch", "nope:1"], ["--patch", "utf8:"], ["--expect", "int32:x", "--patch", "00"], ["--read-as", "nope"],
                     ["--read-as", "int32", "--read", 1], ["--read-as", "int32", "--count", 0], ["--count", 1]):
            with self.subTest(args=args):
                self.json("-p", os.getpid(), "--address", 0, *args, code=USAGE)


class Follow(CliTest):
    def test_follow(self):
        for target in (TARGET, TARGET_NOPIE):
            process = self.start(target)
            args = ("-p", process.pid, "--symbol", "chain", "--follow")
            self.assertEqual(self.json(*args, "0x10,0x20", "--read-as", "int32")["values"], [0x5CA1AB1E])
            self.assertEqual(self.json(*args, "0x10,0x24", "--read-as", "float")["values"], [1234.5])
            self.assertEqual(self.json(*args, "0x10, 0x28", "--read-as", "utf16")["values"], ["Za\u017c\u00f3\u0142\u0107!"])
            self.assertEqual(self.json(*args, "0x18,-8", "--read", 1, code=MEMORY)["pointers"][0], self.json("-p", process.pid, "--symbol", "chain")["address"])
            output = self.json(*args, "0x10,0x20", "--expect", "int32:0x5CA1AB1E", "--patch", "int32:7", "--yes")
            self.assertEqual(len(output["pointers"]), 2)
            self.assertEqual(self.json("-p", process.pid, "--absolute", output["address"], "--read-as", "int32")["values"], [7])
            self.fatigue("--undo", output["undoFile"])
            self.assertEqual(self.json(*args, "0x10,0x20", "--read-as", "int32")["values"], [0x5CA1AB1E])

    def test_errors(self):
        process = self.start(TARGET)
        args = ("-p", process.pid, "--symbol", "chain", "--follow")
        self.assertIn("pointer 2", self.json(*args, "0,0", "--read", 1, code=MEMORY)["error"]["message"])
        self.assertIn("null", self.json(*args, "0,0", "--read", 1, code=MEMORY)["error"]["message"])
        for bad in ("", "x", "1,", ",1", "--1", "0x100000000"):
            self.json(f"--follow={bad}", "-p", process.pid, "--symbol", "chain", code=USAGE)
        self.json("-p", process.pid, "--follow", "0", code=USAGE)
        self.json("-p", process.pid, "--absolute", "0x10", "--read", 1, code=MEMORY)

    def test_patch_file(self):
        process = self.start(TARGET)
        path = os.path.join(self.dir, "chain.mfpatch")
        with open(path, "w") as file:
            file.write("format = 1\n[process]\nstatus = target\n[patch]\nsymbol = chain\nfollow = 0x10, 0x20\n"
                       "expect = int32:0x5CA1AB1E\npatch = int32:-5\n")
        self.fatigue("--apply", path, "-p", process.pid, "--yes")
        self.assertEqual(self.json("-p", process.pid, "--symbol", "chain", "--follow", "0x10,0x20", "--read-as", "int32")["values"], [-5])

    @unittest.skipUnless(platform.machine() == "x86_64", "needs MAP_32BIT")
    def test_32_bit_pointers(self):
        process = self.start_exe(magic=0x10B, LOW_MEMORY="1")
        low = int(self.json("-p", process.pid, "--scan", "uint32:0x5CA1AB1F")["matches"][0]["address"], 16)
        self.assertLess(low, 2**32)
        at = ("-p", process.pid, "-m", "fake.exe", "--section", "loaded", "--address", 0x2020)
        # The next 4 bytes are not zero, so this fails if 8 bytes are read
        self.json(*at, "--patch", f"uint32:{low - 4}")
        self.assertEqual(self.json(*at, "--follow", "4", "--read-as", "uint32")["values"], [0x5CA1AB1F])


class Scan(CliTest):
    def scan(self, process, *args, **options):
        return self.json("-p", process.pid, "--scan", *args, **options)

    def test_scan(self):
        process = self.start(TARGET)
        address = self.json("-p", process.pid, "--symbol", "chain", "--follow", "0x10,0x20")["address"]
        for query in ("int32:0x5CA1AB1E", "int32:0x5CA1AB1D..0x5CA1AB1F", "1E AB ?? 5C"):
            with self.subTest(query=query):
                output = self.scan(process, query)
                self.assertIn(address, [match["address"] for match in output["matches"]])
                self.assertEqual(output["matchCount"], len(output["matches"]))
        self.assertIn(hex(int(address, 16) + 4), [match["address"] for match in self.scan(process, "float:1234..1235")["matches"]])
        self.assertIn(hex(int(address, 16) + 8), [match["address"] for match in self.scan(process, "utf16:Za\u017c\u00f3\u0142\u0107")["matches"]])
        self.scan(process, "int64:0x7E57ED0123456789", code=NOT_FOUND)

    def test_module(self):
        process = self.start(TARGET)
        match, = [match for match in self.scan(process, "DE AD BE EF 13 37 CA FE")["matches"] if int(match["address"], 16) == process.address]
        self.assertEqual(match["module"], "target")
        self.assertEqual(self.json("-p", process.pid, "--section", "loaded", "--address", match["offset"], "--read", 2)["bytes"], "DEAD")

    def test_alignment(self):
        process = self.start(TARGET)
        value = "uint32:0x01FECA37"  # in the middle of needle, not aligned
        self.scan(process, value, code=NOT_FOUND)
        self.assertIn(hex(process.address + 5), [match["address"] for match in self.scan(process, value, "--align", 1)["matches"]])

    def test_limit(self):
        process = self.start(TARGET)
        some, more = (self.scan(process, "uint8:0", "--limit", n) for n in (5, 50))
        self.assertGreater(some["matchCount"], 50)
        self.assertEqual((len(some["matches"]), len(more["matches"])), (5, 50))
        self.assertEqual(some["matches"], more["matches"][:5])
        self.assertLess(some["scannedBytes"], 1 << 30)  # not the 64 GB that is reserved

    def test_invalid(self):
        process = self.start(TARGET)
        for args in (["int32:5..1"], ["int32:1.."], ["int32:..1"], ["nope:1"], ["1"], ["?? 11"], [""], ["11", "--align", 3], ["11", "--limit", 0],
                     ["11", "--address", 0], ["11", "-m", "x"]):
            with self.subTest(args=args):
                self.scan(process, *args, code=USAGE)


class Narrow(CliTest):
    def setUp(self):
        super().setUp()
        # Without rseq, because the kernel stores the current CPU there, and that can change at any time
        self.process = self.start(TARGET, GLIBC_TUNABLES="glibc.pthread.rseq=0")
        self.address = self.json("-p", self.process.pid, "--symbol", "chain", "--follow", "0x10,0x20")["address"]
        self.file = os.path.join(self.dir, "results")

    def scan(self, *args, **options):
        return self.json("-p", self.process.pid, "--results", self.file, "--scan", *args, **options)

    def next(self, *args, **options):
        return self.json("--results", self.file, "--next", *args, **options)

    def write(self, value, at=0):
        self.json("-p", self.process.pid, "--absolute", hex(int(self.address, 16) + at), "--patch", value, "--no-undo", "--yes")

    def addresses(self, output):
        return [match["address"] for match in output["matches"]]

    def test_known_number(self):
        self.assertIn(self.address, self.addresses(self.scan("int32:0x5CA1AB1E")))
        self.write("int32:2462")
        output = self.next("2462")
        self.assertEqual((output["step"], output["matchCount"], output["matches"][0]["value"]), (2, 1, "2462"))
        # A number that was read too early doesn't lose anything
        output = self.next("2439", code=NOT_FOUND)
        self.assertEqual((output["step"], output["matchCount"]), (2, 0))
        self.assertEqual(self.addresses(self.next("int32:2400..2500")), [self.address])
        self.write("int32:-5")
        self.assertEqual(self.addresses(self.next("-5")), [self.address])

    def test_unknown_number(self):
        first = self.scan("int32")
        self.assertGreater(first["matchCount"], 10000)
        self.write("int32:0x5CA1AB1F")
        self.assertIn(self.address, self.addresses(self.next("increased", "--limit", 1000000)))
        self.assertIn(self.address, self.addresses(self.next("unchanged", "--limit", 1000000)))
        self.write("int32:3")
        self.assertEqual(self.addresses(self.next("decreased", "--limit", 1000000)), [self.address])
        self.next("changed", code=NOT_FOUND)
        self.write("int32:4")
        self.assertEqual(self.next("changed")["matches"][0]["value"], "4")

    def test_back(self):
        first = self.scan("int32:0x5CA1AB1E")
        size = os.path.getsize(self.file)
        self.write("int32:1")
        self.next("changed")
        output = self.json("--results", self.file, "--back")
        self.assertEqual((output["step"], output["matches"]), (1, first["matches"]))
        self.assertEqual(os.path.getsize(self.file), size)
        self.json("--results", self.file, "--back", code=1)
        self.assertEqual(self.addresses(self.next("1")), [self.address])

    def test_text(self):
        address = hex(int(self.address, 16) + 8)
        self.assertIn(address, self.addresses(self.scan("utf16:Za\u017c\u00f3")))
        self.write("utf16:Hi", at=8)
        self.assertEqual(self.addresses(self.next("changed")), [address])
        self.assertEqual(self.addresses(self.next("48 00 69 ?? 7C 01 F3 00")), [address])
        self.next("increased", code=USAGE)
        self.next("11", code=USAGE)

    def test_group(self):
        speed = hex(int(self.address, 16) + 4)
        self.write("int32:1001")
        self.write("int32:1002", at=4)
        args = ("int32:1002,1001", "--within", 4)
        self.assertEqual(self.addresses(self.json("-p", self.process.pid, "--scan", *args)), [self.address, speed])
        self.json("-p", self.process.pid, "--scan", "int32:1002,1001,1001", "--within", 4, code=NOT_FOUND)
        self.json("-p", self.process.pid, "--scan", "int32:1002,1001", "--within", 3, code=NOT_FOUND)
        self.assertEqual(self.addresses(self.scan(*args)), [self.address, speed])
        self.write("int32:2001")
        self.write("int32:2002", at=4)
        self.assertEqual(self.addresses(self.next("2001,2002", "--within", "0x10")), [self.address, speed])
        self.assertEqual(self.addresses(self.next("2002")), [speed])

    def test_files(self):
        self.scan("int32:0x5CA1AB1E")
        self.assertEqual(os.stat(self.file).st_mode & 0o777, 0o600)
        with open(self.file, "rb") as file:
            data = file.read()
        self.scan("int32:0x5CA1AB1E", code=1)  # it exists
        with open(self.file, "rb") as file:
            self.assertEqual(file.read(), data)
        for bad in (b"", b"hello", data[:100], data[:-1], b"X" + data[1:]):
            with open(self.file, "wb") as file:
                file.write(bad)
            self.next("changed", code=1)
        with open(self.file, "wb") as file:
            file.write(data)
        self.process.kill()
        self.process.wait()
        self.next("changed", code=PROCESS_NOT_FOUND)
        os.remove(self.file)

    def test_nothing_found(self):
        self.scan("int64:0x7E57ED0123456789", code=NOT_FOUND)
        self.assertFalse(os.path.exists(self.file))

    def test_invalid(self):
        self.scan("int32:0x5CA1AB1E")
        for condition in ("float:1", "int64:1", "bigger", "int32", "1..", "5..1", ""):
            with self.subTest(condition=condition):
                self.next(condition, code=USAGE)
        self.next("1", "-p", self.process.pid, code=USAGE)
        self.next("1", "--back", code=USAGE)
        self.next("1,2", "--within", 0, code=USAGE)
        self.next("1", "--within", 4, code=USAGE)
        self.json("--next", "1", code=USAGE)
        self.json("-p", self.process.pid, "--scan", "int32", code=USAGE)
        self.json("-p", self.process.pid, "--results", self.file, code=USAGE)


class Pointers(CliTest):
    def setUp(self):
        super().setUp()
        self.file = os.path.join(self.dir, "pointers")

    def find(self, process, *args, **options):
        address = self.json("-p", process.pid, "--symbol", "chain", "--follow", "0x10,0x20")["address"]
        return address, self.json("-p", process.pid, "--find-pointers", "--absolute", address, "--limit", 100000, *args, **options)

    def lines(self, path):
        with open(path) as file:
            return file.read().splitlines()[1:]

    def test_restart(self):
        for target in (TARGET, TARGET_NOPIE):
            with self.subTest(target=target):
                process = self.start(target)
                start = int(self.json("-p", process.pid, "--symbol", "chain")["address"], 16)
                base = int(self.json("-p", process.pid, "--section", "loaded", "--address", 0)["address"], 16)
                address, found = self.find(process, "--results", self.file)
                chain = {"module": os.path.basename(target), "offset": hex(start - base), "follow": [16, 32], "address": address}
                self.assertIn(chain, found["chains"])
                self.assertEqual(len(self.lines(self.file)), found["chainCount"])
                self.assertEqual(os.stat(self.file).st_mode & 0o777, 0o600)

                # Every address is different now
                process = self.start(target)
                by_value = self.json("-p", process.pid, "--check-pointers", self.file, "--expect", "int32:0x5CA1AB1E", "--results", self.file + "2")
                text = f"{chain['module']}+{chain['offset']} 0x10,0x20"
                self.assertIn(text, self.lines(self.file + "2"))
                self.assertEqual(by_value["checkedCount"], found["chainCount"])
                address = next(one["address"] for one in by_value["chains"] if one["offset"] == chain["offset"] and one["follow"] == [16, 32])
                by_address = self.json("-p", process.pid, "--check-pointers", self.file + "2", "--absolute", address)
                self.assertIn({**chain, "address": address}, by_address["chains"])
                self.json("-p", process.pid, "--check-pointers", self.file, "--expect", "int32:0x5CA1AB00..0x5CA1ABFF")
                self.json("-p", process.pid, "--check-pointers", self.file, "--expect", "int32:12345", "--results", self.file + "3", code=NOT_FOUND)
                self.assertFalse(os.path.exists(self.file + "3"))

                args = ("-p", process.pid, "--map", chain["module"], "--section", "loaded", "--address", chain["offset"], "--follow", "0x10,0x20")
                self.assertEqual(self.json(*args, "--read-as", "int32")["values"], [0x5CA1AB1E])
                os.remove(self.file)
                os.remove(self.file + "2")

    def test_printed_command_works(self):
        process = self.start(TARGET)
        address, _ = self.find(process)
        output = self.fatigue("-p", process.pid, "--find-pointers", "--absolute", address)
        command = output.split("To use the first one: fatigue ")[1].splitlines()[0]
        args = shlex.split(command)[2:]  # without the name, other tests have processes with the same one
        self.assertEqual(self.json("-p", process.pid, *args, "--read-as", "int32")["values"], [0x5CA1AB1E])

    def test_options(self):
        process = self.start(TARGET)
        _, found = self.find(process, "--depth", 2, "--max-offset", 32)
        self.assertTrue(all(len(one["follow"]) <= 2 and max(one["follow"]) <= 32 for one in found["chains"]))
        self.assertIn([16, 32], [one["follow"] for one in found["chains"]])
        address, _ = self.find(process, "--depth", 1, "--max-offset", 0, code=NOT_FOUND)
        self.json("-p", process.pid, "--find-pointers", code=USAGE)
        self.json("-p", process.pid, "--find-pointers", "--absolute", address, "--expect", "00", code=USAGE)
        self.json("-p", process.pid, "--find-pointers", "--absolute", address, "--depth", 11, code=USAGE)
        self.json("-p", process.pid, "--find-pointers", "--absolute", address, "--max-offset", -1, code=USAGE)
        self.json("-p", process.pid, "--find-pointers", "--absolute", address, "--read", 1, code=USAGE)
        self.json("-p", process.pid, "--absolute", address, "--depth", 2, code=USAGE)
        self.json("-p", process.pid, "--find-pointers", "--absolute", "0x10", code=MEMORY)
        static = self.json("-p", process.pid, "--symbol", "chain")["address"]
        self.assertIn("--address", self.json("-p", process.pid, "--find-pointers", "--absolute", static, code=ERROR)["error"]["message"])

    def test_files(self):
        process = self.start(TARGET)
        self.find(process, "--results", self.file)
        before = self.lines(self.file)
        self.find(process, "--results", self.file, code=ERROR)  # it exists
        self.assertEqual(self.lines(self.file), before)
        check = ("-p", process.pid, "--check-pointers", self.file)
        self.json(*check, code=USAGE)
        self.json(*check, "--expect", "int32", code=USAGE)
        self.json(*check, "--expect", "nope", code=USAGE)
        self.json(*check, "--expect", "00", "--patch", "00", code=USAGE)
        header = "# fatigue pointers 1, pointer size 8\n"
        for bad in ("", "hello", header + "x", header + "a+0x1", header + "a+1 0x1", header + "a+0x1z 1", header + "a+0x1 1,",
                    header + "+0x1 1", header.replace("8", "4") + "a+0x1 1"):
            with self.subTest(bad=bad):
                with open(self.file, "w") as file:
                    file.write(bad)
                self.json(*check, "--expect", "00", code=ERROR)
        with open(self.file, "w") as file:
            file.write(header + "missing.dll+0x10 0x0\ntarget+0xffffffffffffffff 0x0\n")
        self.json(*check, "--expect", "00", code=NOT_FOUND)
        self.json("-p", process.pid, "--check-pointers", self.file + "nope", "--expect", "00", code=ERROR)


@unittest.skipUnless(platform.machine() == "x86_64", "needs x86-64 code")
class Hooks(CliTest):
    ORIGINAL = "89 F8 05 44 33 22 11"
    RESULT = 0x11223345
    # imul eax, edi, 100; inc dword [rip + 5]; jmp past the variable; the variable
    CODE = "6B C7 64 FF 05 02 00 00 00 EB 04 00 00 00 00"

    def setUp(self):
        super().setUp()
        self.process = self.start(TARGET, HOOKED="1")
        self.at = ("-p", self.process.pid, "--symbol", "hooked")

    def call(self):
        self.process.send_signal(signal.SIGUSR1)
        self.assertEqual(self.process.stdout.readline(), "42\n")
        return int(self.process.stdout.readline())

    def bytes(self):
        return self.json(*self.at, "--read", 7)["bytes"]

    def test_hook_and_undo(self):
        original = self.bytes()
        for count in range(1, 4):
            self.assertEqual(self.call(), self.RESULT)
            output = self.json(*self.at, "--expect", self.ORIGINAL, "--hook", self.CODE, "--yes")
            self.assertEqual(output["action"], "hook")
            self.assertTrue(output["patch"].endswith("9090"))
            for _ in range(count):
                self.assertEqual(self.call(), 100)
            variable = int(output["hook"]["address"], 16) + 11
            self.assertEqual(self.json("-p", self.process.pid, "--absolute", hex(variable), "--read-as", "int32")["values"], [count])
            self.json(*self.at, "--expect", self.ORIGINAL, "--hook", self.CODE, "--yes", code=MISMATCH)  # twice
            self.fatigue("--undo", output["undoFile"])
            self.assertEqual(self.bytes(), original)
        self.assertEqual(self.call(), self.RESULT)

    def test_nothing_changes(self):
        before = self.fatigue("-p", self.process.pid, "--show-maps", "all", "--yes")
        hook = (*self.at, "--hook", self.CODE)
        dry = self.json(*hook, "--expect", self.ORIGINAL, "--dry-run")
        self.assertIn("address", dry["hook"])
        self.json(*hook, "--expect", self.ORIGINAL, code=CANCELLED)
        self.json(*hook, "--expect", "90 90 90 90 90", "--yes", code=MISMATCH)
        self.json(*hook, code=USAGE)
        self.json(*hook, "--expect", "89 F8 05 44", code=USAGE)
        self.json(*hook, "--expect", self.ORIGINAL, "--patch", "90", code=USAGE)
        self.json(*self.at, "--hook", "9?", "--expect", self.ORIGINAL, code=USAGE)
        self.assertEqual(self.fatigue("-p", self.process.pid, "--show-maps", "all", "--yes"), before)
        self.assertEqual(self.undo_files(), [])
        self.assertEqual(self.call(), self.RESULT)

    def test_no_undo_file_no_hook(self):
        before = self.fatigue("-p", self.process.pid, "--show-maps", "all", "--yes")
        os.mkdir(self.state)
        with open(os.path.join(self.state, "fatigue"), "w"):
            pass  # a file where the folder should be
        self.json(*self.at, "--expect", self.ORIGINAL, "--hook", self.CODE, "--yes", code=ERROR)
        self.assertEqual(self.fatigue("-p", self.process.pid, "--show-maps", "all", "--yes"), before)
        self.assertEqual(self.call(), self.RESULT)

    def test_patch_file(self):
        path = os.path.join(self.dir, "hook.mfpatch")
        first = self.json("-p", self.process.pid, "--symbol", "answer", "--read", 1)["bytes"]
        text = ("format = 1\n[process]\nstatus = target\n[patch one]\nsymbol = hooked\n"
                f"expect = {self.ORIGINAL.replace('44 33', '?? ??')}\nhook = {self.CODE}\n"
                "[patch two]\nsymbol = answer\noffset = 0\n"
                f"expect = {first}\npatch = {first}\n")
        with open(path, "w") as file:
            file.write(text)
        self.json("--apply", path, "-p", self.process.pid, "--dry-run")
        self.assertEqual(self.call(), self.RESULT)
        output = self.json("--apply", path, "-p", self.process.pid, "--yes")
        self.assertIn("hook", output["patches"][0])
        self.assertEqual(self.call(), 100)
        self.fatigue("--undo", output["undoFile"])
        self.assertEqual(self.call(), self.RESULT)
        for bad in (text.replace("hook = ", "patch = 90\nhook = "), text.replace("89 F8 05 ?? ?? 22 11", "89 F8"),
                    text.replace(f"hook = {self.CODE}\n", ""), text.replace("hook = 6B", "hook = ??")):
            with open(path, "w") as file:
                file.write(bad)
            self.json("--apply", path, "-p", self.process.pid, "--yes", code=ERROR)
        self.assertEqual(self.call(), self.RESULT)

    def test_32_bit(self):
        process = self.start_exe(magic=0x10B)
        self.json("-p", process.pid, "-m", "fake.exe", "--address", 0x100, "--expect", "A0 A1 A2 A3 A4", "--hook", "90", code=ERROR)


class Errors(CliTest):
    def test_missing_process(self):
        self.assertIn("does not exist", self.fatigue("-p", 999999999, "--address", 0, "--read", 1, code=PROCESS_NOT_FOUND))

    def test_bad_arguments(self):
        for args in (["--address", "12x"], ["--address", "-5"], ["--address", ""], ["--pattern", "AA", "--offset", "x"],
                     ["--address", 0, "--read", 0], ["--read", 1], ["--address", 0, "--expect", "90"],
                     ["--address", 0, "--match", 1], ["--pattern", "AA", "--match", 0], ["--pattern", "?? AA"],
                     ["--address", 0, "--symbol", "x"], ["--symbol", "x", "--section", "data"], ["--show-sections", "--address", 0],
                     ["--show-symbols", ""], ["--undo", "x"], ["--json", "-i"], ["--nope"]):
            with self.subTest(args=args):
                self.fatigue("-p", os.getpid(), *args, code=USAGE)

    def test_attach_explains_ptrace_scope(self):
        try:
            with open("/proc/sys/kernel/yama/ptrace_scope") as file:
                restricted = int(file.read()) > 0
        except FileNotFoundError:
            restricted = False
        if not restricted or os.geteuid() == 0:
            self.skipTest("ptrace is not restricted here")
        process = self.start(TARGET, RESTRICT_PTRACE="1")
        self.assertIn("ptrace_scope", self.fatigue("-p", process.pid, "--address", 0, "--read", 1, code=ATTACH_FAILED))


if __name__ == "__main__":
    unittest.main()
