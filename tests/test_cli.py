"""Run the fatigue executable against dummy processes and check what it says and does."""

import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import uuid

FATIGUE = os.environ["FATIGUE"]
TARGET = os.environ["TARGET"]
TARGET_NOPIE = os.environ["TARGET_NOPIE"]


def fake_exe():
    """A minimal PE file with .text at 0x1000 and .data at 0x2000"""
    data = bytearray(0x3000)
    data[0:2] = b"MZ"
    struct.pack_into("<i", data, 0x3C, 0x80)
    struct.pack_into("<IHHIIIHH", data, 0x80, 0x4550, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", data, 0x98, 0x20B)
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

    def start(self, *command, **env):
        process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env={**os.environ, **env})
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        process.address = int(process.stdout.readline(), 16)
        return process

    def start_exe(self, path="fake.exe"):
        path = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(fake_exe())
        return self.start(TARGET, path)

    def fatigue(self, *args, code=0, **options):
        result = subprocess.run(
            [FATIGUE, "-D", "0", *map(str, args)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30, **options)
        output = result.stdout.decode(errors="replace")
        self.assertEqual(result.returncode, code, output)
        return output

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
        self.assertIn("past end", self.exe(self.start_exe(), "--address", 4090, "--read", 64, code=1))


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
        self.exe(process, "--address", 256, "--patch", "9", code=1)
        self.exe(process, "--address", 256, "--patch", "9?", code=1)
        self.exe(process, "--address", 0xFFF, "--patch", "90 90", code=1)
        self.assertEqual(self.memory(process, 0, 0x3000), before)


class Patterns(CliTest):
    def test_patterns(self):
        process = self.start_exe()
        self.assertIn("0x201:", self.exe(process, "--pattern", "C1 ?? C3"))
        self.assertIn("0x100:", self.exe(process, "--pattern", "A0 ?? A2"))
        self.assertIn("not found", self.exe(process, "--pattern", "11 11 22", code=1))
        self.assertIn("valid hex", self.exe(process, "--pattern", "C1 ?", code=1))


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
        name = "a_name_longer_than_15_characters"
        process = self.start(shutil.copy(TARGET, os.path.join(self.dir, name)))
        for find in (["-p", process.pid], ["-s", name], ["-c", self.dir]):
            with self.subTest(find=find[0]):
                self.assertIn("7F 45 4C 46", self.fatigue(*find, "--address", 0, "--read", 4))

    def test_show_maps_ignores_case(self):
        self.assertIn("ELDEN RING/fake.exe", self.fatigue("-p", self.start_exe("ELDEN RING/fake.exe").pid, "--show-maps", "elden RING"))

    def test_cmdline_does_not_match_itself(self):
        name = f"no_such_process_{uuid.uuid4().hex}"  # unique, so that another test run can't match either
        self.assertIn("Failed to find process", self.fatigue("-T", 0, "-c", name, code=1))
        # ...or whatever launched it
        result = subprocess.run(
            ["sh", "-c", f'"$0" -T 0 -c {name}; exit $?', FATIGUE], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stdout)


class Elf(CliTest):
    def test_pattern(self):
        for target in (TARGET, TARGET_NOPIE):
            with self.subTest(target=target):
                process = self.start(target)
                output = self.fatigue("-p", process.pid, "--pattern", "DE AD BE EF 13 37 CA FE")
                start = int(output.split("Loaded Regions 0x")[1].split("-")[0], 16)
                self.assertIn(f"{process.address - start:#x}:", output)


class Errors(CliTest):
    def test_missing_process(self):
        self.assertIn("does not exist", self.fatigue("-p", 999999999, "--address", 0, "--read", 1, code=1))

    def test_bad_numbers(self):
        for args in (["--address", "12x"], ["--address", "-5"], ["--address", ""], ["--pattern", "AA", "--offset", "x"],
                     ["--address", 0, "--read", 0]):
            with self.subTest(args=args):
                self.fatigue("-p", os.getpid(), *args, code=1)

    def test_attach_explains_ptrace_scope(self):
        try:
            with open("/proc/sys/kernel/yama/ptrace_scope") as file:
                restricted = int(file.read()) > 0
        except FileNotFoundError:
            restricted = False
        if not restricted or os.geteuid() == 0:
            self.skipTest("ptrace is not restricted here")
        process = self.start(TARGET, RESTRICT_PTRACE="1")
        self.assertIn("ptrace_scope", self.fatigue("-p", process.pid, "--address", 0, "--read", 1, code=1))


if __name__ == "__main__":
    unittest.main()
