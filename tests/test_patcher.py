import hashlib
import os
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))

from package import Package
from ssa_patcher import patch, pictures, program
from ssa_patcher.files import Problem, Wua
from ssa_patcher.output import HASHED, RAW, PackageOutput, WuaOutput

KEY = bytes(range(16))
FILES = {
    "code/app.xml": b"<app/>",
    "code/game.rpx": os.urandom(70001),
    "content/a/b/deep.bin": os.urandom(31),
    "content/a/empty.bin": b"",
    "content/big.bin": os.urandom(0xFC00 * 17 + 5),
    "content/zeros.bin": bytes(0x10000 * 20),
    "content/a.bin": os.urandom(0xFC00),
    "content/B.bin": b"b",
    "content/last.bin": b"x",
    "content/" + "long" * 40: b"a long name",
    "meta/meta.xml": b"<menu/>",
}

def add_files(output):
    for name, data in FILES.items():
        chunks = [data[i:i + 5000] for i in range(0, len(data), 5000)]
        output.add(name, chunks, len(data))
    output.finish()

class TestPatcher(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_package(self):
        add_files(PackageOutput(self.folder / "package", KEY, 0x0005000010ABCDEF, 0x1234))

        package = Package(self.folder / "package", KEY)
        self.assertEqual(set(package.files), set(FILES))
        for name in FILES:
            self.assertEqual(package.read(name), FILES[name])

        # The table of files, the 2 files of code, content, meta
        self.assertEqual([content[2] for content in package.contents], [RAW, RAW, RAW, HASHED, HASHED])

    def test_wua(self):
        path = self.folder / "game.wua"
        add_files(WuaOutput(path, 0x0005000010ABCDEF, 16))

        wua = Wua(path)
        self.addCleanup(wua.file.file.close)
        self.assertEqual(set(wua.names), {f"0005000010abcdef_v16/{name}" for name in FILES})
        for name in FILES:
            self.assertEqual(wua.read(f"0005000010abcdef_v16/{name}"), FILES[name])

        data = path.read_bytes()
        empty_hash = data[:-48] + bytes(32) + data[-16:]
        self.assertEqual(hashlib.sha256(empty_hash).digest(), data[-48:-16])

    def test_program(self):
        # A small program with 4 sections: an empty one, the code, another one, the CRCs
        code = struct.pack(">64I", *range(64))
        packed = struct.pack(">I", len(code)) + zlib.compress(code)
        after = b"the next section"
        table = 0x40
        code_at = table + 4 * 40 + 0x20
        after_at = code_at + (len(packed) + 63) // 64 * 64
        crc_at = after_at + 64
        sections = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (0, 1, 0x08000006, 0x02000000, code_at, len(packed), 0, 0, 32, 0),
            (0, 3, 0, 0, after_at, len(after), 0, 0, 1, 0),
            (0, 0x80000003, 0, 0, crc_at, 16, 0, 0, 4, 4),
        ]
        old = bytearray(crc_at + 16)
        struct.pack_into(">I", old, 0x20, table)
        struct.pack_into(">H", old, 0x30, 4)
        for i in range(4):
            struct.pack_into(">10I", old, table + 40 * i, *sections[i])
        old[code_at:code_at + len(packed)] = packed
        old[after_at:after_at + len(after)] = after

        new = program.patch_word(bytes(old), 0x02000010, 0xDEADBEEF)

        sections = [struct.unpack_from(">10I", new, table + 40 * i) for i in range(4)]
        code_at = sections[1][4]
        code_size = sections[1][5]
        after_at = sections[2][4]
        crc_at = sections[3][4]
        new_code = zlib.decompress(new[code_at + 4:code_at + code_size])
        words = list(range(64))
        words[4] = 0xDEADBEEF
        self.assertEqual(list(struct.unpack(">64I", new_code)), words)
        self.assertEqual(new[after_at:after_at + len(after)], after)
        self.assertEqual(struct.unpack_from(">I", new, crc_at + 4)[0], zlib.crc32(new_code))

        with self.assertRaises(Problem):
            program.patch_region(new)

    def test_key(self):
        self.assertEqual(patch.read_key(" 00010203 04050607 08090A0B 0c0d0e0f\n"), KEY)

        otp = self.folder / "otp.bin"
        otp.write_bytes(bytes(0xE0) + KEY + bytes(0x400 - 0xF0))
        self.assertEqual(patch.read_key(f'"{otp}"'), KEY)

        otp.write_bytes(KEY)
        for wrong_key in ["", "0123", "x" * 32, str(otp), str(self.folder / "none.bin")]:
            with self.assertRaises(Problem):
                patch.read_key(wrong_key)

    def test_picture(self):
        for width, height in [(256, 128), (1024, 1024)]:
            size = width * height
            data = os.urandom(size)
            columns, order = pictures.get_block_order(width, height, size)
            blocks = [data[i:i + 16] for i in range(0, size, 16)]
            picture = pictures.write_blocks(blocks, order, size)
            self.assertEqual(pictures.read_blocks(picture, order), blocks)

    def test_region(self):
        meta = b'<menu><region type="hexBinary" length="4">00000001</region></menu>'
        self.assertIn(b">FFFFFFFF<", patch.remove_region(meta))
        with self.assertRaises(Problem):
            patch.remove_region(b"<menu/>")

if __name__ == "__main__":
    unittest.main()
