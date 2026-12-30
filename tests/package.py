import hashlib
import struct
import sys
from pathlib import Path

from Crypto.Cipher import AES

# Compare a package with a folder: python tests/package.py <package> <folder> <key>

def decrypt(key, iv, data):
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

def sha1(data):
    return hashlib.sha1(data).digest()

def get_hash(hashes, index):
    return hashes[20 * index:20 * index + 20]

class Package:
    """Read a WUP package and check all its hashes."""

    def __init__(self, folder, common_key):
        self.folder = Path(folder)
        tmd = (self.folder / "title.tmd").read_bytes()
        ticket = (self.folder / "title.tik").read_bytes()
        title_id = tmd[0x18C:0x194]
        assert len(ticket) == 0x350
        assert ticket[0x1DC:0x1E4] == title_id
        self.key = decrypt(common_key, title_id + bytes(8), ticket[0x1BF:0x1CF])

        count = struct.unpack_from(">H", tmd, 0x1DE)[0]
        assert len(tmd) == 0xB04 + 0x30 * count
        assert hashlib.sha256(tmd[0x204:0xB04]).digest() == tmd[0x1E4:0x204]
        assert struct.unpack_from(">HH", tmd, 0x204) == (0, count)
        assert hashlib.sha256(tmd[0xB04:]).digest() == tmd[0x208:0x228]

        self.contents = list(struct.iter_unpack(">IHHQ20s12x", tmd[0xB04:]))
        for number, index, kind, size, content_hash in self.contents:
            path = self.folder / f"{number:08x}.app"
            assert number == index
            assert path.stat().st_size == size
            if kind == 0x2001:
                assert sha1(self.read_raw(index)) == content_hash
            else:
                assert kind == 0x2003
                assert size % 0x10000 == 0
                self.check_hashes(path, content_hash)
        self.read_file_table(self.read_raw(0))

    def read_raw(self, index):
        data = (self.folder / f"{index:08x}.app").read_bytes()
        return decrypt(self.key, struct.pack(">H14x", index), data)

    def read_block(self, file, index):
        file.seek(index * 0x10000)
        data = file.read(0x10000)
        hashes = decrypt(self.key, bytes(16), data[:0x400])
        block_hash = get_hash(hashes, index % 16)
        return hashes, block_hash, decrypt(self.key, block_hash[:16], data[0x400:])

    def check_hashes(self, path, content_hash):
        h3 = path.with_suffix(".h3").read_bytes()
        assert sha1(h3) == content_hash
        count = path.stat().st_size // 0x10000
        assert len(h3) == 20 * ((count + 4095) // 4096)
        with open(path, "rb") as f:
            for i in range(count):
                hashes, block_hash, data = self.read_block(f, i)
                h0 = hashes[:320]
                h1 = hashes[320:640]
                h2 = hashes[640:960]
                assert sha1(data) == block_hash
                assert sha1(h0) == get_hash(h1, i // 16 % 16)
                assert sha1(h1) == get_hash(h2, i // 256 % 16)
                assert sha1(h2) == get_hash(h3, i // 4096)
                assert hashes[960:] == bytes(64)

    def read_file_table(self, table):
        magic, unit, contents = struct.unpack_from(">4sII", table)
        assert magic == b"FST\0"
        assert unit == 0x20
        assert contents == len(self.contents)
        start = 0x20 + 0x20 * contents
        count = struct.unpack_from(">I", table, start + 8)[0]
        names_at = start + 0x10 * count

        self.files = {}
        folders = [(count, "", 0)]
        for i in range(1, count):
            while folders[-1][0] <= i:
                folders.pop()
            end, parent_path, parent = folders[-1]
            kind, first, second, flags, content = struct.unpack_from(">IIIHH", table, start + 0x10 * i)
            name_at = names_at + (kind & 0xFFFFFF)
            path = parent_path + table[name_at:table.index(0, name_at)].decode()
            assert content < contents
            if kind >> 24:
                assert first == parent
                assert i < second <= end
                folders.append((second, path + "/", i))
            else:
                self.files[path] = (content, first * unit, second)

    def read(self, name):
        content, offset, size = self.files[name]
        if self.contents[content][2] == 0x2001:
            return self.read_raw(content)[offset:offset + size]

        first = offset // 0xFC00
        last = (offset + size + 0xFBFF) // 0xFC00
        with open(self.folder / f"{content:08x}.app", "rb") as f:
            blocks = [self.read_block(f, i)[2] for i in range(first, last)]
        data = b"".join(blocks)
        start = offset % 0xFC00
        return data[start:start + size]

def main():
    package = Package(sys.argv[1], bytes.fromhex(sys.argv[3]))
    folder = Path(sys.argv[2])

    names = set()
    for path in folder.rglob("*"):
        if path.is_file():
            names.add(path.relative_to(folder).as_posix())
    assert names == set(package.files), names ^ set(package.files)
    for name in sorted(names):
        assert package.read(name) == (folder / name).read_bytes(), name
    print(f"{len(package.contents)} contents, every hash right; {len(names)} files, the same as in the folder")

if __name__ == "__main__":
    main()
