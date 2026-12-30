import hashlib
import os
import struct
from pathlib import Path

from Crypto.Cipher import AES

from ssa_patcher.files import align

SECTOR_SIZE = 0x8000
BLOCK_SIZE = 0x10000  # Block of a hashed content: 0x400 bytes of hashes, then the data
HASHES_SIZE = 0x400
DATA_SIZE = BLOCK_SIZE - HASHES_SIZE
MAX_CONTENT_SIZE = 2 << 30  # A file can't be over 4 GB on FAT32

# Content types, both are encrypted
RAW = 0x2001
HASHED = 0x2003

def encrypt(key, iv, data):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(data)

class FolderOutput:
    def __init__(self, folder):
        self.folder = Path(folder)

    def add(self, name, chunks, size):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            for chunk in chunks:
                f.write(chunk)

    def finish(self):
        pass

    def close(self):
        pass

class RawContent:
    type = RAW

    def __init__(self, folder, index, key):
        self.index = index
        self.path = folder / f"{index:08x}.app"
        self.key = key
        self.data = bytearray()

    def write(self, data):
        self.data += data

    def finish(self):
        self.data += bytes(align(len(self.data), SECTOR_SIZE) - len(self.data))
        self.hash = hashlib.sha1(self.data).digest()
        self.size = len(self.data)
        iv = struct.pack(">H14x", self.index)
        self.path.write_bytes(encrypt(self.key, iv, bytes(self.data)))

class HashedContent:
    type = HASHED

    def __init__(self, folder, index, key):
        self.index = index
        self.path = folder / f"{index:08x}.app"
        self.key = key
        self.file = open(self.path, "wb+")
        self.waiting = bytearray()
        self.hashes = []

    def write(self, data):
        self.waiting += data
        full_size = len(self.waiting) // DATA_SIZE * DATA_SIZE
        for i in range(0, full_size, DATA_SIZE):
            self.write_block(bytes(self.waiting[i:i + DATA_SIZE]))
        del self.waiting[:full_size]

    def write_block(self, data):
        block_hash = hashlib.sha1(data).digest()
        self.hashes.append(block_hash)
        self.file.write(bytes(HASHES_SIZE))  # Written in finish()
        self.file.write(encrypt(self.key, block_hash[:16], data))

    def finish(self):
        if self.waiting or not self.hashes:
            self.write_block(bytes(self.waiting).ljust(DATA_SIZE, b"\0"))

        # H0 has the hash of each block, H1 the hashes of 16 H0, H2 the hashes of 16 H1.
        # H3 is the same for H2, and has its own file.
        levels = []
        hashes = self.hashes
        for level in range(3):
            groups = []
            for i in range(0, len(hashes), 16):
                groups.append(b"".join(hashes[i:i + 16]).ljust(320, b"\0"))
            levels.append(groups)
            hashes = [hashlib.sha1(group).digest() for group in groups]

        for i in range(len(self.hashes)):
            block_hashes = levels[0][i // 16] + levels[1][i // 256] + levels[2][i // 4096]
            self.file.seek(i * BLOCK_SIZE)
            self.file.write(encrypt(self.key, bytes(16), block_hashes.ljust(HASHES_SIZE, b"\0")))
        self.file.close()

        h3 = b"".join(hashes)
        self.path.with_suffix(".h3").write_bytes(h3)
        self.hash = hashlib.sha1(h3).digest()
        self.size = len(self.hashes) * BLOCK_SIZE

class PackageOutput:
    """WUP package. The signatures are empty, so the console needs a custom firmware."""

    def __init__(self, folder, common_key, title_id, group_id, title_version=0, app_type=0x80000000, os_version=0x000500101000400A):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.common_key = common_key
        self.title_id = title_id
        self.group_id = group_id
        self.title_version = title_version
        self.app_type = app_type
        self.os_version = os_version
        self.key = os.urandom(16)

        # The first content is the file table (FST)
        self.contents = [RawContent(self.folder, 0, self.key)]
        self.owners = [(0, 0, 0)]
        self.current = {}
        self.files = {}

    def get_content(self, name, size):
        folder = name.split("/")[0]
        # An owner is a title ID, a group ID, and 2 if the content is hashed
        if folder == "content":
            kind = "content"
            content_type = HashedContent
            owner = (self.title_id, self.group_id, 2)
            flags = 0x0400
        elif folder == "meta":
            kind = "meta"
            content_type = HashedContent
            owner = (0, 0x0400, 2)
            flags = 0x0040
        elif name.endswith(".xml"):
            kind = "xml"
            content_type = RawContent
            owner = (0, 0, 1)
            flags = 0
        else:
            kind = name
            content_type = HashedContent
            owner = (0, 0, 2)
            flags = 0

        content, offset = self.current.get(kind, (None, 0))
        if content is None or (offset > 0 and offset + size > MAX_CONTENT_SIZE):
            content = content_type(self.folder, len(self.contents), self.key)
            offset = 0
            self.contents.append(content)
            self.owners.append(owner)
            self.current[kind] = (content, offset)
        return kind, content, offset, flags

    def add(self, name, chunks, size):
        kind, content, offset, flags = self.get_content(name, size)
        self.files[name] = (content.index, offset, size, flags)
        for chunk in chunks:
            content.write(chunk)
        end = align(offset + size, 0x20)
        content.write(bytes(end - offset - size))
        self.current[kind] = (content, end)

    def finish(self):
        for content in self.contents[1:]:
            content.finish()
        self.contents[0].write(self.make_file_table())
        self.contents[0].finish()
        (self.folder / "title.tmd").write_bytes(self.make_tmd())
        (self.folder / "title.tik").write_bytes(self.make_ticket())
        (self.folder / "title.cert").write_bytes(self.make_certificates())

    def close(self):
        for content in self.contents[1:]:
            if content.type == HASHED:
                content.file.close()

    def make_file_table(self):
        tree = {}
        for name in self.files:
            parts = name.split("/")
            folder = tree
            for part in parts[:-1]:
                folder = folder.setdefault(part, {})
            folder[parts[-1]] = name

        entries = [None]
        names = bytearray(b"\0")

        def add_folder(folder, parent):
            for part in sorted(folder, key=str.lower):
                name_at = len(names)
                names.extend(part.encode() + b"\0")
                if isinstance(folder[part], str):
                    content, offset, size, flags = self.files[folder[part]]
                    entries.append(struct.pack(">IIIHH", name_at, offset // 0x20, size, flags, content))
                else:
                    index = len(entries)
                    entries.append(None)
                    add_folder(folder[part], index)
                    # A folder has the flags and the content of its first file
                    flags, content = struct.unpack(">HH", entries[index + 1][12:])
                    entries[index] = struct.pack(">IIIHH", (1 << 24) | name_at, parent, len(entries), flags, content)

        add_folder(tree, 0)
        entries[0] = struct.pack(">IIIHH", 1 << 24, 0, len(entries), 0, 0)

        table_size = 0x20 + 0x20 * len(self.contents) + 0x10 * len(entries) + len(names)
        table_sectors = align(table_size, SECTOR_SIZE) // SECTOR_SIZE
        output = struct.pack(">4sIIH18x", b"FST\0", 0x20, len(self.contents), 0x0100)

        # Offsets and sizes are in sectors. The console doesn't need them to read the .app files,
        # but the packages that work have them.
        offset = 0
        for i in range(len(self.contents)):
            title_id, group_id, mode = self.owners[i]
            if i == 0:
                sectors = table_sectors
            else:
                sectors = self.contents[i].size // SECTOR_SIZE
            data_sectors = sectors
            if mode == 2:
                data_sectors = max(sectors - (sectors // 64 + 1) * 2, 0)
            output += struct.pack(">IIQIB11x", offset, data_sectors, title_id, group_id, mode)

            if i > 0:
                offset += sectors
            elif sectors == 1:
                offset = 2
            else:
                offset = sectors + 2
        return output + b"".join(entries) + names

    def make_tmd(self):
        records = b""
        for content in self.contents:
            records += struct.pack(">IHHQ20s12x", content.index, content.index, content.type, content.size, content.hash)

        # 64 groups of contents, only the first one is used
        groups = struct.pack(">HH32s", 0, len(self.contents), hashlib.sha256(records).digest())
        groups = groups.ljust(64 * 0x24, b"\0")

        header = struct.pack(">I256x60x64sB3x", 0x00010004, b"Root-CA00000003-CP0000000b", 1)
        header += struct.pack(">QQIHI", self.os_version, self.title_id, 0x00000100, self.group_id, self.app_type)
        header = header.ljust(0x1DC, b"\0")
        header += struct.pack(">HHHH", self.title_version, len(self.contents), 0, 0)
        header += hashlib.sha256(groups).digest()
        return header + groups + records

    def make_ticket(self):
        ticket = bytearray(0x350)
        struct.pack_into(">I", ticket, 0, 0x00010004)
        ticket[0x140:0x15A] = b"Root-CA00000003-XS0000000c"
        ticket[0x1BC] = 1
        ticket[0x1BF:0x1CF] = encrypt(self.common_key, struct.pack(">Q8x", self.title_id), self.key)
        ticket_id = 0x0005000000000000 | int.from_bytes(os.urandom(6), "big")
        struct.pack_into(">Q", ticket, 0x1D0, ticket_id)
        struct.pack_into(">Q", ticket, 0x1DC, self.title_id)
        struct.pack_into(">H", ticket, 0x1E6, self.title_version)

        # Rights on the contents: a header, a section, and a record with 1024 bits set
        struct.pack_into(">HHIIHHI", ticket, 0x2A4, 1, 0x14, 0xAC, 0x14, 1, 0x14, 0)
        struct.pack_into(">IIIIHH", ticket, 0x2B8, 0x28, 1, 0x84, 0x84, 3, 0)
        ticket[0x2D0:0x350] = b"\xFF" * 0x80
        return bytes(ticket)

    def make_certificates(self):
        output = bytearray(0xA00)
        # Offset, signature type, offset of the body, issuer, name
        certificates = [
            (0x000, 0x00010003, 0x240, b"Root", b"CA00000003"),
            (0x400, 0x00010004, 0x140, b"Root-CA00000003", b"CP0000000b"),
            (0x700, 0x00010004, 0x140, b"Root-CA00000003", b"XS0000000c"),
        ]
        for offset, signature_type, body, issuer, name in certificates:
            struct.pack_into(">I", output, offset, signature_type)
            struct.pack_into(">64sI64s", output, offset + body, issuer, 1, name)
        return bytes(output)
