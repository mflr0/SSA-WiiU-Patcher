import bisect
import hashlib
import struct
import threading
from collections import OrderedDict
from pathlib import Path

import zstandard

class Problem(Exception):
    """Error shown to the user."""

def align(value, size):
    return (value + size - 1) // size * size

def unzstd(data, size):
    # A ZstdDecompressor can't be shared between threads
    return zstandard.ZstdDecompressor().decompressobj().decompress(data)[:size]

class LockedFile:
    def __init__(self, path):
        self.file = open(path, "rb")
        self.size = Path(path).stat().st_size
        self.lock = threading.Lock()

    def read(self, offset, size):
        with self.lock:
            self.file.seek(offset)
            data = self.file.read(size)
        if len(data) != size:
            raise Problem(f"{self.file.name} is cut short. Copy it again.")
        return data

class BlockCache:
    def __init__(self, load, max_blocks):
        self.load = load
        self.max_blocks = max_blocks
        self.blocks = OrderedDict()
        self.lock = threading.Lock()

    def get(self, index):
        with self.lock:
            if index in self.blocks:
                self.blocks.move_to_end(index)
                return self.blocks[index]

        block = self.load(index)
        with self.lock:
            self.blocks[index] = block
            while len(self.blocks) > self.max_blocks:
                self.blocks.popitem(last=False)
        return block

class Folder:
    def __init__(self, root):
        self.root = Path(root)
        self.sizes = {}
        for path in self.root.rglob("*"):
            if path.is_file():
                self.sizes[path.relative_to(self.root).as_posix()] = path.stat().st_size
        self.names = sorted(self.sizes)

    def size(self, name):
        return self.sizes[name]

    def read(self, name, offset=0, size=None):
        if size is None:
            size = self.sizes[name] - offset
        with open(self.root / name, "rb") as f:
            f.seek(offset)
            return f.read(size)

class SubFolder:
    """One title inside a .wua."""

    def __init__(self, files, folder):
        self.files = files
        self.folder = folder
        self.names = []
        for name in files.names:
            if name.startswith(folder):
                self.names.append(name[len(folder):])

    def size(self, name):
        return self.files.size(self.folder + name)

    def read(self, name, offset=0, size=None):
        return self.files.read(self.folder + name, offset, size)

class StoredFiles:
    """Files stored one after the other in a big stream (.wua and .rvz)."""

    def size(self, name):
        return self.ranges[name][1]

    def read(self, name, offset=0, size=None):
        start, full_size = self.ranges[name]
        left = max(0, full_size - offset)
        if size is None:
            size = left
        return self.read_stream(start + offset, max(0, min(size, left)))

class Wua(StoredFiles):
    """Cemu's format (ZArchive), the games inside are already decrypted."""

    BLOCK_SIZE = 0x10000

    def __init__(self, path):
        self.file = LockedFile(path)
        self.ranges = {}

        not_whole = Problem(f"{Path(path).name} is not a whole .wua file.")
        if self.file.size < 144:
            raise not_whole
        footer = self.file.read(self.file.size - 144, 144)
        if struct.unpack(">QII", footer[128:]) != (self.file.size, 0x61BF3A01, 0x169F52D6):
            raise not_whole

        sections = list(struct.iter_unpack(">QQ", footer[:96]))
        data_start, data_size = sections[0]
        records = self.file.read(*sections[1])
        names = self.file.read(*sections[2])
        tree = self.file.read(*sections[3])

        # Records of 40 bytes: an offset (not needed), then the size - 1 of 16 blocks
        self.block_offsets = [data_start]
        for i in range(0, len(records), 40):
            for size in struct.unpack_from(">16H", records, i + 8):
                last = self.block_offsets[-1]
                if last < data_start + data_size:
                    self.block_offsets.append(last + size + 1)
        self.blocks = BlockCache(self.load_block, 64)

        self.read_tree(tree, names)
        self.names = sorted(self.ranges)

    def read_tree(self, tree, names):
        folders = {0: ""}
        for i in range(len(tree) // 16):  # A folder always comes before its files
            kind, first, count, high = struct.unpack_from(">IIII", tree, 16 * i)
            path = folders[i]
            if i > 0:
                offset = kind & 0x7FFFFFFF
                length = names[offset]
                if length & 0x80:
                    offset += 1
                    length = (length & 0x7F) | (names[offset] << 7)
                path += names[offset + 1:offset + 1 + length].decode()

            if kind >> 31:
                start = first | ((high & 0xFFFF) << 32)
                size = count | ((high >> 16) << 32)
                self.ranges[path] = (start, size)
            else:
                if i > 0:
                    path += "/"
                for child in range(first, first + count):
                    folders[child] = path

    def load_block(self, index):
        start, end = self.block_offsets[index:index + 2]
        data = self.file.read(start, end - start)
        if len(data) == self.BLOCK_SIZE:
            return data
        return unzstd(data, self.BLOCK_SIZE)

    def read_stream(self, offset, size):
        chunks = []
        while size > 0:
            inside = offset % self.BLOCK_SIZE
            chunk = self.blocks.get(offset // self.BLOCK_SIZE)[inside:inside + size]
            if not chunk:
                raise Problem("The file is damaged.")
            chunks.append(chunk)
            offset += len(chunk)
            size -= len(chunk)
        return b"".join(chunks)

class Rvz(StoredFiles):
    """Dolphin's format, only the game partition is read (it is already decrypted)."""

    def __init__(self, path):
        self.file = LockedFile(path)
        self.ranges = {}

        damaged = Problem(f"{Path(path).name} is damaged.")
        header = self.file.read(0, 0x48)
        if header[:4] != b"RVZ\x01":
            raise Problem(f"{Path(path).name} is not an .rvz file. Convert your disc to .rvz with Dolphin first.")
        disc = self.file.read(0x48, struct.unpack_from(">I", header, 12)[0])
        if hashlib.sha1(disc).digest() != header[0x10:0x24]:
            raise damaged

        disc_type, self.compression, level, self.chunk_size = struct.unpack_from(">IIiI", disc)
        if disc_type != 2:
            raise Problem("This is not a Wii disc.")
        if self.compression not in (0, 5):
            raise Problem("This .rvz is packed with bzip2 or LZMA. Convert it again with Dolphin, with Zstandard.")

        partition_count, partition_size, partitions_at = struct.unpack_from(">IIQ", disc, 0x90)
        partitions = self.file.read(partitions_at, partition_count * partition_size)

        raw_count, raw_at, raw_size, group_count, groups_at, groups_size = struct.unpack_from(">IQIIQI", disc, 0xB4)
        raw_table = self.read_table(raw_at, raw_size)
        self.raw_areas = list(struct.iter_unpack(">QQII", raw_table[:raw_count * 24]))
        group_table = self.read_table(groups_at, groups_size)
        self.groups = list(struct.iter_unpack(">III", group_table[:group_count * 12]))

        # A partition has two pieces: first sector, sector count, first group, group count
        game_offset = self.find_game()
        pieces = []
        for i in range(partition_count):
            piece1 = struct.unpack_from(">4I", partitions, i * partition_size + 16)
            piece2 = struct.unpack_from(">4I", partitions, i * partition_size + 32)
            if piece1[0] * 0x8000 == game_offset:
                pieces = [piece1, piece2]
        if not pieces:
            raise damaged

        # 0x7C00 bytes of data in each sector of 0x8000, the rest is hashes
        self.group_sectors = []
        self.group_offsets = []
        offset = 0
        max_sectors = self.chunk_size // 0x8000
        for first_sector, sector_count, first_group, group_count in pieces:
            for i in range(group_count):
                sectors = min(max_sectors, sector_count - i * max_sectors)
                self.group_sectors.append((first_group + i, sectors))
                self.group_offsets.append(offset)
                offset += sectors * 0x7C00
        self.blocks = BlockCache(self.load_group, 48)

        self.read_file_table()
        self.names = sorted(self.ranges)

    def find_game(self):
        game_offset = None
        for count, table in struct.iter_unpack(">II", self.read_raw(0x40000, 32)):
            for offset, partition_type in struct.iter_unpack(">II", self.read_raw(table << 2, 8 * count)):
                if partition_type == 0 and game_offset is None:
                    data_offset = self.read_raw((offset << 2) + 0x2B8, 4)
                    game_offset = (offset << 2) + (struct.unpack(">I", data_offset)[0] << 2)
        return game_offset

    def read_file_table(self):
        boot = self.read_stream(0, 0x440)
        self.game_id = boot[:6].decode("ascii", "replace")

        table_at, table_size = struct.unpack_from(">II", boot, 0x424)
        table = self.read_stream(table_at << 2, table_size << 2)
        count = struct.unpack_from(">I", table, 8)[0]
        names_at = 12 * count
        folders = [(count, "")]
        for i in range(1, count):
            while folders[-1][0] <= i:
                folders.pop()
            kind, first, second = struct.unpack_from(">III", table, 12 * i)
            start = names_at + (kind & 0xFFFFFF)
            end = table.index(0, start)
            path = folders[-1][1] + table[start:end].decode("latin-1")
            if kind >> 24:
                folders.append((second, path + "/"))
            else:
                self.ranges[path] = (first << 2, second)

    def read_table(self, offset, size):
        data = self.file.read(offset, size)
        if self.compression == 0:
            return data
        return unzstd(data, 1 << 28)

    def read_raw(self, offset, size):
        # Data outside of the partitions, what is read here never crosses a group
        for start, length, first_group, group_count in self.raw_areas:
            begin = start - start % 0x8000
            if begin <= offset < start + length:
                group = (offset - begin) // self.chunk_size
                inside = (offset - begin) % self.chunk_size
                group_size = min(self.chunk_size, start + length - begin - group * self.chunk_size)
                return self.decode_group(first_group + group, group_size, 0)[inside:inside + size]
        raise Problem("The disc image is damaged.")

    def read_stream(self, offset, size):
        chunks = []
        while size > 0:
            index = bisect.bisect_right(self.group_offsets, offset) - 1
            inside = offset - self.group_offsets[index]
            chunk = self.blocks.get(index)[inside:inside + size]
            if not chunk:
                raise Problem("The disc image is damaged.")
            chunks.append(chunk)
            offset += len(chunk)
            size -= len(chunk)
        return b"".join(chunks)

    def load_group(self, index):
        group, sectors = self.group_sectors[index]
        return self.decode_group(group, sectors * 0x7C00, sectors)

    def decode_group(self, index, size, sectors):
        group_at, stored_size, packed_size = self.groups[index]
        compressed = stored_size >> 31
        stored_size = stored_size & 0x7FFFFFFF
        if stored_size == 0:
            return bytes(size)

        data = self.file.read(group_at << 2, stored_size)
        if compressed:
            data = unzstd(data, 1 << 28)

        # Skip the hash exceptions, there is one list for 64 sectors
        offset = 0
        if sectors > 0:
            for i in range(max(1, (sectors + 63) // 64)):
                offset += 2 + 22 * struct.unpack_from(">H", data, offset)[0]
            if not compressed:
                offset = align(offset, 4)
        if packed_size == 0:
            return data[offset:offset + size]

        output = bytearray()
        while len(output) < size:
            length = struct.unpack_from(">I", data, offset)[0]
            offset += 4
            if length >> 31:
                # TODO: junk data is read as zeros, the files of the game don't have any
                output += bytes(length & 0x7FFFFFFF)
                offset += 68
            else:
                output += data[offset:offset + length]
                offset += length
        return bytes(output)

def check_path(path):
    path = Path(path)
    if not path.exists():
        raise Problem(f"{path} is not there.")
    return path

def open_wiiu(path):
    path = check_path(path)
    if path.is_file() and path.suffix.lower() != ".wua":
        path = path.parent  # A file inside the folder was picked

    if path.is_file():
        files = Wua(path)
        titles = set()
        for name in files.names:
            titles.add(name.split("/")[0])
        for title in sorted(titles):
            if title.lower().startswith("0005000010142d00"):
                files = SubFolder(files, title + "/")
                break
    else:
        if not (path / "code").is_dir() and path.name.lower() in ("code", "content", "meta"):
            path = path.parent
        if (path / "title.tmd").is_file():
            raise Problem("This Wii U game is encrypted. Use its decrypted folder (code, content, meta) or a .wua file.")
        if not (path / "code" / "app.xml").is_file():
            raise Problem("This is not a Wii U game: the folder needs code, content and meta inside.")
        files = Folder(path)

    if "code/app.xml" not in files.names or b"0005000010142D00" not in files.read("code/app.xml").upper():
        raise Problem("This is not the Japanese Wii U version of Spyro's Adventure.")

    names = []
    for name in files.names:
        if name.split("/")[0] in ("code", "content", "meta"):
            names.append(name)
    files.names = names
    return files

def open_wii(path):
    path = check_path(path)
    if path.is_file():
        if path.suffix.lower() in (".iso", ".wbfs", ".gcz", ".wia", ".ciso", ".zip", ".7z"):
            raise Problem(f"A {path.suffix} file cannot be read. In Dolphin, right-click the game, choose Convert File, and pick RVZ.")
        files = Rvz(path)
        if not files.game_id.startswith("SSP"):
            raise Problem(f"This Wii disc is another game ({files.game_id}). Spyro's Adventure is needed.")
        return files

    # Disc extracted with Dolphin
    for folder in (path, path / "files", path / "DATA" / "files"):
        if (folder / "permanent").is_dir() and (folder / "level").is_dir():
            return Folder(folder)
    raise Problem("This is not the Wii version of Spyro's Adventure: choose the .rvz file of the disc.")
