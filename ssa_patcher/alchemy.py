import lzma
import struct

from ssa_patcher.files import align

STORED = 0xFFFFFFFF  # Mode of a file that is not compressed
CHUNK_SIZE = 0x8000
LZMA_PROPS = b"\x5D\x00\x80\x00\x00"
LZMA_FILTERS = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": CHUNK_SIZE}]

WIIU_RECORDS = {
    b"TEMT": "types",
    b"DIXE": "ids",
    b"BTVR": "objects",
    b"NHMT": "handles",
    b"RTST": "strings",
}
WII_RECORDS = {
    b"\0\0\0\0": "types",
    b"\0\0\0\2": "ids",
    b"\0\0\0\5": "objects",
    b"\0\0\0\x0A": "handles",
}

def normal_name(name):
    return name.replace("\\", "/").lower()

class Iga:
    """Archive (.bld, .arc), version 8 on Wii U and 4 on Wii."""

    def __init__(self, read_at, length):
        self.read_at = read_at
        self.length = length

        header = read_at(0, 0x34)
        self.version = struct.unpack_from("<I", header, 4)[0]
        if header[:4] != b"IGA\x1A" or self.version not in (4, 8):
            raise ValueError("not an archive")

        if self.version == 8:
            header_size = 0x34
            names_field = 0x1C
            self.alignment = 0x100
            self.chunk_format = "<H"
        else:
            header_size = 0x30
            names_field = 0x18
            self.alignment = 0x800
            self.chunk_format = ">H"

        count, alignment = struct.unpack_from("<II", header, 0x0C)
        if 0 < alignment <= 0x8000 and alignment & (alignment - 1) == 0:
            self.alignment = alignment

        self.rows = header_size + 4 * count
        self.entries = list(struct.iter_unpack("<III", read_at(self.rows, 12 * count)))

        names_at, names_size = struct.unpack_from("<II", header, names_field)
        table = read_at(names_at, names_size)
        self.names = []
        for start in struct.unpack_from(f"<{count}I", table):
            end = table.index(0, start)
            self.names.append(normal_name(table[start:end].decode("latin-1")))

    def row(self, index):
        return self.rows + 12 * index

    def find(self, name):
        if name in self.names:
            return self.names.index(name)
        return None

    def read(self, index, size=None):
        offset, full_size, mode = self.entries[index]
        if size is None:
            size = full_size
        size = min(size, full_size)

        if mode == STORED:
            return self.read_at(offset, size)
        if self.version == 8 and mode >> 28 != 2:
            raise ValueError("packed in an unknown way")

        chunks = []
        done = 0
        while done < size:
            wanted = min(CHUNK_SIZE, size - done)
            data = self.read_at(offset, min(CHUNK_SIZE + 16, self.length - offset))
            if data[2:7] == LZMA_PROPS:
                used = 7 + struct.unpack_from(self.chunk_format, data)[0]
                decompressor = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=LZMA_FILTERS)
                data = decompressor.decompress(data[7:used + 8], wanted)
            else:
                used = wanted
                data = data[:wanted]
            if len(data) != wanted:
                raise ValueError("damaged")
            chunks.append(data)
            done += wanted
            offset = align(offset + used, self.alignment)
        return b"".join(chunks)

def open_archive(files, name):
    def read_at(offset, size):
        return files.read(name, offset, size)

    return Iga(read_at, files.size(name))

def archive_from_data(data):
    def read_at(offset, size):
        return data[offset:offset + size]

    return Iga(read_at, len(data))

class Igz:
    """Object file (.pak, level.bld), version 7 on Wii U and 5 on Wii."""

    def __init__(self, data):
        self.data = data
        version = self.u32(4)
        if data[:4] != b"IGZ\x01" or version not in (5, 7):
            raise ValueError("not an object file")

        if version == 7:
            table = 0x18
            count_field = 4
            length_field = 8
            start_field = 12
            kinds = WIIU_RECORDS
            self.shift = 27  # The upper bits of a pointer are its section
            self.image_size = 0x30
            self.image_pixels = 0x48
        else:
            table = 0x10
            count_field = 12
            length_field = 16
            start_field = 20
            kinds = WII_RECORDS
            self.shift = 24
            self.image_size = 0x0C
            self.image_pixels = 0x24

        self.sections = []
        for entry in range(table, table + 16 * 16, 16):
            offset, size = struct.unpack_from(">II", data, entry)
            if offset == 0 or size == 0:
                break
            self.sections.append((offset, size, entry))

        self.records = {}
        offset, size, entry = self.sections[0]
        end = offset + size
        if version == 5:
            offset += self.u32(offset + 12)
        while offset + start_field + 4 <= end:
            length = self.u32(offset + length_field)
            if length < start_field + 4 or offset + length > end:
                break
            kind = kinds.get(data[offset:offset + 4])
            if kind and kind not in self.records:
                count = self.u32(offset + count_field)
                start = offset + self.u32(offset + start_field)
                self.records[kind] = (count, start, offset + length)
            offset += length

        self.types = self.read_names("types")
        self.strings = self.read_names("strings")

    def read_names(self, kind):
        if kind not in self.records:
            return []
        count, start, end = self.records[kind]
        names = self.data[start:end].split(b"\0")
        return [name.decode("latin-1") for name in names[:count]]

    def u32(self, offset):
        return struct.unpack_from(">I", self.data, offset)[0]

    def pointer(self, value):
        section = (value >> self.shift) + 1
        if section >= len(self.sections):
            return None
        return self.sections[section][0] + (value & ((1 << self.shift) - 1))

    def text(self, offset):
        if not offset:
            return ""
        end = self.data.index(0, offset)
        return self.data[offset:end].decode("latin-1")

    def objects(self, *names):
        wanted = {}
        for i, name in enumerate(self.types):
            if name in names:
                wanted[i] = name
        if not wanted:
            return []

        count, start, end = self.records["objects"]
        mask = (1 << self.shift) - 1
        found = []
        position = 0
        value = 0
        shift = 0

        # The offsets are stored as deltas, 4 bits at a time: 3 bits of value, then 1 bit if there is more
        for byte in self.data[start:end]:
            for part in (byte & 15, byte >> 4):
                value |= (part & 7) << shift
                if part & 8:
                    shift += 3
                    continue
                position += value * 4 + 4
                value = 0
                shift = 0
                if count == 0:
                    return found
                count -= 1
                offset = self.sections[(position >> self.shift) + 1][0] + (position & mask)
                kind = self.u32(offset)
                if kind in wanted:
                    found.append((wanted[kind], offset))
        return found

    def picture(self, name):
        for kind, offset in self.objects("igImage2"):
            value = self.u32(offset + 8)
            if value < len(self.strings):
                image_name = self.strings[value]
            else:
                image_name = self.text(self.pointer(value))
            if normal_name(image_name).endswith(name):
                width, height = struct.unpack_from(">HH", self.data, offset + self.image_size)
                handle = self.records["handles"][1] + 8 * self.u32(offset + self.image_pixels)
                size = self.u32(handle) & 0xFFFFFF
                pixels = self.pointer(self.u32(handle + 4))
                return width, height, pixels, size
        raise ValueError(f"no picture {name}")
