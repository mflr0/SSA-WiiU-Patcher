import hashlib
import struct
import zlib

from ssa_patcher.files import Problem, align

# The game takes its language from the region of the console, and crashes on a console which is not Japanese
# because the files of the other languages are not there. The patch forces Japan for this check only.
PROGRAM = "code/tfbGame_cafe.rpx"
ORIGINAL_SHA1 = "c1b9187d83b87caf6eb5faf4323af843b8ba2520"
PATCH_ADDRESS = 0x02006410
PATCH = 0x38000001  # li r0, 1 (1 = Japan)

COMPRESSED = 0x08000000
CRC_SECTION = 0x80000003

def patch_word(program, address, word):
    # Section headers: name, type, flags, address, offset, size, then 4 fields we don't need
    table = struct.unpack_from(">I", program, 0x20)[0]
    count = struct.unpack_from(">H", program, 0x30)[0]
    sections = []
    for i in range(count):
        sections.append(list(struct.unpack_from(">10I", program, table + 40 * i)))

    found = None
    for i in range(count):
        kind, flags, start, offset, size = sections[i][1:6]
        if kind == 1 and flags & COMPRESSED:
            data = bytearray(zlib.decompress(program[offset + 4:offset + size]))
            if start <= address < start + len(data):
                found = i
                break
    if found is None:
        raise ValueError("no such place in the program")

    struct.pack_into(">I", data, address - start, word)
    packed = struct.pack(">I", len(data)) + zlib.compress(data, 9)
    old_size = align(size, 0x40)
    new_size = align(len(packed), 0x40)
    output = bytearray(program[:offset])
    output += packed.ljust(new_size, b"\0")
    output += program[offset + old_size:]

    # Move the next sections and update the CRC
    sections[found][5] = len(packed)
    for section in sections:
        if section[4] > offset:
            section[4] += new_size - old_size
    for i in range(count):
        struct.pack_into(">10I", output, table + 40 * i, *sections[i])
        if sections[i][1] == CRC_SECTION:
            struct.pack_into(">I", output, sections[i][4] + 4 * found, zlib.crc32(data))
    return bytes(output)

def patch_region(program):
    if hashlib.sha1(program).hexdigest() != ORIGINAL_SHA1:
        raise Problem("The game's program is not the original one of the Japanese edition: use an unchanged copy.")
    return patch_word(program, PATCH_ADDRESS, PATCH)
