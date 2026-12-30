import json
import struct
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ssa_patcher import pictures
from ssa_patcher.alchemy import STORED, Igz, archive_from_data, open_archive
from ssa_patcher.files import align

LANGUAGES = {
    "English": "en",
    "French": "fr",
    "German": "de",
    "Spanish": "es",
    "Italian": "it",
    "Dutch": "nl",
}
LANGUAGE_FOLDERS = ["japanese"] + [language.lower() for language in LANGUAGES]

SIZE_MASK = 0x07FFFFFF  # The upper bits of a size are the memory type
SAMPLE_RATES = [4000, 8000, 11000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 96000]

def write_u32(data, offset, value):
    struct.pack_into(">I", data, offset, value)

def split_voice_name(path):
    # levels/a/voices/french/b.wav/0x1.wav.hz -> levels/a/voices/b, french
    if "/build/" in path:
        after = path.split("/build/", 1)[1]
        if "/" in after:
            path = after.split("/", 1)[1]
    if ".wav" not in path:
        return None, ""

    folders = path.split(".wav")[0].split("/")
    if len(folders) > 1 and folders[-2] in LANGUAGE_FOLDERS:
        language = folders.pop(-2)
        return "/".join(folders), language
    return "/".join(folders), ""

def convert_sound(fsb4, original):
    """Convert a Wii sound (FSB4) to a Wii U one (FSB5), with the header of the sound it replaces."""
    if fsb4[:4] != b"FSB4" or original[:4] != b"FSB5":
        raise ValueError("not a sound")

    header_size, size = struct.unpack_from("<II", fsb4, 8)
    samples = struct.unpack_from("<I", fsb4, 0x50)[0]
    rate = struct.unpack_from("<I", fsb4, 0x64)[0]
    channels = struct.unpack_from("<H", fsb4, 0x6E)[0]
    data_at = 0x3C + sum(struct.unpack_from("<II", original, 12))
    info = struct.unpack_from("<Q", original, 0x3C)[0]
    codec = struct.unpack_from("<I", original, 0x18)[0]
    if channels != 1 or (info >> 5) & 3 or rate not in SAMPLE_RATES or codec != 6:
        raise ValueError("a sound of another kind")

    # Bits 1 to 4 are the sample rate, 34 and up the number of samples
    info = (info & 0x3FFFFFFE1) | (SAMPLE_RATES.index(rate) << 1) | (samples << 34)
    padded_size = align(size, 32)
    output = bytearray(original[:data_at])
    struct.pack_into("<I", output, 0x14, padded_size)
    struct.pack_into("<Q", output, 0x3C, info)
    output[0x48:0x48 + 46] = fsb4[0x80:0x80 + 46]  # ADPCM coefficients
    output += fsb4[0x30 + header_size:0x30 + header_size + size]
    output += bytes(padded_size - size)
    return bytes(output)

class Sound:
    def __init__(self, igz, offset):
        path = igz.text(igz.pointer(igz.u32(offset + 0x08))).replace("\\", "/").lower()
        name, language = split_voice_name(path)
        self.name = name or path
        self.offset = offset
        self.duration = igz.data[offset + 0x20:offset + 0x24]
        self.bank = b""
        self.bank_at = 0
        if igz.u32(offset + 0x1C) == 0:  # In memory, not streamed
            size = igz.u32(offset + 0x14) & SIZE_MASK
            self.bank_at = igz.pointer(igz.u32(offset + 0x18))
            self.bank = igz.data[self.bank_at:self.bank_at + size]

class Pack:
    """<LANGUAGE>.pak of a level, the texts are in the same order as their names in level.bld."""

    def __init__(self, data):
        self.igz = Igz(data)
        self.info = None
        self.texts = []
        self.sounds = []
        for kind, offset in self.igz.objects("LanguagePackInfo", "tfbSoundDataInfo"):
            if kind == "LanguagePackInfo":
                self.info = offset
                self.number = self.igz.u32(offset + 0x14)
                size = self.igz.u32(offset + 0x18) & SIZE_MASK
                self.text_at = self.igz.pointer(self.igz.u32(offset + 0x1C))
                text = data[self.text_at:self.text_at + size].decode("utf-16-be")
                self.texts = text.split("\0")[:-1]
            else:
                self.sounds.append(Sound(self.igz, offset))

def get_text_names(iga):
    index = iga.find("level.bld")
    if index is None:
        return []
    igz = Igz(iga.read(index))
    names = []
    for kind, offset in igz.objects("StringInfo"):
        name = igz.text(igz.pointer(igz.u32(offset + 8)))
        if not name.startswith("^"):
            names.append(name)
    return names

class Movie:
    """Bink video, a frame is the size and the audio of each track, then the picture."""

    def __init__(self, data):
        if data[:4] != b"BIKi":
            raise ValueError("not a movie")
        self.data = data
        self.frame_count = struct.unpack_from("<I", data, 0x08)[0]
        self.track_count = struct.unpack_from("<I", data, 0x28)[0]
        self.table_at = 0x2C + 12 * self.track_count
        self.table = struct.unpack_from(f"<{self.frame_count + 1}I", data, self.table_at)

    def read_frame(self, index):
        # The lowest bit says if it is a keyframe
        offset = self.table[index] & ~1
        end = self.table[index + 1] & ~1
        tracks = []
        for i in range(self.track_count):
            size = 4 + struct.unpack_from("<I", self.data, offset)[0]
            tracks.append(self.data[offset:offset + size])
            offset += size
        return tracks, self.data[offset:end]

    def replace_sound(self, other, number):
        numbers = struct.unpack_from(f"<{other.track_count}I", other.data, 0x2C + 8 * other.track_count)
        if number not in numbers or self.track_count != 1:
            return self.data
        track = numbers.index(number)

        # The header has 4 bytes per track for the size, then 4 for the rate, then 4 for the number
        size_at = 0x2C + 4 * track
        rate_at = 0x2C + 4 * other.track_count + 4 * track
        output = bytearray(self.data[:self.table[0] & ~1])
        output[0x2C:0x30] = other.data[size_at:size_at + 4]
        output[0x30:0x34] = other.data[rate_at:rate_at + 4]

        largest = 0
        for i in range(self.frame_count):
            sound = bytes(4)
            if i < other.frame_count:
                sound = other.read_frame(i)[0][track]
            start = len(output)
            struct.pack_into("<I", output, self.table_at + 4 * i, start | (self.table[i] & 1))
            output += sound
            output += self.read_frame(i)[1]
            largest = max(largest, len(output) - start)

        struct.pack_into("<I", output, self.table_at + 4 * self.frame_count, len(output))
        struct.pack_into("<I", output, 0x04, len(output) - 8)
        struct.pack_into("<I", output, 0x0C, largest)
        return bytes(output)

class Patcher:
    def __init__(self, wii, language, show_progress):
        self.recipe = json.loads(Path(__file__).with_name("languages.json").read_text("utf-8"))
        self.code = LANGUAGES[language]
        self.folder = language.lower()
        self.number = 0
        self.archives = {}
        self.levels = {}
        self.all_texts = {}
        self.voices = {}
        self.movies = {}
        self.missing = set()
        self.counts = defaultdict(int)
        self.lock = threading.Lock()

        # The English voices are not in a folder
        voice_folder = self.folder
        if self.code == "en":
            voice_folder = ""

        levels = []
        found_languages = set()
        for file_name in wii.names:
            path = file_name.lower()
            if not path.endswith((".bld", ".arc")):
                continue
            try:
                iga = open_archive(wii, file_name)
            except ValueError:
                continue
            self.archives[path] = iga

            for i, name in enumerate(iga.names):
                voice, folder = split_voice_name(name)
                if name.endswith(".pak"):
                    found_languages.add(name[:-4])
                elif voice and folder == voice_folder:
                    self.voices.setdefault(voice, (iga, i))
                elif ".mov/" in name:
                    movie = name.split(".mov/")[0].split("/")[-1]
                    self.movies.setdefault(movie, (iga, i))
            if iga.find(self.folder + ".pak") is not None:
                levels.append(path)

        if not levels:
            raise LookupError([name for name in LANGUAGES if name.lower() in found_languages])

        done = 0
        with ThreadPoolExecutor(4) as pool:
            for path, level in zip(levels, pool.map(self.read_level, levels)):
                self.levels[path] = level
                for name, text in level[0].items():
                    self.all_texts.setdefault(name, text)
                done += 1
                show_progress(done, len(levels))

    def read_level(self, path):
        iga = self.archives[path]
        pack = Pack(iga.read(iga.find(self.folder + ".pak")))
        names = get_text_names(iga)

        texts = {}
        if pack.info is not None:
            self.number = pack.number
            if len(names) == len(pack.texts):
                for name, text in zip(names, pack.texts):
                    texts.setdefault(name, text)

        sounds = {}
        for sound in pack.sounds:
            sounds.setdefault(sound.name, sound)
        return texts, sounds

    def patch_file(self, name, data):
        # The names of the files stay Japanese, so the game loads them as usual
        path = name.lower()
        if path.endswith(".bld"):
            return self.patch_level(path, data)
        if path.endswith(".arc"):
            return self.patch_voices(data)
        if path.endswith(".mov"):
            return self.patch_movie(path, data)
        return data

    def count(self, name):
        with self.lock:
            self.counts[name] += 1

    def append_file(self, output, iga, index, data):
        # The new file goes at the end of the archive, not compressed, and the old one stays where it is
        output += bytes(align(len(output), 0x800) - len(output))
        struct.pack_into("<III", output, iga.row(index), len(output), len(data), STORED)
        output += data

    def patch_movie(self, path, data):
        name = path.split("/")[-1][:-4]
        if name not in self.movies:
            return data
        iga, index = self.movies[name]
        movie = Movie(data)
        other = Movie(iga.read(index))
        if other.track_count <= 1:  # The same track for all the languages
            return data
        self.count("movies")
        return movie.replace_sound(other, self.number)

    def patch_level(self, path, data):
        try:
            iga = archive_from_data(data)
        except ValueError:
            return data

        output = bytearray(data)
        font = self.recipe["font"]
        title = self.recipe["title"]
        index = iga.find("level.bld")
        if path == font["archive"].lower():
            other = self.archives[font["from"].lower()]
            other_igz = Igz(other.read(other.find("level.bld")))
            self.append_file(output, iga, index, pictures.replace_font(Igz(iga.read(index)), other_igz, font))
        elif path == title["archive"].lower():
            first, last = title["clear"]
            self.append_file(output, iga, index, pictures.clear_rows(Igz(iga.read(index)), title["picture"], first, last))

        index = iga.find("japanese.pak")
        if index is not None:
            self.append_file(output, iga, index, self.patch_pack(path, iga, Pack(iga.read(index))))
        return bytes(output)

    def patch_voices(self, data):
        try:
            iga = archive_from_data(data)
        except ValueError:
            return data

        output = bytearray(data)
        for i, name in enumerate(iga.names):
            voice, folder = split_voice_name(name)
            if folder == "japanese" and voice in self.voices:
                self.append_file(output, iga, i, self.get_voice(voice, iga.read(i, 0x200)))
                self.count("voices")
        return bytes(output)

    def get_voice(self, name, original):
        iga, index = self.voices[name]
        return convert_sound(iga.read(index), original)

    def patch_pack(self, path, iga, pack):
        output = bytearray(pack.igz.data)
        texts, sounds = self.levels.get(path, ({}, {}))

        # Streamed sounds, the game needs their new duration
        for sound in pack.sounds:
            if sound.name in sounds and not sound.bank:
                output[sound.offset + 0x20:sound.offset + 0x24] = sounds[sound.name].duration

        shift, moved_from = self.replace_banks(output, pack, sounds)
        if pack.info is not None:
            text_at = pack.text_at
            if text_at >= moved_from:
                text_at += shift
            self.replace_texts(output, iga, pack, texts, text_at)
        return bytes(output)

    def replace_banks(self, output, pack, sounds):
        """Replace the sounds in memory. Their section grows and everything after it moves."""
        igz = pack.igz
        banks = [sound for sound in pack.sounds if sound.bank]
        if not banks:
            return 0, len(output)
        banks.sort(key=lambda sound: sound.bank_at)

        # An empty section has a size of -1, so only the start is checked here
        sections = [section for section in igz.sections if section[0] <= banks[0].bank_at]
        start, size, entry = sections[-1]
        if banks[-1].bank_at >= start + size or any(sound.offset > start for sound in banks):
            raise ValueError("its sounds are not where they were expected")

        section = bytearray(output[start:banks[0].bank_at])
        for sound in banks:
            bank = sound.bank
            other = sounds.get(sound.name)
            if other and other.bank:
                bank = convert_sound(other.bank, bank)
            elif sound.name in self.voices:
                bank = self.get_voice(sound.name, bank)
            if other and bank is not sound.bank:
                output[sound.offset + 0x20:sound.offset + 0x24] = other.duration

            section += bytes(align(len(section), 16) - len(section))
            old_size = igz.u32(sound.offset + 0x14)
            old_pointer = igz.u32(sound.offset + 0x18)
            write_u32(output, sound.offset + 0x14, (old_size & ~SIZE_MASK) | len(bank))
            write_u32(output, sound.offset + 0x18, old_pointer + len(section) - (sound.bank_at - start))
            section += bank

        shift = align(max(len(section) - size, 0), 16)
        section += bytes(size + shift - len(section))
        write_u32(output, entry + 4, len(section))
        for other_start, other_size, other_entry in igz.sections:
            if other_start > start:
                write_u32(output, other_entry, other_start + shift)
        output[start:start + size] = section
        return shift, start + size

    def replace_texts(self, output, iga, pack, texts, text_at):
        igz = pack.igz
        names = get_text_names(iga)
        start, size, entry = igz.sections[-1]
        if len(names) != len(pack.texts) or start + size != len(igz.data) or pack.text_at < start:
            raise ValueError("its texts are not in the order expected")

        text = ""
        for name, original in zip(names, pack.texts):
            text += self.get_text(texts, name, original) + "\0"
        data = text.encode("utf-16-be")

        old_size = igz.u32(pack.info + 0x18)
        write_u32(output, entry + 4, pack.text_at - start + len(data))
        write_u32(output, pack.info + 0x18, (old_size & ~SIZE_MASK) | len(data))
        output[text_at:] = data

    def get_text(self, texts, name, original):
        message = self.recipe["messages"].get(name)
        if message:
            return self.replace_signs(message.get(self.code, message["en"]), original)

        wii_name = self.recipe["same"].get(name, name)
        if wii_name in texts:
            text = texts[wii_name]
        elif wii_name in self.all_texts:
            text = self.all_texts[wii_name]
        else:
            with self.lock:
                self.missing.add(name)
            return original
        self.count("texts")
        return self.replace_signs(text, original)

    def replace_signs(self, text, original):
        """Put the Wii U buttons instead of the Wii ones, they are characters of the font."""
        wii_signs = self.find_signs(text, original)
        wiiu_signs = self.find_signs(original, text)
        if len(wii_signs) != len(wiiu_signs):
            return text
        return text.translate(str.maketrans(dict(zip(wii_signs, wiiu_signs))))

    def find_signs(self, text, other_text):
        signs = []
        for letter in text:
            if letter in self.recipe["font"]["signs"] and letter not in other_text and letter not in signs:
                signs.append(letter)
        return signs
