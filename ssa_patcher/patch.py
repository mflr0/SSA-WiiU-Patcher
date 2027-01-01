import re
import shutil
import struct
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ssa_patcher.files import Problem, open_wii, open_wiiu
from ssa_patcher.language import Patcher
from ssa_patcher.output import FolderOutput, PackageOutput, WuaOutput
from ssa_patcher.program import PROGRAM, patch_region

CHUNK_SIZE = 1 << 24
MAX_FILES = 4  # Files patched at the same time, each one can take 300 MB of RAM

# The formats of the result, and the end of its name
FORMATS = {
    "wup": " WUP",
    "wua": ".wua",
    "folder": "",
}

# Width, height, and height of the Japanese subtitle (at the bottom)
PICTURES = {
    "meta/bootTvTex.tga": (1280, 720, 146),
    "meta/bootDrcTex.tga": (854, 480, 101),
    "meta/iconTex.tga": (128, 128, 39),
}

def read_key(text):
    text = text.strip().strip('"')
    if text.lower().endswith(".bin"):
        try:
            data = Path(text).read_bytes()
        except OSError:
            raise Problem(f"{text} cannot be read.") from None
        if len(data) != 0x400:
            raise Problem("This is not a Wii U otp.bin file: it should be 1024 bytes long.")
        return data[0xE0:0xF0]

    key = re.sub(r"\s", "", text)
    if not re.fullmatch(r"[0-9A-Fa-f]{32}", key):
        raise Problem("The Wii U common key is 32 characters long, from 0 to 9 and A to F.")
    return bytes.fromhex(key)

def read_app_xml(game):
    app = ET.fromstring(game.read("code/app.xml").lstrip(b"\xEF\xBB\xBF"))
    return {
        "title_id": int(app.findtext("title_id"), 16),
        "group_id": int(app.findtext("group_id"), 16) & 0xFFFF,
        "title_version": int(app.findtext("title_version"), 16),
        "app_type": int(app.findtext("app_type"), 16),
        "os_version": int(app.findtext("os_version"), 16),
    }

def remove_region(meta):
    meta, count = re.subn(rb"(<region\b[^>]*>)[0-9A-Fa-f]{8}(</region>)", rb"\1FFFFFFFF\2", meta)
    if count != 1:
        raise Problem("The Wii U game's meta.xml is not as expected.")
    return meta

def remove_subtitle(name, picture):
    width, height, subtitle_height = PICTURES[name]
    if struct.unpack_from("<HH", picture, 12) != (width, height) or picture[17] & 0x20:
        return picture  # Not the original picture

    # The last row comes first in a TGA
    start = 18 + picture[0]
    size = width * picture[16] // 8 * subtitle_height
    return picture[:start] + b"\xFF" * size + picture[start + size:]

def open_output(result, path, key, game):
    if result == "folder":
        return FolderOutput(path)
    app = read_app_xml(game)
    if result == "wua":
        return WuaOutput(path, app["title_id"], app["title_version"])
    return PackageOutput(path, key, **app)

def delete(path):
    if path.is_file():
        path.unlink()
    else:
        shutil.rmtree(path, ignore_errors=True)

def make(wiiu, wii, language, folder, result, key, show_progress):
    """Create the patched game in one of the FORMATS, the key is only for "wup"."""
    show_progress(0, "Opening the two games")
    game = open_wiiu(wiiu)
    disc = open_wii(wii)

    names = []
    total = 0
    for name in game.names:
        if name.split("/")[-1] != ".DS_Store":
            names.append(name)
            total += game.size(name)

    folder = Path(folder)
    game_name = f"Skylanders SSA {language}{FORMATS[result]}"
    game_path = folder / game_name
    if game_path.exists():
        raise Problem(f"{game_path} is there already. Move or delete it first.")
    folder.mkdir(parents=True, exist_ok=True)
    needed = total + (400 << 20)  # A language adds about 150 MB
    if shutil.disk_usage(folder).free < needed:
        raise Problem(f"The disk is too full: {needed / 1e9:.0f} GB are needed in {folder}.")

    def show_reading(done, count):
        show_progress(0.1 * done / count, f"Reading the {language} texts")

    try:
        patcher = Patcher(disc, language, show_reading)
    except LookupError as e:
        languages = ", ".join(e.args[0]) or "none of the six languages"
        raise Problem(f"This Wii disc is not in {language}. It has: {languages}.") from None

    temp_path = folder / (game_name + " (unfinished)")
    delete(temp_path)
    output = open_output(result, temp_path, key, game)

    def patch_file(name):
        data = game.read(name)
        if name == "meta/meta.xml":
            return remove_region(data)
        if name in PICTURES:
            return remove_subtitle(name, data)
        if name == PROGRAM:
            return patch_region(data)
        if name.startswith("content/"):
            return patcher.patch_file(name[len("content/"):], data)
        return data

    pool = ThreadPoolExecutor(MAX_FILES)
    try:
        waiting = deque()
        started = 0
        done = 0
        while started < len(names) or waiting:
            while started < len(names) and len(waiting) < MAX_FILES:
                name = names[started]
                waiting.append((name, pool.submit(patch_file, name)))
                started += 1

            name, future = waiting.popleft()
            data = memoryview(future.result())
            chunks = [data[i:i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]
            output.add(name, chunks, len(data))
            done += game.size(name)
            show_progress(0.1 + 0.88 * done / total, "Writing the game")
        show_progress(0.99, "Finishing")
        output.finish()
        temp_path.rename(game_path)
    except BaseException:
        pool.shutdown(cancel_futures=True)
        output.close()
        delete(temp_path)
        raise
    pool.shutdown()
    show_progress(1, "Done")
    return game_path, patcher
