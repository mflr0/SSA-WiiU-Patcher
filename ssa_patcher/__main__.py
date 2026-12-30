import argparse
import sys

from ssa_patcher import VERSION
from ssa_patcher.files import Problem
from ssa_patcher.language import LANGUAGES
from ssa_patcher.patch import make, read_key

def show_progress(part, text):
    print(f"\r{part:4.0%} {text:<30}", end="", flush=True)

def main():
    if len(sys.argv) == 1:
        from ssa_patcher.window import run
        return run()

    parser = argparse.ArgumentParser(prog="ssa-patcher", description="Skylanders Spyro's Adventure for Wii U, in your language. Without arguments, a window opens.")
    parser.add_argument("wiiu", help="the Japanese Wii U game: a .wua file, or its folder with code, content and meta")
    parser.add_argument("wii", help="your Wii disc of the game, as an .rvz file")
    parser.add_argument("language", type=str.capitalize, choices=list(LANGUAGES), metavar="language", help=", ".join(LANGUAGES))
    parser.add_argument("output", help="the folder to write the result in")
    parser.add_argument("--key", metavar="KEY", help="the Wii U common key (32 characters) or your console's otp.bin: makes an installable WUP package. Without it, you get the folder with code, content and meta")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args()

    try:
        key = None
        if args.key:
            key = read_key(args.key)
        game_path, patcher = make(args.wiiu, args.wii, args.language, args.output, key, show_progress)
    except (Problem, OSError) as e:
        print(f"\n{e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 1

    print(f"\n{game_path}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
