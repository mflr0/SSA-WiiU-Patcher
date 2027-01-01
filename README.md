# SSA-WiiU-Patcher

Play *Skylanders: Spyro's Adventure* on Wii U in your own language.

The Wii U version only came out in Japan, and only in Japanese. This tool takes the texts, voices and movie audio from
a European Wii disc and puts them in the Wii U game.

Languages: English, French, German, Spanish, Italian, Dutch.

You need your own copy of both games, nothing from them is included here.

## Prerequisites

*   The Japanese Wii U game, as a `.wua` file or a decrypted folder (`code`, `content`, `meta`)
*   The European Wii disc, as an `.rvz` file. If yours is in another format, Dolphin can convert it (right-click the
    game, **Convert File**, RVZ, Zstandard)
*   About 7 GB of free space
*   A Wii U with custom firmware (Aroma, Tiramisu...)

## Usage

Start the program, select both games and a language, then click **Create**. It takes a few minutes and your original
files are not modified.

There are three output formats:

*   **Installable package (WUP)**: copy the folder to `install` on your SD card and install it with NUSspli. This
    needs the Wii U common key: paste it, or select the `otp.bin` dumped from your console. The key is not provided.
*   **Single file for Cemu (.wua)**: no key needed.
*   **Folder with code, content and meta**: no key needed.

It also works from the command line:

```bash
ssa-patcher game.wua disc.rvz French output/ --format wup --key otp.bin
```

`--format` is `wup`, `wua` or `folder`. See `ssa-patcher --help` for the rest.

### Good to know

*   The French package was installed on a real Wii U with NUSspli, under Aroma. If you have a problem on your console,
    open an issue with the error code.
*   On a Mac, the Finder adds hidden `._` files on the SD card. They are not part of the package.
*   The patched game has the same title ID as the Japanese one, so it replaces it. Same thing between two languages.
*   The electronic manual, a few lines of the credits and some system messages stay in Japanese.

## Running from source

You need Python 3.10 or higher. On Linux, also install `python3-tk` (Debian, Ubuntu) or `python3-tkinter` (Fedora).

```bash
pip install -r requirements.txt
python -m ssa_patcher
```

To build an executable:

```bash
pip install pyinstaller
pyinstaller --onefile --hide-console hide-early --name ssa-patcher --add-data "ssa_patcher/languages.json:ssa_patcher" start.py
```

To run the tests:

```bash
python -m unittest discover tests
```

## How it works

*   Texts, voices, movie audio and the font are replaced inside the Japanese files of the game.
*   The Japanese subtitle is removed from the title screen, the icon and the boot screens.
*   One instruction is patched in the executable. The game picks its language from the console's region and crashes if
    the console isn't Japanese.
*   `meta.xml` is made region free.

## License

[MIT](LICENSE). Not affiliated with Activision, Nintendo or Square Enix.

---

*Written by mflr0*
