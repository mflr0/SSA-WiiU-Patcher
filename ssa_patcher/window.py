import json
import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ssa_patcher.files import Problem
from ssa_patcher.language import LANGUAGES
from ssa_patcher.patch import make, read_key

PACKAGE = "Installable package (WUP)"
RESULTS = {
    PACKAGE: "wup",
    "Single file for Cemu (.wua)": "wua",
    "Folder with code, content and meta": "folder",
}

class Stopped(Exception):
    pass

def get_settings_path():
    if sys.platform == "win32":
        folder = Path(os.environ.get("APPDATA", Path.home()))
    elif sys.platform == "darwin":
        folder = Path.home() / "Library" / "Application Support"
    else:
        folder = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return folder / "SSA Patcher" / "settings.json"

def load_settings():
    try:
        return json.loads(get_settings_path().read_text("utf-8"))
    except (OSError, ValueError):
        return {}

def save_settings(settings):
    try:
        get_settings_path().parent.mkdir(parents=True, exist_ok=True)
        get_settings_path().write_text(json.dumps(settings), "utf-8")
    except OSError:
        pass  # Not important

class Window:
    def __init__(self, root):
        self.root = root
        self.messages = queue.Queue()
        self.stop = threading.Event()
        self.worker = None
        self.controls = []

        root.title("Skylanders Spyro's Adventure Wii U: your language")
        root.minsize(620, 0)
        root.columnconfigure(0, weight=1)
        if root.tk.call("tk", "windowingsystem") == "x11":
            ttk.Style(root).theme_use("clam")  # The default theme is really ugly on Linux

        settings = {
            "wiiu": "",
            "wii": "",
            "language": "English",
            "output": str(Path.home() / "Downloads"),
            "result": PACKAGE,
            "key": "",
        }
        saved = load_settings()
        self.values = {}
        for name, default in settings.items():
            self.values[name] = tk.StringVar(root, saved.get(name, default))

        form = ttk.Frame(root, padding=16)
        form.grid(sticky="nsew")
        form.columnconfigure(1, weight=1)
        self.form = form

        self.add_path(0, "Japanese Wii U game", "wiiu", [("File…", self.choose_wiiu_file), ("Folder…", self.choose_wiiu_folder)])
        self.add_path(1, "Your Wii disc (.rvz)", "wii", [("File…", self.choose_wii)])
        self.add_list(2, "Language", "language", list(LANGUAGES))
        self.add_list(3, "Result", "result", list(RESULTS))
        self.key_widgets = self.add_path(4, "Wii U common key", "key", [("otp.bin…", self.choose_key)])
        self.add_path(5, "Save in", "output", [("Folder…", self.choose_output)])

        self.button = ttk.Button(form, text="Create", command=self.click)
        self.button.grid(row=6, column=0, columnspan=4, sticky="ew", pady=(16, 8), ipady=6)
        self.bar = ttk.Progressbar(form, maximum=1)
        self.bar.grid(row=7, column=0, columnspan=4, sticky="ew")
        self.status = ttk.Label(form, text="The game's files are not changed. A new copy is made (about 7 GB).")
        self.status.grid(row=8, column=0, columnspan=4, sticky="w", pady=(8, 0))

        self.values["result"].trace_add("write", self.show_key)
        self.show_key()
        root.protocol("WM_DELETE_WINDOW", self.close)

    def add_path(self, row, text, name, buttons):
        label = ttk.Label(self.form, text=text)
        label.grid(row=row, column=0, sticky="w", padx=(0, 12), pady=4)
        entry = ttk.Entry(self.form, textvariable=self.values[name])
        entry.grid(row=row, column=1, columnspan=3 - len(buttons), sticky="ew")
        widgets = [label, entry]
        self.controls.append(entry)

        column = 4 - len(buttons)
        for button_text, command in buttons:
            button = ttk.Button(self.form, text=button_text, command=command)
            button.grid(row=row, column=column, sticky="ew", padx=(8, 0))
            widgets.append(button)
            self.controls.append(button)
            column += 1
        return widgets

    def add_list(self, row, text, name, choices):
        label = ttk.Label(self.form, text=text)
        label.grid(row=row, column=0, sticky="w", padx=(0, 12), pady=4)
        box = ttk.Combobox(self.form, textvariable=self.values[name], values=choices, state="readonly")
        box.grid(row=row, column=1, columnspan=3, sticky="ew")
        self.controls.append(box)

    def choose_file(self, name, title, file_type):
        path = filedialog.askopenfilename(parent=self.root, title=title, filetypes=[file_type, ("All files", "*")])
        if path:
            self.values[name].set(path)

    def choose_folder(self, name, title):
        path = filedialog.askdirectory(parent=self.root, title=title)
        if path:
            self.values[name].set(path)

    def choose_wiiu_file(self):
        self.choose_file("wiiu", "Japanese Wii U game", ("Wii U game (.wua)", "*.wua"))

    def choose_wiiu_folder(self):
        self.choose_folder("wiiu", "Folder with code, content and meta")

    def choose_wii(self):
        self.choose_file("wii", "Your Wii disc", ("Wii disc (.rvz)", "*.rvz"))

    def choose_key(self):
        self.choose_file("key", "Your console's otp.bin", ("otp.bin", "*.bin"))

    def choose_output(self):
        self.choose_folder("output", "Save in")

    def show_key(self, *args):
        for widget in self.key_widgets:
            if self.values["result"].get() == PACKAGE:
                widget.grid()
            else:
                widget.grid_remove()

    def check_values(self, values):
        if not values["wiiu"]:
            raise Problem("Choose your Japanese Wii U game.")
        if not values["wii"]:
            raise Problem("Choose your Wii disc.")
        if not values["output"]:
            raise Problem("Choose where to save the game.")
        if values["result"] != PACKAGE:
            return None
        if not values["key"]:
            raise Problem("An installable package needs the Wii U common key: type it, or choose the otp.bin file of your console.\n\nWithout it, choose another result.")
        return read_key(values["key"])

    def click(self):
        if self.worker:
            self.stop.set()
            self.status["text"] = "Stopping…"
            return

        values = {}
        for name in self.values:
            values[name] = self.values[name].get().strip()
        try:
            key = self.check_values(values)
        except Problem as e:
            messagebox.showerror("Something is missing", str(e), parent=self.root)
            return
        save_settings(values)

        self.stop.clear()
        self.button["text"] = "Stop"
        for control in self.controls:
            control.state(["disabled"])
        self.worker = threading.Thread(target=self.work, args=(values, key), daemon=True)
        self.worker.start()
        self.read_messages()

    def show_progress(self, part, text):
        if self.stop.is_set():
            raise Stopped
        self.messages.put(("step", part, text))

    def work(self, values, key):
        try:
            game_path, patcher = make(values["wiiu"], values["wii"], values["language"], values["output"], RESULTS[values["result"]], key, self.show_progress)
            self.messages.put(("done", 1, str(game_path)))
        except Stopped:
            self.messages.put(("stopped", 0, "Stopped."))
        except Exception as e:
            self.messages.put(("failed", 0, str(e) or type(e).__name__))

    def read_messages(self):
        # Tkinter only works in the main thread
        while True:
            try:
                kind, part, text = self.messages.get_nowait()
            except queue.Empty:
                self.root.after(100, self.read_messages)
                return

            self.bar["value"] = part
            if kind == "step":
                self.status["text"] = f"{text}… {part:.0%}"
                continue

            self.status["text"] = text
            self.worker = None
            self.button["text"] = "Create"
            for control in self.controls:
                control.state(["!disabled"])
            if kind == "done":
                self.status["text"] = f"Done: {text}"
                messagebox.showinfo("Done", f"Your game is ready:\n{text}", parent=self.root)
            elif kind == "failed":
                self.status["text"] = "It did not work."
                messagebox.showerror("It did not work", text, parent=self.root)
            return

    def close(self):
        if self.worker:
            if not messagebox.askokcancel("Stop?", "The game is not finished. Stop and close?", parent=self.root):
                return
            self.stop.set()
            self.worker.join(30)
        self.root.destroy()

def run():
    root = tk.Tk()
    Window(root)
    root.mainloop()
    return 0
