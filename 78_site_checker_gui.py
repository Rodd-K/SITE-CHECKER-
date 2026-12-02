# 78_site_checker_gui.py
# ============================================================================
# A window (GUI) for 76_site_checker_v2.py. Standard library only (tkinter).
#
# Put this file in the SAME folder as 76_site_checker_v2.py and run it:
#     python 78_site_checker_gui.py
#
# The scan runs in a background thread so the window never freezes. The thread
# talks to the window through a Queue (tkinter widgets must only be touched by
# the main thread).
#
# AUTHORISATION: the Start button stays disabled until you tick the box saying
# you have WRITTEN permission to test the target.
# ============================================================================

import importlib.util
import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_FILE = os.path.join(HERE, "76_site_checker_v2.py")


def load_engine():
    """Import 76_site_checker_v2.py (its name starts with a digit, so a normal
    'import' statement cannot be used)."""
    if not os.path.exists(ENGINE_FILE):
        return None
    spec = importlib.util.spec_from_file_location("site_checker_v2", ENGINE_FILE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["site_checker_v2"] = module      # dataclasses need this entry
    spec.loader.exec_module(module)
    return module


sc = load_engine()

SEVERITY_COLOURS = {"Critical": "#b42318", "High": "#d9480f", "Medium": "#b7791f",
                    "Low": "#1d6fa5", "Info": "#667085"}


class ScanCancelled(Exception):
    """Raised inside the progress callback to stop a scan between checks."""


class SiteCheckerApp(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=10)
        self.master = master
        self.pack(fill="both", expand=True)
        self.messages = queue.Queue()
        self.cancel_flag = threading.Event()
        self.worker = None
        self.result = None
        self.row_to_finding = {}
        self._build()
        self.after(100, self._poll)

    # ------------------------------------------------------------------ UI --
    def _build(self):
        # ---- target and options ----
        top = ttk.LabelFrame(self, text="Target", padding=8)
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)

        ttk.Label(top, text="Website address:").grid(row=0, column=0, sticky="w")
        self.url_var = tk.StringVar()
        entry = ttk.Entry(top, textvariable=self.url_var)
        entry.grid(row=0, column=1, columnspan=4, sticky="ew", padx=6)
        entry.focus()
        entry.bind("<Return>", lambda e: self.start())

        self.auth_var = tk.BooleanVar(value=False)
        self.auth_var.trace_add("write", lambda *a: self._update_buttons())
        ttk.Checkbutton(
            top, variable=self.auth_var,
            text="I have WRITTEN permission from the owner to test this target"
        ).grid(row=1, column=0, columnspan=5, sticky="w", pady=(6, 2))

        opts = ttk.LabelFrame(self, text="Optional checks (off by default)", padding=8)
        opts.pack(fill="x", pady=(8, 0))
        self.opt_vars = {}
        for i, (key, label) in enumerate((
                ("ports", "Common ports"),
                ("exposed_files", "Exposed files (.git, .env ...)"),
                ("subdomains", "Related subdomains"),
                ("email_security", "SPF / DMARC email records"))):
            var = tk.BooleanVar(value=False)
            self.opt_vars[key] = var
            ttk.Checkbutton(opts, text=label, variable=var).grid(row=0, column=i, sticky="w", padx=(0, 14))

        settings = ttk.Frame(opts)
        settings.grid(row=1, column=0, columnspan=4, sticky="w", pady=(8, 0))
        ttk.Label(settings, text="Delay between requests (s):").pack(side="left")
        self.delay_var = tk.StringVar(value="0.0")
        ttk.Spinbox(settings, from_=0, to=10, increment=0.25, width=6,
                    textvariable=self.delay_var).pack(side="left", padx=(4, 16))
        ttk.Label(settings, text="Timeout (s):").pack(side="left")
        self.timeout_var = tk.StringVar(value="8")
        ttk.Spinbox(settings, from_=1, to=60, increment=1, width=6,
                    textvariable=self.timeout_var).pack(side="left", padx=4)

        hist = ttk.Frame(opts)
        hist.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(8, 0))
        hist.columnconfigure(1, weight=1)
        self.hist_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(hist, text="Compare with last scan and save to history file:",
                        variable=self.hist_var).grid(row=0, column=0, sticky="w")
        self.hist_path = tk.StringVar(value=os.path.join(HERE, "scan_history.json"))
        ttk.Entry(hist, textvariable=self.hist_path).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(hist, text="Browse...", command=self._pick_history).grid(row=0, column=2)

        # ---- buttons and progress ----
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=8)
        self.start_btn = ttk.Button(bar, text="Start scan", command=self.start)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(bar, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=6)
        self.save_btn = ttk.Button(bar, text="Save report...", command=self.save_report, state="disabled")
        self.save_btn.pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=160)
        self.progress.pack(side="right")
        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(bar, textvariable=self.status_var).pack(side="right", padx=10)

        self.summary_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.summary_var, font=("TkDefaultFont", 10, "bold")).pack(anchor="w")

        # ---- result tabs ----
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, pady=(4, 0))

        sugg = ttk.Frame(self.tabs)
        self.tabs.add(sugg, text="Suggestions")
        paned = ttk.PanedWindow(sugg, orient="vertical")
        paned.pack(fill="both", expand=True)

        tree_frame = ttk.Frame(paned)
        self.tree = ttk.Treeview(tree_frame, columns=("severity", "confidence", "title"),
                                 show="headings", selectmode="browse", height=8)
        for col, text, width in (("severity", "Severity", 80), ("confidence", "Confidence", 90),
                                 ("title", "Title", 600)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w", stretch=(col == "title"))
        for name, colour in SEVERITY_COLOURS.items():
            self.tree.tag_configure(name, foreground=colour)
        scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)
        paned.add(tree_frame, weight=3)

        self.detail = self._text_box(paned)
        paned.add(self.detail.master, weight=2)

        self.info_box = self._text_box(self.tabs, "Site information")
        self.notes_box = self._text_box(self.tabs, "Notes and limits")
        self.changes_box = self._text_box(self.tabs, "Changes since last scan")

        ttk.Label(self, foreground="#667085",
                  text="These are automated SUGGESTIONS. Confirm each one before reporting it."
                  ).pack(anchor="w", pady=(6, 0))

        self._update_buttons()

    def _text_box(self, parent, tab_title=None):
        frame = ttk.Frame(parent)
        text = tk.Text(frame, wrap="word", height=6, state="disabled", padx=8, pady=6)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        text.tag_configure("bold", font=("TkDefaultFont", 10, "bold"))
        if tab_title:
            parent.add(frame, text=tab_title)
        return text

    @staticmethod
    def _set_text(box, content, bold_prefixes=()):
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("end", content)
        for prefix in bold_prefixes:
            start = "1.0"
            while True:
                pos = box.search(prefix, start, stopindex="end")
                if not pos:
                    break
                end = f"{pos}+{len(prefix)}c"
                box.tag_add("bold", pos, end)
                start = end
        box.configure(state="disabled")

    # ------------------------------------------------------------- helpers --
    def _pick_history(self):
        path = filedialog.asksaveasfilename(
            title="Scan history file", defaultextension=".json", confirmoverwrite=False,
            initialfile="scan_history.json", filetypes=[("JSON", "*.json"), ("All files", "*.*")])
        if path:
            self.hist_path.set(path)

    def _update_buttons(self):
        running = self.worker is not None and self.worker.is_alive()
        self.start_btn.configure(state="normal" if self.auth_var.get() and not running else "disabled")
        self.stop_btn.configure(state="normal" if running else "disabled")
        self.save_btn.configure(state="normal" if self.result is not None and not running else "disabled")

    # ---------------------------------------------------------------- scan --
    def start(self):
        if str(self.start_btn["state"]) == "disabled":
            return
        try:
            delay = float(self.delay_var.get())
            timeout = float(self.timeout_var.get())
            if delay < 0 or timeout <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid setting", "Delay and timeout must be positive numbers.")
            return
        enable = [k for k, v in self.opt_vars.items() if v.get()]
        try:
            checker = sc.SiteChecker(self.url_var.get(), authorised=self.auth_var.get(),
                                     enable=enable, delay=delay, timeout=timeout,
                                     progress=self._progress)
        except sc.ScanError as problem:         # includes InvalidTarget and ScanNotAuthorised
            messagebox.showerror("Cannot start", str(problem))
            return

        self.cancel_flag.clear()
        self.result = None
        self.tree.delete(*self.tree.get_children())
        self.row_to_finding.clear()
        for box in (self.detail, self.info_box, self.notes_box, self.changes_box):
            self._set_text(box, "")
        self.summary_var.set("")
        self.status_var.set("Starting...")
        self.progress.start(12)

        self.worker = threading.Thread(target=self._work, args=(checker,), daemon=True)
        self.worker.start()
        self._update_buttons()

    def stop(self):
        self.cancel_flag.set()
        self.status_var.set("Stopping after the current check...")
        self.stop_btn.configure(state="disabled")

    def _progress(self, message):
        """Called by the engine (in the worker thread) before every check."""
        if self.cancel_flag.is_set():
            raise ScanCancelled()
        self.messages.put(("progress", message))

    def _work(self, checker):
        try:
            result = checker.run()
            self.messages.put(("done", result))
        except ScanCancelled:
            self.messages.put(("cancelled", None))
        except Exception as problem:            # never let the thread die silently
            self.messages.put(("error", f"{type(problem).__name__}: {problem}"))

    def _poll(self):
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                if kind == "progress":
                    self.status_var.set(payload)
                elif kind == "done":
                    self._finish(payload)
                elif kind == "cancelled":
                    self._stopped("Scan stopped.")
                elif kind == "error":
                    self._stopped("Scan failed.")
                    messagebox.showerror("Scan failed", payload)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _stopped(self, text):
        self.progress.stop()
        self.status_var.set(text)
        self.worker = None
        self._update_buttons()

    # ------------------------------------------------------------- results --
    def _finish(self, result):
        self.result = result
        self.progress.stop()
        self.worker = None
        took = f" in {result.duration:.1f}s" if result.duration is not None else ""
        self.status_var.set(f"Finished{took}.")

        counts = ", ".join(f"{sev} {n}" for sev, n in result.counts().items())
        self.summary_var.set(f"{result.url}  |  {len(result)} suggestion(s)  |  "
                             f"risk points {result.risk_points}  |  {counts}")

        for s in result:                                  # most severe first
            row = self.tree.insert("", "end", values=(str(s.severity), str(s.confidence), s.title),
                                   tags=(str(s.severity),))
            self.row_to_finding[row] = s
        if not len(result):
            self._set_text(self.detail, "No suggestions were produced. See the Notes tab for anything "
                                        "that could not be checked.")
        else:
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)

        lines = []
        for key, value in result.info.items():
            if isinstance(value, (list, tuple)):
                value = "; ".join(str(v) for v in value) or "-"
            lines.append(f"{key.replace('_', ' '):<26}: {value}")
        self._set_text(self.info_box, "\n".join(lines))
        self._set_text(self.notes_box, "\n".join(f"- {n}" for n in result.notes) or "No notes.")

        self._handle_history(result)
        self._update_buttons()

    def _handle_history(self, result):
        if not self.hist_var.get():
            self._set_text(self.changes_box, "History is switched off. Tick the history box before "
                                             "scanning to compare scans over time.")
            return
        try:
            history = sc.ScanHistory(self.hist_path.get())
            previous = history.previous(result.url)
            if previous:
                text = str(sc.ScanDiff(previous, result))
            else:
                text = "No earlier scan of this address to compare with."
            history.add(result)
            text += f"\n\nThis scan was saved to {self.hist_path.get()}"
        except (sc.ScanError, OSError) as problem:
            text = f"History could not be used: {problem}"
        self._set_text(self.changes_box, text)

    def _show_detail(self, _event=None):
        selected = self.tree.selection()
        if not selected:
            return
        s = self.row_to_finding.get(selected[0])
        if s is None:
            return
        content = (f"{s.title}\n"
                   f"Severity: {s.severity}    Confidence: {s.confidence}    Area: {s.check}\n\n"
                   f"What was seen:\n{s.description}\n\n"
                   f"Evidence:\n{s.evidence or '-'}\n\n"
                   f"Recommended fix:\n{s.recommendation}")
        self._set_text(self.detail, content,
                       bold_prefixes=("What was seen:", "Evidence:", "Recommended fix:", s.title))

    # ---------------------------------------------------------------- save --
    def save_report(self):
        if self.result is None:
            return
        path = filedialog.asksaveasfilename(
            title="Save report", defaultextension=".html",
            filetypes=[("HTML report", "*.html"), ("Text report", "*.txt"),
                       ("JSON data", "*.json")])
        if not path:
            return
        try:
            sc.Reporter.for_path(path).save(self.result, path)
        except OSError as problem:
            messagebox.showerror("Could not save", str(problem))
            return
        self.status_var.set(f"Report saved to {path}")


def main():
    root = tk.Tk()
    root.title("Passive Website Checker")
    root.geometry("1000x760")
    root.minsize(820, 600)
    if sc is None:
        ttk.Label(root, padding=20, wraplength=520,
                  text="76_site_checker_v2.py was not found.\n\nPut it in the same folder as this file:\n"
                       + HERE).pack()
    else:
        SiteCheckerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
