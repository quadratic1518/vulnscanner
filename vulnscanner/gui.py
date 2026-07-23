"""
Tkinter GUI front-end. Styled to echo the infographic: dark background,
purple accents, color-coded severity badges.

Scanning runs on a background thread so the UI never freezes; results are
pushed back to the main thread via a thread-safe queue.
"""

from __future__ import annotations
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from .engine import run_full_scan, VulnScanResult
from .report import generate
from .risk import Severity, SEVERITY_COLORS
from .scanner import NmapNotFoundError

BG = "#0b0b12"
PANEL = "#15151f"
BORDER = "#3a2a5c"
PURPLE = "#8b5cf6"
PURPLE_DARK = "#6d28d9"
TEXT = "#eaeaf2"
MUTED = "#9a9ab0"

SEVERITY_TAGS = {
    Severity.CRITICAL: ("CRITICAL", "#E53935"),
    Severity.HIGH: ("HIGH", "#FB8C00"),
    Severity.MEDIUM: ("MEDIUM", "#F4B400"),
    Severity.LOW: ("LOW", "#43A047"),
    Severity.INFO: ("INFO", "#1E88E5"),
}


class VulnScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Vulnerability Scanner")
        self.geometry("980x680")
        self.configure(bg=BG)
        self.minsize(820, 560)

        self._result: VulnScanResult | None = None
        self._queue: queue.Queue = queue.Queue()
        self._scan_thread: threading.Thread | None = None

        self._build_style()
        self._build_layout()
        self.after(100, self._poll_queue)

    # ------------------------------------------------------------------ UI
    def _build_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=BG, foreground=PURPLE,
                        font=("Segoe UI", 20, "bold"))
        style.configure("TEntry", fieldbackground=PANEL, foreground=TEXT,
                        insertcolor=TEXT, bordercolor=BORDER)
        style.configure("TButton", background=PURPLE, foreground="#ffffff",
                        font=("Segoe UI", 10, "bold"), padding=8, borderwidth=0)
        style.map("TButton", background=[("active", PURPLE_DARK)])
        style.configure("Stat.TLabel", background=PANEL, foreground=TEXT,
                        font=("Segoe UI", 16, "bold"))
        style.configure("StatCaption.TLabel", background=PANEL, foreground=MUTED,
                        font=("Segoe UI", 8))

        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=26, borderwidth=0, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background="#1e1430", foreground=PURPLE,
                        font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", PURPLE_DARK)])

    def _build_layout(self):
        header = ttk.Frame(self, style="TFrame")
        header.pack(fill="x", padx=20, pady=(18, 10))
        ttk.Label(header, text="VULNERABILITY SCANNER", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Identify, evaluate, and report security vulnerabilities.",
                 style="Muted.TLabel").pack(anchor="w")

        # --- input row ---------------------------------------------------
        form = ttk.Frame(self, style="TFrame")
        form.pack(fill="x", padx=20, pady=6)

        ttk.Label(form, text="Target").grid(row=0, column=0, sticky="w")
        self.target_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(form, textvariable=self.target_var, width=24).grid(row=1, column=0, padx=(0, 12))

        ttk.Label(form, text="Ports").grid(row=0, column=1, sticky="w")
        self.ports_var = tk.StringVar(value="1-1024")
        ttk.Entry(form, textvariable=self.ports_var, width=14).grid(row=1, column=1, padx=(0, 12))

        ttk.Label(form, text="NVD API Key (optional)").grid(row=0, column=2, sticky="w")
        self.api_key_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.api_key_var, width=24, show="*").grid(
            row=1, column=2, padx=(0, 12))

        self.cve_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(form, text="Look up CVEs (NVD)", variable=self.cve_var).grid(
            row=1, column=3, padx=(0, 12))

        self.scan_btn = ttk.Button(form, text="Run Scan", command=self._on_scan_clicked)
        self.scan_btn.grid(row=1, column=4, padx=(0, 6))

        self.export_btn = ttk.Button(form, text="Export Report", command=self._on_export_clicked,
                                     state="disabled")
        self.export_btn.grid(row=1, column=5)

        # --- summary stat cards -------------------------------------------
        self.stats_frame = ttk.Frame(self, style="TFrame")
        self.stats_frame.pack(fill="x", padx=20, pady=(14, 6))
        self._stat_labels: dict[str, ttk.Label] = {}
        self._build_stat_cards()

        # --- status line ---------------------------------------------------
        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(self, textvariable=self.status_var, style="Muted.TLabel").pack(
            anchor="w", padx=22, pady=(0, 4))

        # --- findings table -------------------------------------------------
        table_frame = ttk.Frame(self, style="TFrame")
        table_frame.pack(fill="both", expand=True, padx=20, pady=(0, 18))

        columns = ("host", "port", "service", "severity", "cve", "cvss", "vuln")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        headings = {
            "host": ("Host", 110), "port": ("Port", 70), "service": ("Service", 80),
            "severity": ("Severity", 90), "cve": ("CVE ID", 130), "cvss": ("CVSS", 55),
            "vuln": ("Vulnerability", 320),
        }
        for col, (label, width) in headings.items():
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor="w")

        for sev, (_, color) in SEVERITY_TAGS.items():
            self.tree.tag_configure(sev.value, foreground=color)

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.tree.bind("<<TreeviewSelect>>", self._on_select_finding)

        # --- remediation panel ----------------------------------------------
        self.detail_frame = ttk.Frame(self, style="Panel.TFrame")
        self.detail_frame.pack(fill="x", padx=20, pady=(0, 18))
        self.detail_text = tk.Text(self.detail_frame, height=5, bg=PANEL, fg=TEXT,
                                   wrap="word", relief="flat", font=("Segoe UI", 9),
                                   padx=10, pady=8)
        self.detail_text.pack(fill="x")
        self.detail_text.insert("1.0", "Select a finding above to see remediation steps.")
        self.detail_text.configure(state="disabled")

    def _build_stat_cards(self):
        for widget in self.stats_frame.winfo_children():
            widget.destroy()
        self._stat_labels.clear()
        labels = [("Total", TEXT), ("Critical", "#E53935"), ("High", "#FB8C00"),
                 ("Medium", "#F4B400"), ("Low", "#43A047"), ("Info", "#1E88E5")]
        for name, color in labels:
            card = tk.Frame(self.stats_frame, bg=PANEL, highlightbackground=BORDER,
                            highlightthickness=1)
            card.pack(side="left", padx=(0, 10), ipadx=14, ipady=8)
            num = ttk.Label(card, text="0", style="Stat.TLabel", foreground=color)
            num.pack()
            ttk.Label(card, text=name.upper(), style="StatCaption.TLabel").pack()
            self._stat_labels[name.lower()] = num

    # -------------------------------------------------------------- actions
    def _on_scan_clicked(self):
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("Missing target", "Please enter a target IP, hostname, or CIDR range.")
            return

        self.scan_btn.configure(state="disabled")
        self.export_btn.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.status_var.set("Starting scan...")

        self._scan_thread = threading.Thread(
            target=self._run_scan_worker,
            args=(target, self.ports_var.get().strip() or "1-1024",
                 self.cve_var.get(), self.api_key_var.get().strip() or None),
            daemon=True,
        )
        self._scan_thread.start()

    def _run_scan_worker(self, target, ports, lookup_cves, api_key):
        def progress(msg: str):
            self._queue.put(("progress", msg))
        try:
            result = run_full_scan(
                target=target, ports=ports, nvd_api_key=api_key,
                lookup_cves=lookup_cves, on_progress=progress,
            )
            self._queue.put(("done", result))
        except NmapNotFoundError as exc:
            self._queue.put(("error", str(exc)))
        except Exception as exc:
            self._queue.put(("error", f"Scan failed: {exc}"))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "progress":
                    self.status_var.set(payload)
                elif kind == "done":
                    self._on_scan_complete(payload)
                elif kind == "error":
                    self.status_var.set("Error.")
                    self.scan_btn.configure(state="normal")
                    messagebox.showerror("Scan error", payload)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _on_scan_complete(self, result: VulnScanResult):
        self._result = result
        self.scan_btn.configure(state="normal")
        self.export_btn.configure(state="normal" if result.findings else "disabled")

        summary = result.summary
        self._stat_labels["total"].configure(text=str(summary.total))
        self._stat_labels["critical"].configure(text=str(summary.critical))
        self._stat_labels["high"].configure(text=str(summary.high))
        self._stat_labels["medium"].configure(text=str(summary.medium))
        self._stat_labels["low"].configure(text=str(summary.low))
        self._stat_labels["info"].configure(text=str(summary.info))

        for finding in result.sorted_findings():
            self.tree.insert("", "end", values=(
                finding.host, f"{finding.port}/{finding.protocol}", finding.service,
                finding.severity_label, finding.cve_id or "-",
                finding.cvss_score if finding.cvss_score is not None else "-",
                finding.vulnerability,
            ), tags=(finding.severity.value,))

        self.status_var.set(
            f"Done. {len(result.hosts_up)} host(s) up, {summary.total} finding(s)."
        )

    def _on_select_finding(self, _event):
        if not self._result:
            return
        selected = self.tree.selection()
        if not selected:
            return
        idx = self.tree.index(selected[0])
        finding = self._result.sorted_findings()[idx]
        steps = "\n".join(f"- {s}" for s in finding.remediation.all_steps())
        text = f"{finding.host}:{finding.port} ({finding.service}) - Remediation:\n{steps}"
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", text)
        self.detail_text.configure(state="disabled")

    def _on_export_clicked(self):
        if not self._result:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML report", "*.html"), ("CSV report", "*.csv"), ("PDF report", "*.pdf")],
        )
        if not path:
            return
        fmt = path.rsplit(".", 1)[-1].lower()
        try:
            generate(self._result, path, fmt)
            messagebox.showinfo("Report saved", f"Report written to:\n{path}")
        except Exception as exc:
            messagebox.showerror("Export failed", str(exc))


def main():
    app = VulnScannerGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
