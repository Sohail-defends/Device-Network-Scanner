import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import psutil
import socket
import sqlite3
import threading
import time
import csv
import os
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

# =========================================================
# DEVICE NETWORK SCANNER
# Engineered by Sohail Khan | SOC Analyst
# Version 1.0
# =========================================================

APP_NAME = "DEVICE NETWORK SCANNER"
DB_FILE = "network_scanner_history.db"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG = "#0b1120"
PANEL = "#111c2e"
CARD = "#172438"
ACCENT = "#38bdf8"
GREEN = "#22c55e"
RED = "#ef4444"
YELLOW = "#eab308"
TEXT = "#e5edf7"
MUTED = "#94a3b8"

executor = ThreadPoolExecutor(max_workers=8)
domain_cache = {}
domain_lock = threading.Lock()


# =========================================================
# DATABASE
# =========================================================

def init_database():
    with sqlite3.connect(DB_FILE) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                direction TEXT,
                process TEXT,
                pid TEXT,
                local_address TEXT,
                remote_address TEXT,
                domain TEXT,
                protocol TEXT,
                state TEXT,
                risk TEXT
            )
        """)


def save_history(rows):
    with sqlite3.connect(DB_FILE) as db:
        db.executemany("""
            INSERT INTO connections (
                timestamp, direction, process, pid,
                local_address, remote_address, domain,
                protocol, state, risk
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)


# =========================================================
# NETWORK ENGINE
# =========================================================

def resolve_domain(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Not resolved"


def request_domain(ip):
    with domain_lock:
        if ip not in domain_cache:
            domain_cache[ip] = "Resolving..."
            future = executor.submit(resolve_domain, ip)

            def completed(f):
                try:
                    result = f.result()
                except Exception:
                    result = "Not resolved"

                with domain_lock:
                    domain_cache[ip] = result

            future.add_done_callback(completed)

        return domain_cache[ip]


def get_local_ips():
    addresses = set()

    try:
        for interface_addresses in psutil.net_if_addrs().values():
            for address in interface_addresses:
                if address.family == socket.AF_INET:
                    addresses.add(address.address)
    except Exception:
        pass

    return addresses


def get_listening_ports():
    ports = set()

    try:
        for connection in psutil.net_connections(kind="inet"):
            if connection.status == psutil.CONN_LISTEN:
                if connection.laddr:
                    ports.add(connection.laddr.port)
    except Exception:
        pass

    return ports


def get_process_info(pid):
    if not pid:
        return "Unknown", "Unknown"

    try:
        process = psutil.Process(pid)
        return process.name(), process.exe() or "Access unavailable"
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Access unavailable", "Access unavailable"
    except Exception:
        return "Unknown", "Unknown"


def get_risk(ip, port, process):
    """Basic heuristic only, not a malware verdict."""

    try:
        address = ipaddress.ip_address(ip)

        if address.is_loopback or address.is_private or address.is_link_local:
            return "Normal"

        if port in (4444, 1337, 31337):
            return "Review"

        if port in (3389, 445, 23, 21):
            return "Review"

        if process.lower() in ("unknown", "access unavailable"):
            return "Review"

        return "Unclassified"

    except ValueError:
        return "Unclassified"


def collect_connections():
    results = []
    history = []

    local_ips = get_local_ips()
    listening_ports = get_listening_ports()

    try:
        connections = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        raise PermissionError(
            "Access denied. Try running the application as Administrator."
        )

    for conn in connections:

        if not conn.laddr:
            continue

        local_ip = conn.laddr.ip
        local_port = conn.laddr.port

        remote_ip = ""
        remote_port = ""

        if conn.raddr:
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port

        pid = conn.pid
        process, exe = get_process_info(pid)

        protocol = (
            "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        )

        state = conn.status or "N/A"

        # Listening sockets are shown separately.
        # They are not established inbound connections.
        if state == psutil.CONN_LISTEN:
            direction = "Listening"
        elif not remote_ip:
            direction = "Local / UDP"
        elif local_port in listening_ports:
            direction = "Likely Inbound"
        else:
            direction = "Likely Outbound"

        domain = (
            request_domain(remote_ip)
            if remote_ip else "N/A"
        )

        risk = (
            get_risk(remote_ip, remote_port, process)
            if remote_ip else "Normal"
        )

        local_address = f"{local_ip}:{local_port}"
        remote_address = (
            f"{remote_ip}:{remote_port}"
            if remote_ip else "N/A"
        )

        row = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "direction": direction,
            "process": process,
            "pid": str(pid or "N/A"),
            "local": local_address,
            "remote": remote_address,
            "domain": domain,
            "protocol": protocol,
            "state": state,
            "risk": risk,
            "exe": exe,
            "remote_ip": remote_ip,
            "remote_port": str(remote_port),
            "local_ip": local_ip,
            "local_port": str(local_port)
        }

        results.append(row)

        history.append((
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            direction,
            process,
            str(pid or "N/A"),
            local_address,
            remote_address,
            domain,
            protocol,
            state,
            risk
        ))

    return results, history


# =========================================================
# MAIN APPLICATION
# =========================================================

class NetworkScanner(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("Device Network Scanner | Sohail Khan")
        self.geometry("1450x900")
        self.minsize(1050, 650)
        self.configure(fg_color=BG)

        self.monitoring = False
        self.scan_running = False
        self.scan_interval = 2500

        self.all_rows = []
        self.visible_rows = []
        self.selected_row = None

        init_database()
        self.build_interface()

        self.protocol("WM_DELETE_WINDOW", self.close_app)

    # -----------------------------------------------------
    # INTERFACE
    # -----------------------------------------------------

    def build_interface(self):

        # Main vertical scrolling container
        self.main_scroll = ctk.CTkScrollableFrame(
            self,
            fg_color=BG,
            scrollbar_button_color=ACCENT,
            scrollbar_button_hover_color="#0ea5e9"
        )
        self.main_scroll.pack(fill="both", expand=True)

        self.build_header()
        self.build_statistics()
        self.build_controls()
        self.build_tabs()
        self.build_footer()

    def build_header(self):

        header = ctk.CTkFrame(
            self.main_scroll,
            fg_color=PANEL,
            corner_radius=12
        )
        header.pack(fill="x", padx=18, pady=(18, 12))

        title_frame = ctk.CTkFrame(
            header, fg_color="transparent"
        )
        title_frame.pack(
            side="left", padx=20, pady=18
        )

        ctk.CTkLabel(
            title_frame,
            text="DEVICE NETWORK SCANNER",
            font=("Segoe UI", 25, "bold"),
            text_color=ACCENT
        ).pack(anchor="w")

        ctk.CTkLabel(
            title_frame,
            text="HOST-BASED NETWORK INTELLIGENCE",
            font=("Segoe UI", 11),
            text_color=MUTED
        ).pack(anchor="w", pady=(4, 0))

        self.status_label = ctk.CTkLabel(
            header,
            text="● STOPPED",
            text_color=RED,
            font=("Segoe UI", 13, "bold")
        )
        self.status_label.pack(
            side="right", padx=25
        )

    def build_statistics(self):

        stats = ctk.CTkFrame(
            self.main_scroll,
            fg_color="transparent"
        )
        stats.pack(fill="x", padx=12, pady=5)

        self.stat_labels = {}

        items = [
            ("TOTAL CONNECTIONS", "total", ACCENT),
            ("INBOUND", "inbound", GREEN),
            ("OUTBOUND", "outbound", ACCENT),
            ("LISTENING PORTS", "listening", YELLOW),
            ("REVIEW REQUIRED", "review", RED)
        ]

        for title, key, color in items:

            card = ctk.CTkFrame(
                stats,
                fg_color=CARD,
                corner_radius=10
            )
            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=5,
                pady=8
            )

            ctk.CTkLabel(
                card,
                text=title,
                font=("Segoe UI", 10, "bold"),
                text_color=MUTED
            ).pack(pady=(13, 5))

            value = ctk.CTkLabel(
                card,
                text="0",
                font=("Segoe UI", 27, "bold"),
                text_color=color
            )
            value.pack(pady=(0, 13))

            self.stat_labels[key] = value

    def build_controls(self):

        controls = ctk.CTkFrame(
            self.main_scroll,
            fg_color=PANEL,
            corner_radius=10
        )
        controls.pack(
            fill="x", padx=18, pady=10
        )

        self.monitor_button = ctk.CTkButton(
            controls,
            text="▶ Start Monitoring",
            fg_color="#166534",
            hover_color="#15803d",
            command=self.toggle_monitoring,
            width=160
        )
        self.monitor_button.pack(
            side="left", padx=10, pady=14
        )

        ctk.CTkButton(
            controls,
            text="↻ Scan Now",
            command=self.manual_scan,
            width=120
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            controls,
            text="↓ Export CSV",
            fg_color="#334155",
            hover_color="#475569",
            command=self.export_csv,
            width=120
        ).pack(side="left", padx=5)

        ctk.CTkLabel(
            controls,
            text="Refresh:",
            text_color=MUTED
        ).pack(side="left", padx=(20, 5))

        self.interval_menu = ctk.CTkOptionMenu(
            controls,
            values=["2 seconds", "3 seconds", "5 seconds", "10 seconds"],
            command=self.change_interval,
            width=120
        )
        self.interval_menu.set("3 seconds")
        self.interval_menu.pack(side="left", padx=5)

        self.search_entry = ctk.CTkEntry(
            controls,
            placeholder_text="Search IP, domain or process...",
            width=240
        )
        self.search_entry.pack(
            side="right", padx=10
        )
        self.search_entry.bind(
            "<KeyRelease>", self.search_connections
        )

    def build_tabs(self):

        self.tabs = ctk.CTkTabview(
            self.main_scroll,
            fg_color=PANEL,
            segmented_button_selected_color="#0369a1",
            segmented_button_selected_hover_color="#0284c7"
        )
        self.tabs.pack(
            fill="both",
            expand=True,
            padx=18,
            pady=10
        )

        tab_names = [
            "Overview",
            "Inbound Traffic",
            "Outbound Traffic",
            "Process Monitor",
            "Security Alerts",
            "Investigation",
            "History & Reports"
        ]

        for name in tab_names:
            self.tabs.add(name)

        self.tables = {}

        self.create_table(
            "Overview",
            ["direction", "process", "pid", "local",
             "remote", "domain", "protocol", "state", "risk"]
        )

        self.create_table(
            "Inbound Traffic",
            ["process", "pid", "local", "remote",
             "domain", "protocol", "state", "risk"]
        )

        self.create_table(
            "Outbound Traffic",
            ["process", "pid", "local", "remote",
             "domain", "protocol", "state", "risk"]
        )

        self.create_table(
            "Process Monitor",
            ["process", "pid", "local", "remote",
             "protocol", "state"]
        )

        self.create_table(
            "Security Alerts",
            ["direction", "process", "remote",
             "domain", "protocol", "risk"]
        )

        self.create_investigation()
        self.create_history()

    # -----------------------------------------------------
    # TABLES WITH BOTH SCROLLBARS
    # -----------------------------------------------------

    def create_table(self, tab_name, columns):

        frame = self.tabs.tab(tab_name)

        label = ctk.CTkLabel(
            frame,
            text=tab_name.upper(),
            font=("Segoe UI", 16, "bold"),
            text_color=ACCENT
        )
        label.pack(anchor="w", padx=10, pady=10)

        table_container = tk.Frame(
            frame, bg=BG
        )
        table_container.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=8
        )

        tree = ttk.Treeview(
            table_container,
            columns=columns,
            show="headings",
            height=17,
            selectmode="browse"
        )

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#101b2d",
            foreground="#e5edf7",
            fieldbackground="#101b2d",
            rowheight=31,
            borderwidth=0,
            font=("Segoe UI", 10)
        )

        style.configure(
            "Treeview.Heading",
            background="#1e293b",
            foreground="#38bdf8",
            font=("Segoe UI", 10, "bold"),
            relief="flat"
        )

        style.map(
            "Treeview",
            background=[("selected", "#075985")],
            foreground=[("selected", "white")]
        )

        for col in columns:
            tree.heading(
                col,
                text=col.replace("_", " ").upper()
            )
            tree.column(
                col,
                width=160,
                minwidth=100,
                anchor="w",
                stretch=False
            )

        y_scroll = ttk.Scrollbar(
            table_container,
            orient="vertical",
            command=tree.yview
        )

        x_scroll = ttk.Scrollbar(
            table_container,
            orient="horizontal",
            command=tree.xview
        )

        tree.configure(
            yscrollcommand=y_scroll.set,
            xscrollcommand=x_scroll.set
        )

        tree.grid(
            row=0, column=0, sticky="nsew"
        )
        y_scroll.grid(
            row=0, column=1, sticky="ns"
        )
        x_scroll.grid(
            row=1, column=0, sticky="ew"
        )

        table_container.grid_rowconfigure(
            0, weight=1
        )
        table_container.grid_columnconfigure(
            0, weight=1
        )

        tree.tag_configure(
            "normal", foreground="#22c55e"
        )
        tree.tag_configure(
            "review", foreground="#eab308"
        )
        tree.tag_configure(
            "suspicious", foreground="#ef4444"
        )

        tree.bind(
            "<<TreeviewSelect>>",
            lambda event, t=tree: self.select_connection(t)
        )

        self.tables[tab_name] = (tree, columns)

    # -----------------------------------------------------
    # INVESTIGATION
    # -----------------------------------------------------

    def create_investigation(self):

        frame = self.tabs.tab("Investigation")

        ctk.CTkLabel(
            frame,
            text="CONNECTION INVESTIGATION",
            font=("Segoe UI", 17, "bold"),
            text_color=ACCENT
        ).pack(anchor="w", padx=15, pady=15)

        self.investigation_text = ctk.CTkTextbox(
            frame,
            height=420,
            fg_color="#0b1424",
            text_color=TEXT,
            font=("Consolas", 12),
            wrap="word"
        )
        self.investigation_text.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=10
        )

        self.investigation_text.insert(
            "end",
            "Select a connection from any traffic table "
            "to investigate it here."
        )
        self.investigation_text.configure(
            state="disabled"
        )

    # -----------------------------------------------------
    # HISTORY
    # -----------------------------------------------------

    def create_history(self):

        frame = self.tabs.tab("History & Reports")

        ctk.CTkLabel(
            frame,
            text="SCAN HISTORY",
            font=("Segoe UI", 17, "bold"),
            text_color=ACCENT
        ).pack(anchor="w", padx=10, pady=10)

        ctk.CTkButton(
            frame,
            text="Load Saved History",
            command=self.load_history
        ).pack(anchor="w", padx=10, pady=5)

        self.history_text = ctk.CTkTextbox(
            frame,
            height=400,
            font=("Consolas", 11),
            fg_color="#0b1424"
        )
        self.history_text.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

    # -----------------------------------------------------
    # FOOTER
    # -----------------------------------------------------

    def build_footer(self):

        footer = ctk.CTkFrame(
            self.main_scroll,
            fg_color=PANEL,
            corner_radius=8
        )
        footer.pack(
            fill="x", padx=18, pady=(5, 18)
        )

        ctk.CTkLabel(
            footer,
            text="DEVICE NETWORK SCANNER v1.0",
            font=("Segoe UI", 10, "bold"),
            text_color=ACCENT
        ).pack(side="left", padx=15, pady=12)

        ctk.CTkLabel(
            footer,
            text="Engineered by Sohail Khan | SOC Analyst",
            font=("Segoe UI", 11, "bold"),
            text_color=TEXT
        ).pack(side="right", padx=15, pady=12)

    # -----------------------------------------------------
    # SCANNING
    # -----------------------------------------------------

    def toggle_monitoring(self):

        if self.monitoring:
            self.monitoring = False
            self.monitor_button.configure(
                text="▶ Start Monitoring",
                fg_color="#166534"
            )
            self.status_label.configure(
                text="● STOPPED",
                text_color=RED
            )
        else:
            self.monitoring = True
            self.monitor_button.configure(
                text="■ Stop Monitoring",
                fg_color="#991b1b"
            )
            self.status_label.configure(
                text="● MONITORING",
                text_color=GREEN
            )

            self.start_scan()

    def manual_scan(self):

        if not self.scan_running:
            self.start_scan()

    def start_scan(self):

        if self.scan_running:
            return

        self.scan_running = True

        threading.Thread(
            target=self.scan_worker,
            daemon=True
        ).start()

    def scan_worker(self):

        try:
            rows, history = collect_connections()

            if history:
                save_history(history)

            self.after(
                0,
                lambda: self.update_dashboard(rows)
            )

        except PermissionError as error:
            self.after(
                0,
                lambda: messagebox.showwarning(
                    "Permission Required", str(error)
                )
            )

        except Exception as error:
            self.after(
                0,
                lambda: messagebox.showerror(
                    "Scanner Error", str(error)
                )
            )

        finally:
            self.scan_running = False

            if self.monitoring:
                self.after(
                    self.scan_interval,
                    self.start_scan
                )

    # -----------------------------------------------------
    # UPDATE DASHBOARD
    # -----------------------------------------------------

    def update_dashboard(self, rows):

        self.all_rows = rows

        inbound = [
            r for r in rows
            if r["direction"] == "Likely Inbound"
        ]

        outbound = [
            r for r in rows
            if r["direction"] == "Likely Outbound"
        ]

        listening = [
            r for r in rows
            if r["direction"] == "Listening"
        ]

        review = [
            r for r in rows
            if r["risk"] == "Review"
        ]

        self.stat_labels["total"].configure(
            text=str(len(rows))
        )
        self.stat_labels["inbound"].configure(
            text=str(len(inbound))
        )
        self.stat_labels["outbound"].configure(
            text=str(len(outbound))
        )
        self.stat_labels["listening"].configure(
            text=str(len(listening))
        )
        self.stat_labels["review"].configure(
            text=str(len(review))
        )

        self.refresh_table("Overview", rows)
        self.refresh_table(
            "Inbound Traffic", inbound
        )
        self.refresh_table(
            "Outbound Traffic", outbound
        )
        self.refresh_table(
            "Process Monitor", rows
        )
        self.refresh_table(
            "Security Alerts", review
        )

        self.visible_rows = rows

    def refresh_table(self, name, rows):

        tree, columns = self.tables[name]

        tree.delete(*tree.get_children())

        for row in rows:

            values = [
                row.get(col, "") for col in columns
            ]

            if row["risk"] == "Review":
                tag = "review"
            elif row["risk"] == "Normal":
                tag = "normal"
            else:
                tag = ""

            tree.insert(
                "",
                "end",
                values=values,
                tags=(tag,)
            )

    # -----------------------------------------------------
    # CONNECTION INVESTIGATION
    # -----------------------------------------------------

    def select_connection(self, tree):

        selection = tree.selection()

        if not selection:
            return

        values = tree.item(
            selection[0], "values"
        )

        if not values:
            return

        columns = list(tree["columns"])
        selected = dict(zip(columns, values))

        remote = selected.get("remote", "N/A")
        process = selected.get("process", "Unknown")
        pid = selected.get("pid", "N/A")

        match = None

        for row in self.all_rows:
            if (
                row["remote"] == remote
                and row["process"] == process
                and row["pid"] == pid
            ):
                match = row
                break

        if not match:
            return

        self.selected_row = match

        details = f"""
DEVICE NETWORK SCANNER
CONNECTION INVESTIGATION
{'=' * 55}

APPLICATION INFORMATION

Process Name       : {match['process']}
Process ID         : {match['pid']}
Executable Path    : {match['exe']}

CONNECTION INFORMATION

Direction          : {match['direction']}
Protocol           : {match['protocol']}
Connection State   : {match['state']}

LOCAL DEVICE

Local IP           : {match['local_ip']}
Local Port         : {match['local_port']}

REMOTE DEVICE

Remote IP          : {match['remote_ip']}
Remote Port        : {match['remote_port']}
Domain             : {match['domain']}

SECURITY ASSESSMENT

Risk Classification: {match['risk']}

OBSERVATION

This is a technical classification based on
available connection information.

A review classification does not prove malicious
activity. Further investigation is recommended.

{'=' * 55}
Engineered by Sohail Khan | SOC Analyst
"""

        self.investigation_text.configure(
            state="normal"
        )
        self.investigation_text.delete(
            "1.0", "end"
        )
        self.investigation_text.insert(
            "end", details
        )
        self.investigation_text.configure(
            state="disabled"
        )

        self.tabs.set("Investigation")

    # -----------------------------------------------------
    # SEARCH
    # -----------------------------------------------------

    def search_connections(self, event=None):

        query = self.search_entry.get().lower().strip()

        filtered = [
            row for row in self.all_rows
            if query in " ".join(
                str(value) for value in row.values()
            ).lower()
        ]

        self.refresh_table("Overview", filtered)

    # -----------------------------------------------------
    # SETTINGS
    # -----------------------------------------------------

    def change_interval(self, value):

        intervals = {
            "2 seconds": 2000,
            "3 seconds": 3000,
            "5 seconds": 5000,
            "10 seconds": 10000
        }

        self.scan_interval = intervals.get(
            value, 3000
        )

    # -----------------------------------------------------
    # EXPORT
    # -----------------------------------------------------

    def export_csv(self):

        if not self.all_rows:
            messagebox.showinfo(
                "No Data",
                "Run a scan before exporting."
            )
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="Network_Scan_Report.csv"
        )

        if not path:
            return

        fields = [
            "time", "direction", "process", "pid",
            "local", "remote", "domain",
            "protocol", "state", "risk", "exe"
        ]

        try:
            with open(
                path, "w", newline="", encoding="utf-8-sig"
            ) as file:

                writer = csv.DictWriter(
                    file, fieldnames=fields
                )
                writer.writeheader()

                for row in self.all_rows:
                    writer.writerow({
                        field: row.get(field, "")
                        for field in fields
                    })

            messagebox.showinfo(
                "Export Complete",
                f"Report saved successfully:\n{path}"
            )

        except Exception as error:
            messagebox.showerror(
                "Export Error", str(error)
            )

    # -----------------------------------------------------
    # HISTORY
    # -----------------------------------------------------

    def load_history(self):

        with sqlite3.connect(DB_FILE) as db:
            records = db.execute("""
                SELECT timestamp, direction, process,
                       remote_address, domain, risk
                FROM connections
                ORDER BY id DESC
                LIMIT 200
            """).fetchall()

        self.history_text.delete("1.0", "end")

        if not records:
            self.history_text.insert(
                "end", "No saved history available."
            )
            return

        for record in records:
            timestamp, direction, process, remote, domain, risk = record

            self.history_text.insert(
                "end",
                f"""
Time      : {timestamp}
Direction : {direction}
Process   : {process}
Remote    : {remote}
Domain    : {domain}
Risk      : {risk}
{'-' * 45}
"""
            )

    # -----------------------------------------------------
    # CLOSE
    # -----------------------------------------------------

    def close_app(self):

        self.monitoring = False
        executor.shutdown(
            wait=False, cancel_futures=True
        )
        self.destroy()


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":
    app = NetworkScanner()
    app.mainloop()

