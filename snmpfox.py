#!/usr/local/bin/python3
"""
SNMPFox — SNMP Trap Receiver Desktop Application

Launches snmptrapd as a subprocess, displays traps in a tkinter GUI
with color-coded severity, and fires desktop notifications.

Requires: sudo (port 162 is privileged), net-snmp, notify-send
Launch via: sudo ./snmpfox.sh
"""

import os
import sys
import signal
import subprocess
import threading
import queue
import re
import tkinter as tk
from tkinter import filedialog, scrolledtext
from datetime import datetime


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SNMPTRAPD_BIN = "/usr/local/sbin/snmptrapd"
NOTIFY_SEND_BIN = "/usr/local/bin/notify-send"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONF_FILE = os.path.join(APP_DIR, "snmptrapd.conf")
POLL_INTERVAL_MS = 100  # how often the GUI checks the trap queue

# Severity keyword mapping (lowercased patterns -> severity level)
SEVERITY_CRITICAL = {"failure", "critical", "error", "fault", "failed", "fatal"}
SEVERITY_WARNING = {"caution", "warning", "degraded", "warn"}
SEVERITY_OK = {"restored", "ok", "informational", "normal", "cleared"}

# Dark theme colors
BG_COLOR = "#1e1e2e"
FG_COLOR = "#cdd6f4"
TEXT_BG = "#181825"
BUTTON_BG = "#313244"
BUTTON_FG = "#cdd6f4"
STATUS_BG = "#11111b"
STATUS_FG = "#a6adc8"
COLOR_CRITICAL = "#f38ba8"
COLOR_WARNING = "#fab387"
COLOR_OK = "#a6e3a1"
COLOR_DEFAULT = "#cdd6f4"
COLOR_TIMESTAMP = "#89b4fa"
HIGHLIGHT_BG = "#45475a"


# ---------------------------------------------------------------------------
# Trap parser
# ---------------------------------------------------------------------------

# Matches the timestamp+source header line that starts each trap block
# Example: 2026-04-03 19:07:02 UDP: [192.168.1.50]:62709->[0.0.0.0]:0 ...
# Non-greedy .*? so we capture the FIRST IP (source), not the last (destination)
TRAP_HEADER_RE = re.compile(r'^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+.*?\[(\d+\.\d+\.\d+\.\d+)\]')


def classify_severity(text):
    """Return (severity_label, color) based on keywords in the trap text."""
    lower = text.lower()
    for kw in SEVERITY_CRITICAL:
        if kw in lower:
            return "Critical", COLOR_CRITICAL
    for kw in SEVERITY_WARNING:
        if kw in lower:
            return "Warning", COLOR_WARNING
    for kw in SEVERITY_OK:
        if kw in lower:
            return "Informational", COLOR_OK
    return "Notice", COLOR_DEFAULT


def parse_trap_block(header_line, varbind_lines):
    """Parse a trap header + varbind lines into a structured dict.

    Actual snmptrapd -Lo output format:
        2026-04-03 19:07:02 UDP: [192.168.1.50]:62709->[0.0.0.0]:0 ...:
        DISMAN-EVENT-MIB::sysUpTimeInstance = Timeticks: (5469260) 15:11:32.60
        SNMPv2-MIB::snmpTrapOID.0 = OID: SNMPv2-SMI::enterprises.232.0.3035
        SNMPv2-SMI::enterprises.232.11.2.11.1.0 = STRING: "Test trap from tiger"
    """
    # Parse header for timestamp and source IP
    m = TRAP_HEADER_RE.match(header_line)
    if m:
        raw_ts = m.group(1)
        source = m.group(2)
        # Reformat timestamp to our short format
        try:
            dt = datetime.strptime(raw_ts, "%Y-%m-%d %H:%M:%S")
            timestamp = dt.strftime("%m/%d %H:%M:%S")
        except ValueError:
            timestamp = datetime.now().strftime("%m/%d %H:%M:%S")
    else:
        timestamp = datetime.now().strftime("%m/%d %H:%M:%S")
        source = "unknown"

    oid = ""
    varbinds = []

    # snmptrapd may put all varbinds on one line separated by tabs
    # Split each line on tabs first, then process each piece
    all_pieces = []
    for line in varbind_lines:
        pieces = re.split(r'\t+', line)
        for p in pieces:
            s = p.strip()
            if s:
                all_pieces.append(s)

    for piece in all_pieces:
        # Trap OID line
        if "snmpTrapOID" in piece:
            parts = piece.split("=", 1)
            if len(parts) == 2:
                oid = parts[1].strip()
                if oid.startswith("OID:"):
                    oid = oid[4:].strip()
            continue

        # sysUpTimeInstance — skip, not useful for display
        if "sysUpTimeInstance" in piece:
            continue

        # Everything else is a varbind — extract just the value part
        if "=" in piece:
            name_part, val_part = piece.split("=", 1)
            varbinds.append(val_part.strip())
        else:
            varbinds.append(piece)

    # Build the full text for severity classification
    full_text = " ".join([oid] + varbinds)
    severity_label, severity_color = classify_severity(full_text)

    # Build display summary
    summary_parts = []
    if oid:
        summary_parts.append(f"Trap OID: {oid}")
    for vb in varbinds:
        summary_parts.append(vb)
    summary = "\n   ".join(summary_parts) if summary_parts else "(no details)"

    return {
        "timestamp": timestamp,
        "source": source,
        "summary": summary,
        "severity_label": severity_label,
        "severity_color": severity_color,
        "full_text": full_text,
    }


# ---------------------------------------------------------------------------
# snmptrapd subprocess manager
# ---------------------------------------------------------------------------

class TrapReceiver:
    """Manages the snmptrapd subprocess and feeds parsed traps into a queue."""

    def __init__(self, trap_queue):
        self.trap_queue = trap_queue
        self.process = None
        self.reader_thread = None
        self.running = False

    def start(self):
        """Launch snmptrapd and start the reader thread."""
        if self.process and self.process.poll() is None:
            return  # already running

        cmd = [
            SNMPTRAPD_BIN,
            "-f",           # foreground (don't daemonize)
            "-Lo",          # log to stdout
            "-n",           # don't translate addresses to hostnames
            "-C",           # don't read default config files
            "-c", CONF_FILE,
        ]

        try:
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,  # line-buffered
            )
        except FileNotFoundError:
            self.trap_queue.put({
                "timestamp": datetime.now().strftime("%m/%d %H:%M:%S"),
                "source": "SNMPFox",
                "summary": f"ERROR: snmptrapd not found at {SNMPTRAPD_BIN}",
                "severity_label": "Critical",
                "severity_color": COLOR_CRITICAL,
                "full_text": "snmptrapd not found",
            })
            return
        except PermissionError:
            self.trap_queue.put({
                "timestamp": datetime.now().strftime("%m/%d %H:%M:%S"),
                "source": "SNMPFox",
                "summary": "ERROR: Permission denied. Run with sudo.",
                "severity_label": "Critical",
                "severity_color": COLOR_CRITICAL,
                "full_text": "permission denied",
            })
            return

        self.running = True
        self.reader_thread = threading.Thread(target=self._read_output, daemon=True)
        self.reader_thread.start()

    def _read_output(self):
        """Read snmptrapd stdout, split on timestamp headers, parse and enqueue.

        Each trap starts with a timestamp line like:
            2026-04-03 19:07:02 UDP: [192.168.1.50]:62709->[0.0.0.0]:0 ...
        Varbind lines follow until the next timestamp line.
        """
        header = None
        varbind_lines = []

        for line in self.process.stdout:
            if not self.running:
                break

            stripped = line.rstrip("\n")
            if not stripped:
                continue

            # Is this a new trap header?
            if TRAP_HEADER_RE.match(stripped):
                # Flush previous trap if we have one
                if header is not None:
                    trap = parse_trap_block(header, varbind_lines)
                    if trap:
                        self.trap_queue.put(trap)
                header = stripped
                varbind_lines = []
            elif header is not None:
                # Accumulate varbind lines for current trap
                varbind_lines.append(stripped)
            # else: skip lines before first trap (e.g. "NET-SNMP version ...")

        # Flush last trap
        if header is not None:
            trap = parse_trap_block(header, varbind_lines)
            if trap:
                self.trap_queue.put(trap)

    def stop(self):
        """Terminate the snmptrapd subprocess."""
        self.running = False
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


# ---------------------------------------------------------------------------
# Desktop notifications
# ---------------------------------------------------------------------------

def send_notification(trap):
    """Fire a desktop notification via notify-send."""
    title = f"SNMPFox: {trap['severity_label']}"
    body = f"{trap['source']}\n{trap['summary'][:200]}"
    try:
        # notify-send needs DISPLAY and DBUS for the desktop session.
        # When running under sudo, these may not be inherited.
        env = os.environ.copy()
        # Ensure DISPLAY is set (X11)
        if "DISPLAY" not in env:
            env["DISPLAY"] = ":0"
        # Try to find DBUS address if missing
        if "DBUS_SESSION_BUS_ADDRESS" not in env:
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/tmp/dbus-session-bus-address"

        urgency = "critical" if trap["severity_color"] == COLOR_CRITICAL else \
                  "normal" if trap["severity_color"] == COLOR_WARNING else "low"

        subprocess.Popen(
            [NOTIFY_SEND_BIN, "-u", urgency, "-t", "10000", title, body],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass  # notifications are best-effort


# ---------------------------------------------------------------------------
# GUI Application
# ---------------------------------------------------------------------------

class SNMPFoxApp:
    """Main tkinter application window."""

    def __init__(self):
        self.trap_queue = queue.Queue()
        self.receiver = TrapReceiver(self.trap_queue)
        self.trap_count = 0
        self.all_traps = []  # for Save Log

        self._build_gui()
        self._setup_tags()

    def _build_gui(self):
        self.root = tk.Tk()
        self.root.title("SNMPFox \u2014 SNMP Trap Monitor")
        self.root.geometry("720x520")
        self.root.minsize(500, 350)
        self.root.configure(bg=BG_COLOR)
        self.root.protocol("WM_DELETE_WINDOW", self._on_quit)

        # Handle SIGTERM/SIGINT gracefully
        signal.signal(signal.SIGTERM, lambda *_: self._on_quit())
        signal.signal(signal.SIGINT, lambda *_: self._on_quit())

        # --- Log area ---
        log_frame = tk.Frame(self.root, bg=BG_COLOR)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=(8, 4))

        self.log_text = tk.Text(
            log_frame,
            bg=TEXT_BG,
            fg=FG_COLOR,
            font=("Courier", 11),
            wrap=tk.WORD,
            state=tk.DISABLED,
            cursor="arrow",
            insertbackground=FG_COLOR,
            selectbackground=HIGHLIGHT_BG,
            selectforeground=FG_COLOR,
            borderwidth=1,
            relief=tk.SOLID,
            highlightthickness=0,
        )

        scrollbar = tk.Scrollbar(log_frame, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # --- Button bar ---
        btn_frame = tk.Frame(self.root, bg=BG_COLOR)
        btn_frame.pack(fill=tk.X, padx=8, pady=(4, 2))

        btn_style = {
            "bg": BUTTON_BG,
            "fg": BUTTON_FG,
            "activebackground": HIGHLIGHT_BG,
            "activeforeground": BUTTON_FG,
            "relief": tk.FLAT,
            "padx": 14,
            "pady": 4,
            "font": ("Helvetica", 10),
            "cursor": "hand2",
        }

        tk.Button(btn_frame, text="Clear Log", command=self._clear_log, **btn_style).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(btn_frame, text="Save Log", command=self._save_log, **btn_style).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(btn_frame, text="Test Trap", command=self._inject_test_trap, **btn_style).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(btn_frame, text="Quit", command=self._on_quit, **btn_style).pack(side=tk.RIGHT)

        # --- Status bar ---
        status_frame = tk.Frame(self.root, bg=STATUS_BG, height=28)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM, padx=0, pady=0)
        status_frame.pack_propagate(False)

        self.status_indicator = tk.Label(
            status_frame,
            text="\u25cf",
            fg="#a6e3a1",
            bg=STATUS_BG,
            font=("Helvetica", 12),
        )
        self.status_indicator.pack(side=tk.LEFT, padx=(8, 4))

        self.status_label = tk.Label(
            status_frame,
            text="Starting...",
            fg=STATUS_FG,
            bg=STATUS_BG,
            font=("Helvetica", 10),
            anchor=tk.W,
        )
        self.status_label.pack(side=tk.LEFT)

        self.trap_count_label = tk.Label(
            status_frame,
            text="Traps received: 0",
            fg=STATUS_FG,
            bg=STATUS_BG,
            font=("Helvetica", 10),
            anchor=tk.E,
        )
        self.trap_count_label.pack(side=tk.RIGHT, padx=(0, 8))

    def _setup_tags(self):
        """Configure text tags for color-coded output."""
        self.log_text.tag_configure("timestamp", foreground=COLOR_TIMESTAMP)
        self.log_text.tag_configure("critical", foreground=COLOR_CRITICAL)
        self.log_text.tag_configure("warning", foreground=COLOR_WARNING)
        self.log_text.tag_configure("ok", foreground=COLOR_OK)
        self.log_text.tag_configure("default", foreground=COLOR_DEFAULT)
        self.log_text.tag_configure("separator", foreground="#45475a")

    def _get_severity_tag(self, color):
        if color == COLOR_CRITICAL:
            return "critical"
        elif color == COLOR_WARNING:
            return "warning"
        elif color == COLOR_OK:
            return "ok"
        return "default"

    def _append_trap(self, trap):
        """Add a formatted trap entry to the log text widget."""
        self.log_text.configure(state=tk.NORMAL)

        tag = self._get_severity_tag(trap["severity_color"])

        # Timestamp + source header
        self.log_text.insert(tk.END, f"  {trap['timestamp']}  ", "timestamp")
        self.log_text.insert(tk.END, f"{trap['source']}\n", tag)

        # Summary lines
        for line in trap["summary"].split("\n"):
            self.log_text.insert(tk.END, f"    {line}\n", tag)

        # Severity label
        self.log_text.insert(tk.END, f"    Severity: {trap['severity_label']}\n", tag)

        # Separator
        self.log_text.insert(tk.END, f"  {'─' * 60}\n", "separator")

        self.log_text.configure(state=tk.DISABLED)
        self.log_text.see(tk.END)

    def _poll_queue(self):
        """Check for new traps from the receiver thread."""
        try:
            while True:
                trap = self.trap_queue.get_nowait()
                self.trap_count += 1
                self.all_traps.append(trap)
                self._append_trap(trap)
                self.trap_count_label.configure(text=f"Traps received: {self.trap_count}")
                send_notification(trap)
        except queue.Empty:
            pass

        # Check if snmptrapd is still alive
        if self.receiver.process and self.receiver.process.poll() is not None:
            self.status_label.configure(text="snmptrapd exited unexpectedly")
            self.status_indicator.configure(fg=COLOR_CRITICAL)
        else:
            self.status_label.configure(text="Listening on UDP 162")

        self.root.after(POLL_INTERVAL_MS, self._poll_queue)

    def _clear_log(self):
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state=tk.DISABLED)
        self.trap_count = 0
        self.all_traps.clear()
        self.trap_count_label.configure(text="Traps received: 0")

    def _save_log(self):
        default_name = f"snmpfox_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        filepath = filedialog.asksaveasfilename(
            defaultextension=".log",
            initialfile=default_name,
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not filepath:
            return

        with open(filepath, "w") as f:
            f.write(f"SNMPFox Trap Log — saved {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 65 + "\n\n")
            for trap in self.all_traps:
                f.write(f"  {trap['timestamp']}  {trap['source']}\n")
                for line in trap["summary"].split("\n"):
                    f.write(f"    {line}\n")
                f.write(f"    Severity: {trap['severity_label']}\n")
                f.write(f"  {'─' * 60}\n")

    def _inject_test_trap(self):
        """Insert a fake trap for UI testing (no network needed)."""
        test_trap = {
            "timestamp": datetime.now().strftime("%m/%d %H:%M:%S"),
            "source": "127.0.0.1",
            "summary": "Test trap — SNMPFox is working correctly",
            "severity_label": "Informational",
            "severity_color": COLOR_OK,
            "full_text": "test informational",
        }
        self.trap_queue.put(test_trap)

    def _on_quit(self):
        self.receiver.stop()
        self.root.destroy()

    def run(self):
        """Start the receiver and enter the tkinter main loop."""
        # Show startup message in the log
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"  {datetime.now().strftime('%m/%d %H:%M:%S')}  ", "timestamp")
        self.log_text.insert(tk.END, "SNMPFox started\n", "ok")
        self.log_text.insert(tk.END, f"    Listening for SNMP traps on UDP port 162\n", "default")
        self.log_text.insert(tk.END, f"    Config: {CONF_FILE}\n", "default")
        self.log_text.insert(tk.END, f"  {'─' * 60}\n", "separator")
        self.log_text.configure(state=tk.DISABLED)

        self.receiver.start()
        self.root.after(POLL_INTERVAL_MS, self._poll_queue)
        self.root.mainloop()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def kill_stale_snmptrapd():
    """Kill any existing snmptrapd processes hogging port 162."""
    try:
        result = subprocess.run(
            ["sockstat", "-4", "-l", "-p", "162", "-P", "udp"],
            capture_output=True, text=True, timeout=5,
        )
        for line in result.stdout.strip().splitlines()[1:]:  # skip header
            parts = line.split()
            if len(parts) >= 3:
                pid = parts[2]
                try:
                    os.kill(int(pid), signal.SIGTERM)
                    print(f"Killed stale process on port 162 (PID {pid})")
                except (ProcessLookupError, ValueError):
                    pass
    except (FileNotFoundError, subprocess.TimeoutExpired):
        # sockstat not available — try killall as fallback
        subprocess.run(["killall", "-q", "snmptrapd"],
                       capture_output=True, timeout=5)


def main():
    # Check for root (port 162 requires it)
    if os.geteuid() != 0:
        print("SNMPFox requires root privileges to bind UDP port 162.")
        print("Run as root:  su -m  then  python3 snmpfox.py")
        sys.exit(1)

    # Verify snmptrapd exists
    if not os.path.isfile(SNMPTRAPD_BIN):
        print(f"snmptrapd not found at {SNMPTRAPD_BIN}")
        print("Install net-snmp: sudo pkg install net-snmp")
        sys.exit(1)

    # Verify config exists
    if not os.path.isfile(CONF_FILE):
        print(f"Config file not found: {CONF_FILE}")
        print("Expected snmptrapd.conf in the same directory as snmpfox.py")
        sys.exit(1)

    # Kill any stale snmptrapd holding port 162
    kill_stale_snmptrapd()

    app = SNMPFoxApp()
    app.run()


if __name__ == "__main__":
    main()
