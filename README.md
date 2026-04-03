# SNMPFox

A lightweight SNMP trap receiver with a dark-themed tkinter GUI and desktop notifications. Built for monitoring HP ProLiant iLO alerts on a FreeBSD/GhostBSD desktop.

![Python](https://img.shields.io/badge/Python-3.9+-blue) ![Platform](https://img.shields.io/badge/Platform-FreeBSD%20%7C%20GhostBSD-red) ![Dependencies](https://img.shields.io/badge/Dependencies-zero-green)

## What It Does

SNMPFox launches `snmptrapd` (from net-snmp) as a child process, parses incoming SNMP traps, and displays them in a color-coded scrollable log. Desktop notifications fire on each trap via `notify-send`.

```
┌─────────────────────────────────────────────┐
│  SNMPFox — SNMP Trap Monitor          [─][×]│
├─────────────────────────────────────────────┤
│  04/03 02:14:05  192.168.1.50               │
│    Trap: Server reset                       │
│    Severity: Caution                        │
│                                             │
│  04/03 02:14:11  192.168.1.50               │
│    Trap: Power restored                     │
│    Severity: Informational                  │
├─────────────────────────────────────────────┤
│ [Clear Log]  [Save Log]  [Test Trap] [Quit] │
│ ● Listening on UDP 162    Traps received: 2 │
└─────────────────────────────────────────────┘
```

## Features

- **Zero external Python dependencies** — uses only tkinter, subprocess, threading, and queue from the standard library
- **Dark theme** (Catppuccin Mocha palette) — easy on the eyes for a monitoring tool
- **Color-coded severity** — red (critical/failure/error), orange (warning/caution/degraded), green (informational/restored/ok)
- **Desktop notifications** via `notify-send` with mapped urgency levels
- **Auto-cleanup** — kills stale `snmptrapd` processes on port 162 before starting
- **Self-contained** — snmptrapd runs as a child process; closing the app cleans up everything
- **Save Log** — exports trap history to a timestamped file
- **Test Trap** button — verify the UI without sending network traffic

## Requirements

- **Python 3.9+** with tkinter (included in FreeBSD/GhostBSD Python packages)
- **net-snmp** — provides `snmptrapd` (`pkg install net-snmp`)
- **notify-send** — desktop notifications (`pkg install libnotify`)
- **Root access** — UDP port 162 is privileged

## Installation

```bash
git clone https://github.com/yourusername/snmpfox.git
cd snmpfox
chmod +x snmpfox.sh snmpfox.py
```

### Passwordless launch (recommended)

Create a sudoers rule so the launcher doesn't prompt for a password:

```bash
# As root:
cat > /usr/local/etc/sudoers.d/snmpfox << 'EOF'
your_username ALL=(root) NOPASSWD: /usr/local/bin/python3 /path/to/snmpfox.py
EOF
chmod 0440 /usr/local/etc/sudoers.d/snmpfox
visudo -cf /usr/local/etc/sudoers.d/snmpfox   # validate syntax
```

## Usage

```bash
# Standard launch (backgrounds itself, frees your terminal)
./snmpfox.sh

# Or run directly as root
sudo python3 snmpfox.py
```

### Sending a test trap

From any machine with net-snmp installed:

```bash
snmptrap -v 2c -c public <ghostbsd-ip> '' \
  .1.3.6.1.4.1.232.0.3035 \
  .1.3.6.1.4.1.232.11.2.11.1.0 s "Test trap from server"
```

## Architecture

```
snmpfox.py
├── tkinter Main Window
│   ├── Scrollable trap log (Text widget, color-coded tags)
│   ├── Status bar (listening state, trap count)
│   └── Buttons: Clear Log, Save Log, Test Trap, Quit
├── snmptrapd subprocess (binds UDP 162)
│   └── stdout → reader thread → queue.Queue → GUI poll (100ms)
└── notify-send (desktop popup on each trap)
```

**Threading model:** Main thread runs the tkinter event loop. A background daemon thread reads `snmptrapd` stdout line by line, parses multi-line trap blocks, and pushes structured dicts into a thread-safe queue. The main thread polls the queue every 100ms via `root.after()`.

## Files

| File | Purpose |
|---|---|
| `snmpfox.py` | Main application — GUI, subprocess management, trap parsing, notifications |
| `snmpfox.sh` | Launcher — handles sudo/backgrounding so it doesn't tie up your terminal |
| `snmptrapd.conf` | Runtime config for snmptrapd — community string, authorization |

## Severity Classification

Trap content is scanned for keywords (case-insensitive):

| Color | Keywords | Level |
|---|---|---|
| Red | failure, critical, error, fault, failed, fatal | Critical |
| Orange | caution, warning, degraded, warn | Warning |
| Green | restored, ok, informational, normal, cleared | Informational |
| White | (everything else) | Notice |

## Background

Built to catch SNMP traps from an HP ProLiant server's iLO 3 management interface on a home LAN. The server was experiencing intermittent resets from a failing PSU — SNMPFox provides real-time visibility into hardware events without needing a full NMS like Nagios or Zabbix.

## License

MIT
