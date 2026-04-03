#!/bin/sh
# SNMPFox launcher
# Usage: ./snmpfox.sh
#
# Requires sudoers entry (in /usr/local/etc/sudoers.d/snmpfox):
#   jgarrett ALL=(root) NOPASSWD: /usr/local/bin/python3 /home/jgarrett/1_ClaudeProjects/SNMP_Fox/snmpfox.py

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CMD="/usr/local/bin/python3 ${SCRIPT_DIR}/snmpfox.py"

if [ "$(id -u)" -eq 0 ]; then
    nohup $CMD > /dev/null 2>&1 &
else
    nohup sudo DISPLAY="${DISPLAY:-:0}" XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}" \
        $CMD > /dev/null 2>&1 &
fi

echo "SNMPFox launched (PID $!)"
