#!/usr/bin/env bash
# Starts the IT-BB Agent (Event Log Collection Agent). The agent asks for root rights itself
# (graphical pkexec prompt, or sudo when started from a terminal).
cd "$(dirname "$0")"
exec python3 main.py "$@"
