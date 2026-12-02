#!/usr/bin/env python3
"""Compatibility entry point for hosts upgrading the metrics service."""
import os
from pathlib import Path
import sys

binary = Path(__file__).with_name("routebell")
os.execvp(str(binary) if binary.is_file() else "routebell", ["routebell", "metrics-api", *sys.argv[1:]])
