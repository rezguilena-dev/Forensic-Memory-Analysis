#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True

import json

def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return []
WEIGHTS={
    "leven_01":40,
    "leven_02":25,
    "absolute_path":35,
    "relative_path":20,
    "port_listening":15,
    "stack_exec":45,
    "multi_report":15,
}
THRESHOLDS =[
    (80,"CRITICAL"),
    (50,"HIGH"),
    (30,"MEDIUM"),
    (0,"LOW"),
]


RED = "\033[91m"
ORANGE = "\033[38;5;208m"
GREEN = "\033[92m"
BLUE = "\033[94m"
PURPLE = "\033[95m"
RESET = "\033[0m"

COLORS = {
    "CRITICAL": RED,
    "HIGH": ORANGE,
    "MEDIUM": BLUE,
    "LOW": GREEN,
}