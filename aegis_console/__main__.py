"""python -m aegis_console [--state aegis_state] [--port 8765]"""
import argparse

from .server import serve

if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="aegis_console", description="AEGIS-SOC Operator Console (localhost web UI)")
    ap.add_argument("--state", default="aegis_state", help="state folder shared with the CLI (default ./aegis_state)")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    serve(a.state, a.port)
