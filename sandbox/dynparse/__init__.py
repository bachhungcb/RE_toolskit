"""Parsers for the artefacts of one dynamic-analysis run (stdlib only).

Kept free of third-party dependencies so the same package can later be
copied into the VPS worker image (phase 3) and parse runs uploaded by the
sandbox controller. Entry point: dynparse.analyze.analyze(run_dir).
"""
VERSION = "0.1.0"
