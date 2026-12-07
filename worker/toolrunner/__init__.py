"""toolrunner — run allow-listed external forensic tools (Eric Zimmerman's
EvtxECmd, MFTECmd, RECmd, …) on artifact packages and turn their CSV/JSON
output into findings, IOCs and a report.

Tools and how to call them are declared by the admin in tools.yml on the
server; nothing typed in the web UI ever becomes part of a command line.
"""

VERSION = "0.1.0"
