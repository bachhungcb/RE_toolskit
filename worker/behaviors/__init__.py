"""
behaviors — behavior rules shared by the main triage engine and the IDA stage.

Rules follow Practical Malware Analysis, chapter 11 "Malware Behavior":
downloaders / launchers, backdoors and reverse shells, credential stealers
(GINA interception, hash dumping, keyloggers), persistence (Run keys,
AppInit_DLLs, Winlogon Notify, SvcHost DLLs, trojanized system binaries,
DLL load-order hijacking), privilege escalation (SeDebugPrivilege) and
user-mode rootkits (IAT / inline hooking).

Plain Python, no third-party imports: the package is copied into both the
file worker image and the IDA worker image.
"""

from behaviors.rules import (  # noqa: F401
    RULES, FAMILIES, PROCESS_TARGETS, PERSISTENCE_REGISTRY_HINTS, HIJACKABLE_DLLS,
    canon_api, collect_evidence, evaluate, process_context, register_system_dlls,
)

VERSION = "1.0.0"
