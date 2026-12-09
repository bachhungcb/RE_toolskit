"""
Behavior rules from Practical Malware Analysis ch. 11 and a small matcher.

A rule fires when ANY of its `when` forms matches; a form matches when ALL of
its conditions hold:

  apis         ["A|B", "C"]      every group needs one API present
  apis_min     [n, ["A", ...]]   at least n of the list present
  strings      [regex, ...]      every regex matches some string
  strings_any  [regex, ...]      at least one regex matches
  strings_min  [n, regex]        n distinct matches of regex
  exports      ["Name", ...]     at least one export present (case-insensitive)
  exports_prefix [prefix, n]     at least n exports start with prefix
  facts        ["fact", ...]     every fact is set (see collect_evidence)
  not_facts    ["fact", ...]     no fact is set

APIs are compared by canon_api(): decorations (__imp_, @N) and the A/W suffix
are dropped and the name is lower-cased, so rules list base names. Imported
names and API names that appear as whole strings (resolved at runtime with
GetProcAddress) both count; the second ones are reported as "runtime".
"""

import re

# Families shown in reports, in this order.
FAMILIES = [
    "Downloader / Launcher",
    "Backdoor / Reverse shell",
    "Credential stealer",
    "Persistence",
    "Privilege escalation",
    "Rootkit / Hooking",
]

EXEC = "WinExec|ShellExecute|ShellExecuteEx|CreateProcess|CreateProcessAsUser|system|_wsystem"
SOCK = "socket|WSASocket"
REG_WRITE = "RegSetValueEx|RegSetValue|RegCreateKeyEx|RegCreateKey|SHSetValue|NtSetValueKey|ZwSetValueKey"
PROTECT = "VirtualProtect|VirtualProtectEx|NtProtectVirtualMemory|ZwProtectVirtualMemory"

# Keys a keylogger prints for non-printable keys (PMA Listing 11-4 strings).
KEY_TOKENS = (r"\[(?:up|down|left|right|num ?lock|page ?down|page ?up|pgdn|pgup|back ?space|bksp|enter|return|"
              r"tab|caps ?lock|l?shift|r?shift|l?ctrl|r?ctrl|alt|del|delete|esc|escape|insert|ins|home|end|"
              r"f\d{1,2}|l?win|r?win|print ?screen|prtsc|scroll ?lock|space|clear|pause|break|apps|sleep)\]")

# SAM / LSA internals used by pwdump-style dumpers (Listing 11-2).
SAM_APIS = ["SamIConnect", "SamrQueryInformationUser", "SamIGetPrivateData", "SamrOpenDomain", "SamrOpenUser",
            "SamrEnumerateUsersInDomain", "SamIFree_SAMPR_USER_INFO_BUFFER", "SystemFunction025",
            "SystemFunction027", "LsarOpenPolicy", "LsaIOpenPolicyTrusted", "LsarQueryInformationPolicy"]

# Functions a user-mode rootkit hooks to hide files, processes, keys, ports.
HIDE_TARGETS = ["NtQuerySystemInformation", "ZwQuerySystemInformation", "NtQueryDirectoryFile",
                "ZwQueryDirectoryFile", "NtQueryDirectoryFileEx", "NtEnumerateValueKey", "ZwEnumerateValueKey",
                "NtEnumerateKey", "ZwEnumerateKey", "NtDeviceIoControlFile", "ZwDeviceIoControlFile",
                "FindFirstFile", "FindNextFile", "Process32First", "Process32Next", "EnumProcesses",
                "NtOpenProcess", "TerminateProcess", "GetExtendedTcpTable", "AllocateAndGetTcpExTableFromStack"]

# DLLs commonly hijacked through the search order (PMA: explorer.exe ->
# ntshrui.dll) or side-loaded next to a signed EXE.
HIJACKABLE_DLLS = {
    "ntshrui.dll", "sspicli.dll", "version.dll", "winmm.dll", "dbghelp.dll", "dbgcore.dll", "cryptbase.dll",
    "dwmapi.dll", "uxtheme.dll", "wtsapi32.dll", "profapi.dll", "linkinfo.dll", "msimg32.dll", "userenv.dll",
    "winhttp.dll", "wininet.dll", "iphlpapi.dll", "dnsapi.dll", "netapi32.dll", "samlib.dll", "secur32.dll",
    "cryptsp.dll", "bcrypt.dll", "propsys.dll", "rtutils.dll", "msconf32.dll", "fxsst.dll", "wbemcomn.dll",
    "srvcli.dll", "wkscli.dll", "netutils.dll", "mpr.dll", "credui.dll", "dpapi.dll", "edputil.dll",
    "mswsock.dll", "wsock32.dll", "oleacc.dll", "comctl32.dll", "shfolder.dll", "rasapi32.dll", "rasman.dll",
    "tapi32.dll", "winsta.dll", "xmllite.dll", "dxgi.dll", "d3d9.dll", "d3d11.dll", "opengl32.dll",
    "msvcr100.dll", "msvcp140.dll", "vcruntime140.dll", "libcurl.dll",
}

# Registry locations from ch. 11 (and ch. 7) that mean persistence.
PERSISTENCE_REGISTRY_HINTS = (
    "\\currentversion\\run", "\\runonce", "\\runservices", "\\services\\", "\\winlogon", "\\appinit_dlls",
    "currentversion\\windows", "\\svchost", "ginadll", "\\notify", "image file execution options",
    "\\shell\\open\\command", "\\explorer\\shell folders", "\\knowndlls", "\\policies\\explorer\\run",
)

# Process names worth reporting as context when a related behavior fired.
PROCESS_TARGETS = {
    "lsass.exe": ("Credential stealer", "hash dumping target (LSASS)"),
    "winlogon.exe": ("Credential stealer", "GINA / Winlogon logon path"),
    "explorer.exe": ("Persistence", "load-order hijack / injection host"),
    "svchost.exe": ("Persistence", "service DLL host"),
    "services.exe": ("Persistence", "service control manager"),
    "csrss.exe": ("Privilege escalation", "system process opened with SeDebugPrivilege"),
    "cmd.exe": ("Backdoor / Reverse shell", "shell bound to a socket"),
}

RULES = [
    # ── Downloaders and launchers ───────────────────────────────────────
    {"id": "PMA11-DL-URLMON", "family": "Downloader / Launcher", "points": 3,
     "title": "Downloader: URLDownloadToFile followed by execution",
     "detail": "Fetches a file from the Internet and runs it (URLDownloadToFileA + WinExec pattern).",
     "mitre": ["T1105", "Ingress Tool Transfer"],
     "when": [{"apis": ["URLDownloadToFile|URLDownloadToCacheFile", EXEC]}]},
    {"id": "PMA11-DL-HTTP", "family": "Downloader / Launcher", "points": 2,
     "title": "Downloader: HTTP read written to disk then executed",
     "detail": "Reads an HTTP response, writes it to a file and starts a process.",
     "mitre": ["T1105", "Ingress Tool Transfer"],
     "when": [{"apis": ["InternetReadFile|WinHttpReadData|InternetReadFileEx", "WriteFile|fwrite|CopyFile|MoveFile",
                        EXEC]}]},
    {"id": "PMA11-LAUNCHER-RSRC", "family": "Downloader / Launcher", "points": 2,
     "title": "Launcher: embedded resource dropped and executed",
     "detail": "Extracts a resource (FindResource/LoadResource), writes it out and runs it.",
     "mitre": ["T1027.009", "Embedded Payloads"],
     "when": [{"apis": ["FindResource|FindResourceEx", "LoadResource|LockResource|SizeofResource",
                        "WriteFile|fwrite", EXEC]}]},

    # ── Backdoors / reverse shells ──────────────────────────────────────
    {"id": "PMA11-RSHELL-BASIC", "family": "Backdoor / Reverse shell", "points": 3,
     "title": "Reverse shell: socket connected out and cmd.exe started",
     "detail": "Socket + connect + CreateProcess with a command shell: STARTUPINFO std handles tied to the socket.",
     "mitre": ["T1059.003", "Windows Command Shell"],
     "when": [{"apis": [SOCK, "connect|WSAConnect", "CreateProcess|CreateProcessAsUser"],
               "strings_any": [r"\bcmd(?:\.exe)?\b", r"\bcommand\.com\b", r"/bin/(?:ba|z)?sh\b"]}]},
    {"id": "PMA11-RSHELL-PIPES", "family": "Backdoor / Reverse shell", "points": 3,
     "title": "Reverse shell (multithreaded): socket <-> pipes <-> child process",
     "detail": "Socket, CreatePipe, CreateProcess and threads shuttling data between pipe and socket.",
     "mitre": ["T1059.003", "Windows Command Shell"],
     "when": [{"apis": [SOCK, "CreatePipe", "CreateProcess|CreateProcessAsUser", "CreateThread",
                        "PeekNamedPipe|ReadFile"]}]},
    {"id": "PMA11-BINDSHELL", "family": "Backdoor / Reverse shell", "points": 3,
     "title": "Bind shell: listening socket hands a process to the client",
     "detail": "bind + listen + accept followed by CreateProcess.",
     "mitre": ["T1059.003", "Windows Command Shell"],
     "when": [{"apis": [SOCK, "bind", "listen", "accept|WSAAccept", "CreateProcess|CreateProcessAsUser"]}]},
    {"id": "PMA11-NETCAT", "family": "Backdoor / Reverse shell", "points": 2,
     "title": "Netcat-style reverse shell command line",
     "detail": "Command line like 'nc <ip> <port> -e cmd.exe' or a packaged ncat.",
     "mitre": ["T1059.003", "Windows Command Shell"],
     "when": [{"strings_any": [r"\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]{0,80}\s-e\s", r"\s-e\s+cmd(?:\.exe)?\b",
                               r"\s-e\s+/bin/(?:ba)?sh\b"]}]},
    {"id": "PMA11-BACKDOOR-CMDS", "family": "Backdoor / Reverse shell", "points": 1,
     "title": "Backdoor command set over the network",
     "detail": "Network client that also browses files, edits the registry and enumerates windows/processes.",
     "mitre": ["T1219", "Remote Access Software"],
     "when": [{"apis": ["InternetOpen|WinHttpOpen|" + SOCK, "FindFirstFile|FindNextFile",
                        "RegOpenKeyEx|RegEnumKey|RegEnumValue|RegSetValueEx",
                        "EnumWindows|Process32First|Process32Next|CreateToolhelp32Snapshot", EXEC]}]},

    # ── Credential stealers ─────────────────────────────────────────────
    {"id": "PMA11-GINA-EXPORTS", "family": "Credential stealer", "points": 4,
     "title": "GINA interceptor: DLL exports the Wlx* GINA interface",
     "detail": "A GINA replacement must export the Wlx* functions and pass calls on to msgina.dll "
               "(e.g. WlxLoggedOutSAS logging user/domain/password).",
     "mitre": ["T1556", "Modify Authentication Process"],
     "when": [{"exports_prefix": ["Wlx", 5]},
              {"exports_prefix": ["Wlx", 2], "strings_any": [r"\bmsgina\.dll\b"]}]},
    {"id": "PMA11-GINA-REG", "family": "Credential stealer", "points": 2,
     "title": "GINA chain: references msgina.dll / Winlogon\\GinaDLL",
     "detail": "Installs or proxies a GINA DLL through HKLM\\...\\Winlogon\\GinaDLL.",
     "mitre": ["T1556", "Modify Authentication Process"],
     "when": [{"strings_any": [r"\bGinaDLL\b"]},
              {"strings_any": [r"\bmsgina\.dll\b"], "apis": ["LoadLibrary|LoadLibraryEx|GetProcAddress"]}]},
    {"id": "PMA11-CRED-LOGONSAS", "family": "Credential stealer", "points": 2,
     "title": "Logon credential capture strings (user / domain / password format)",
     "detail": "Format strings used to log intercepted logons, e.g. 'U: %s D: %s P: %s OP: %s'.",
     "mitre": ["T1056", "Input Capture"],
     "when": [{"strings_any": [r"\bU:\s*%[sS]\s+D:\s*%[sS]\s+P:\s*%[sS]",
                               r"(?:user(?:name)?|login)\s*[:=]\s*%[sS][^\n]{0,40}pass(?:word)?\s*[:=]\s*%[sS]"]}]},
    {"id": "PMA11-HASH-PWDUMP", "family": "Credential stealer", "points": 4,
     "title": "Hash dumping (pwdump-style): SAM private data via samsrv.dll",
     "detail": "Loads samsrv.dll/advapi32.dll and resolves SamIConnect, SamrQueryInformationUser, "
               "SamIGetPrivateData, SystemFunction025/027 to decrypt LM/NTLM hashes.",
     "mitre": ["T1003.002", "Security Account Manager"],
     "when": [{"strings_any": [r"\bsamsrv\.dll\b"], "apis_min": [1, SAM_APIS]},
              {"apis_min": [2, SAM_APIS]},
              {"exports": ["GetHash", "GrabHash"], "apis": ["GetProcAddress"]}]},
    {"id": "PMA11-HASH-WHOSTHERE", "family": "Credential stealer", "points": 4,
     "title": "Hash dumping (whosthere-style): logon sessions + msv1_0 credentials",
     "detail": "LsaEnumerateLogonSessions plus msv1_0.dll (NlpGetPrimaryCredential) inside lsass.exe.",
     "mitre": ["T1003.001", "LSASS Memory"],
     "when": [{"apis": ["LsaEnumerateLogonSessions"], "strings_any": [r"\bmsv1_0(?:\.dll)?\b"]},
              {"strings_any": [r"\bNlpGetPrimaryCredential\b"]},
              {"exports": ["TestDump"], "apis": ["LsaEnumerateLogonSessions|GetProcAddress"]}]},
    {"id": "PMA11-LSASS-ACCESS", "family": "Credential stealer", "points": 3,
     "title": "Targets lsass.exe: opens it to inject, read or dump memory",
     "detail": "lsass.exe name plus OpenProcess and a memory-write/read/dump API (DLL injection into LSASS).",
     "mitre": ["T1003.001", "LSASS Memory"],
     "when": [{"strings_any": [r"\blsass(?:\.exe)?\b"], "apis": [
         "OpenProcess|NtOpenProcess",
         "WriteProcessMemory|CreateRemoteThread|ReadProcessMemory|MiniDumpWriteDump|NtReadVirtualMemory"]}]},
    {"id": "PMA11-KEYLOG-POLL", "family": "Credential stealer", "points": 3,
     "title": "Keylogger (polling): GetAsyncKeyState + GetForegroundWindow",
     "detail": "Loops over virtual keys with GetAsyncKeyState and logs the active window title.",
     "mitre": ["T1056.001", "Keylogging"],
     "when": [{"apis": ["GetAsyncKeyState", "GetForegroundWindow", "GetWindowText|GetWindowTextLength"]},
              {"apis": ["GetAsyncKeyState"], "strings_min": [3, KEY_TOKENS]}]},
    {"id": "PMA11-KEYLOG-HOOK", "family": "Credential stealer", "points": 2,
     "title": "Keylogger (hooking): SetWindowsHookEx with key translation",
     "detail": "Installs a hook (WH_KEYBOARD_LL) and translates key codes.",
     "mitre": ["T1056.001", "Keylogging"],
     "when": [{"apis": ["SetWindowsHookEx", "CallNextHookEx",
                        "GetKeyState|GetKeyboardState|MapVirtualKey|ToAscii|ToUnicode|ToAsciiEx|ToUnicodeEx|"
                        "GetKeyNameText"]},
              {"apis": ["SetWindowsHookEx"], "strings_min": [3, KEY_TOKENS]}]},
    {"id": "PMA11-KEYLOG-STRINGS", "family": "Credential stealer", "points": 2,
     "title": "Keylogger strings: names for special keys ([Up], [Num Lock], [PageDown] ...)",
     "detail": "A logger needs printable names for non-character keys.",
     "mitre": ["T1056.001", "Keylogging"],
     "when": [{"strings_min": [4, KEY_TOKENS]}]},

    # ── Persistence ─────────────────────────────────────────────────────
    {"id": "PMA11-PERSIST-RUN", "family": "Persistence", "points": 2,
     "title": "Run / RunOnce registry key written",
     "detail": "HKLM/HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run with a registry write API.",
     "mitre": ["T1547.001", "Registry Run Keys / Startup Folder"],
     "when": [{"strings_any": [r"CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|Services|ServicesOnce)?\b"],
               "apis": [REG_WRITE]}]},
    {"id": "PMA11-APPINIT", "family": "Persistence", "points": 3,
     "title": "AppInit_DLLs: DLL loaded into every process that loads user32.dll",
     "detail": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs.",
     "mitre": ["T1546.010", "AppInit DLLs"],
     "when": [{"strings_any": [r"\bAppInit_DLLs\b", r"\bLoadAppInit_DLLs\b"]}]},
    {"id": "PMA11-WINLOGON", "family": "Persistence", "points": 3,
     "title": "Winlogon helper: Notify / Userinit / Shell value",
     "detail": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify (logon, logoff, "
               "lock events; loads even in safe mode) or Userinit/Shell values.",
     "mitre": ["T1547.004", "Winlogon Helper DLL"],
     "when": [{"strings_any": [r"Winlogon\\Notify\b"]},
              {"strings_any": [r"\\Winlogon\b"], "strings_min": [1, r"^(?:Notify|Userinit|Shell|DllName)$"]}]},
    {"id": "PMA11-SVCHOST-DLL", "family": "Persistence", "points": 3,
     "title": "SvcHost DLL service: ServiceDll under Parameters / svchost -k group",
     "detail": "Registers a DLL hosted by svchost.exe (often overwriting a rarely used netsvcs service).",
     "mitre": ["T1543.003", "Windows Service"],
     "when": [{"strings_any": [r"\bServiceDll\b", r"svchost(?:\.exe)?\s+-k\s+\w+", r"CurrentVersion\\Svchost\b"],
               "apis": ["CreateService|ChangeServiceConfig|ChangeServiceConfig2|" + REG_WRITE]},
              {"exports": ["ServiceMain"], "facts": ["is_dll"],
               "strings_any": [r"\bServiceDll\b", r"\bnetsvcs\b", r"svchost(?:\.exe)?\s+-k"]}]},
    {"id": "PMA11-SERVICE-INSTALL", "family": "Persistence", "points": 1,
     "title": "Installs a Windows service",
     "detail": "OpenSCManager + CreateService (executable or DLL service).",
     "mitre": ["T1543.003", "Windows Service"],
     "when": [{"apis": ["OpenSCManager", "CreateService"]}]},
    {"id": "PMA11-TROJANIZED", "family": "Persistence", "points": 3,
     "title": "Trojanized binary: entry point patched to jump into added code",
     "detail": "Entry point jumps to code in another section that saves registers (pusha), loads a DLL "
               "and returns to the original entry (rtutils.dll -> msconf32.dll case).",
     "mitre": ["T1554", "Compromise Host Software Binary"],
     "when": [{"facts": ["ep_jmp_pusha"]},
              {"facts": ["ep_jmp_other_section", "system_dll_name"]}]},
    {"id": "PMA11-DLL-HIJACK", "family": "Persistence", "points": 3,
     "title": "DLL load-order hijacking: system DLL name proxying the real DLL",
     "detail": "DLL named like a System32 DLL that forwards exports or loads the genuine copy from System32, "
               "so a copy placed beside the host EXE is loaded first.",
     "mitre": ["T1574.001", "DLL Search Order Hijacking"],
     "when": [{"facts": ["is_dll", "system_dll_name", "untrusted"],
               "facts_any": ["forwarded_exports", "loads_own_name_from_system32"]}]},
    {"id": "PMA11-DLL-HIJACK-NAME", "family": "Persistence", "points": 1,
     "title": "Unsigned DLL using a system DLL name",
     "detail": "Typical of search-order hijacking / side-loading; check the folder it was found in.",
     "mitre": ["T1574.001", "DLL Search Order Hijacking"],
     "when": [{"facts": ["is_dll", "system_dll_name", "untrusted"],
               "not_facts": ["forwarded_exports", "loads_own_name_from_system32"]}]},

    # ── Privilege escalation ────────────────────────────────────────────
    {"id": "PMA11-SEDEBUG", "family": "Privilege escalation", "points": 2,
     "title": "Enables SeDebugPrivilege (OpenProcessToken + AdjustTokenPrivileges)",
     "detail": "Gives full access to system processes; usually precedes injection or memory reads.",
     "mitre": ["T1134", "Access Token Manipulation"],
     "when": [{"strings_any": [r"\bSeDebugPrivilege\b"], "apis": ["AdjustTokenPrivileges|RtlAdjustPrivilege"]},
              {"apis": ["RtlAdjustPrivilege"]}]},
    {"id": "PMA11-TOKEN-OTHER", "family": "Privilege escalation", "points": 1,
     "title": "Enables another sensitive privilege",
     "detail": "SeTcb / SeLoadDriver / SeImpersonate / SeBackup / SeRestore / SeTakeOwnership privileges.",
     "mitre": ["T1134", "Access Token Manipulation"],
     "when": [{"strings_any": [r"\bSe(?:Tcb|LoadDriver|Impersonate|AssignPrimaryToken|Backup|Restore|TakeOwnership)"
                               r"Privilege\b"], "apis": ["AdjustTokenPrivileges|RtlAdjustPrivilege"]}]},

    # ── User-mode rootkits ──────────────────────────────────────────────
    {"id": "PMA11-IAT-HOOK", "family": "Rootkit / Hooking", "points": 2,
     "title": "IAT / EAT hooking: walks a module's import directory and unprotects it",
     "detail": "ImageDirectoryEntryToData (or manual header walk) + VirtualProtect to overwrite IAT pointers.",
     "mitre": ["T1014", "Rootkit"],
     "when": [{"apis": ["ImageDirectoryEntryToData|ImageDirectoryEntryToDataEx|RtlImageDirectoryEntryToData",
                        PROTECT]}]},
    {"id": "PMA11-INLINE-HOOK", "family": "Rootkit / Hooking", "points": 3,
     "title": "Inline hooking: API prologue overwritten with a jump",
     "detail": "Code writes a JMP (0xE9) over the start of a resolved API after changing its page protection.",
     "mitre": ["T1014", "Rootkit"],
     "when": [{"facts": ["hook_patch_bytes"], "apis": [PROTECT]},
              {"apis": [PROTECT, "GetProcAddress|LdrGetProcedureAddress", "FlushInstructionCache"]}]},
    {"id": "PMA11-HOOK-LIB", "family": "Rootkit / Hooking", "points": 2,
     "title": "Hooking library (Detours / MinHook / mhook)",
     "detail": "Statically linked API-hooking engine.",
     "mitre": ["T1014", "Rootkit"],
     "when": [{"strings_any": [r"\bDetour(?:Attach|Detach|TransactionBegin|TransactionCommit)\b",
                               r"\bMH_(?:CreateHook|EnableHook|Initialize)\b", r"\bMhook_SetHook\b"]},
              {"apis_min": [1, ["DetourAttach", "DetourTransactionCommit", "MH_CreateHook", "MH_EnableHook",
                                "Mhook_SetHook"]]}]},
    {"id": "PMA11-ROOTKIT-HIDE", "family": "Rootkit / Hooking", "points": 3,
     "title": "User-mode rootkit: resolves hiding targets and patches code",
     "detail": "Resolves functions used to list files/processes/keys/ports and changes code page protection: "
               "hooks that hide artifacts.",
     "mitre": ["T1014", "Rootkit"],
     "when": [{"apis": [PROTECT, "GetProcAddress|LdrGetProcedureAddress|GetModuleHandle"],
               "apis_min": [2, HIDE_TARGETS], "facts_any": ["hook_patch_bytes", "runtime_hide_targets"]}]},
]

_DECOR = re.compile(r"^(?:__imp__?|_imp_|j_|__)?_*(.*?)(?:@\d+)?$")
_TOKEN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{3,63}$")


def canon_api(name):
    """'__imp_CreateProcessW' / '_GetProcAddress@8' / 'LoadLibraryA' -> 'createprocess' / ... ."""
    m = _DECOR.match(name or "")
    base = m.group(1) if m else (name or "")
    if len(base) > 3 and base[-1] in "AW" and (base[-2].islower() or base[-2].isdigit()):
        base = base[:-1]
    return base.lower()


def _split(group):
    return [canon_api(x) for x in group.split("|") if x]


def _universe():
    names = set()
    for r in RULES:
        for form in r["when"]:
            for g in form.get("apis", []):
                names.update(_split(g))
            if "apis_min" in form:
                names.update(canon_api(x) for x in form["apis_min"][1])
    return names


API_UNIVERSE = _universe()
_HIDE = {canon_api(x) for x in HIDE_TARGETS}


def collect_evidence(imports, strings, exports=(), facts=(), filename=""):
    """Build the evidence dict evaluate() reads.

    imports  : iterable of API names (imported or called)
    strings  : iterable of strings found in the file (or referenced by code)
    exports  : exported names
    facts    : extra facts from the caller (is_dll, untrusted, forwarded_exports,
               ep_jmp_pusha, ep_jmp_other_section, hook_patch_bytes, ...)
    filename : the sample's name, for system-DLL-name checks
    """
    apis = {}
    for n in imports:
        c = canon_api(n)
        if c:
            apis.setdefault(c, n)
    strings = [s for s in strings if s]
    runtime = {}
    for s in strings:
        v = s.strip()
        if _TOKEN.match(v):
            c = canon_api(v)
            if c in API_UNIVERSE and c not in apis:
                runtime.setdefault(c, v)
    fs = set(facts)
    name = (filename or "").lower().rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if name.endswith(".dll") and (name in HIJACKABLE_DLLS or name in _SYSTEM_DLLS):
        fs.add("system_dll_name")
        own = re.compile(r"(?:system32|syswow64|sysnative|%windir%|%systemroot%)[\\/]+" + re.escape(name) + r"\b", re.I)
        if any(own.search(s) for s in strings):
            fs.add("loads_own_name_from_system32")
    if len(set(runtime) & _HIDE) >= 2:
        fs.add("runtime_hide_targets")
    return {"apis": apis, "runtime": runtime, "strings": strings, "text": "\n".join(strings),
            "exports": [e for e in exports if e], "facts": fs}


# Filled in by callers that know more system DLL names (triage.constants).
_SYSTEM_DLLS = set()


def register_system_dlls(names):
    _SYSTEM_DLLS.update(n.lower() for n in names)


def _has_api(ev, c):
    if c in ev["apis"]:
        return ev["apis"][c]
    if c in ev["runtime"]:
        return ev["runtime"][c] + " (runtime)"
    return None


def _match_form(form, ev):
    """Return (evidence, apis) if every condition holds, else None."""
    out = []
    apis = []
    for group in form.get("apis", []):
        hit = None
        for c in _split(group):
            hit = _has_api(ev, c)
            if hit:
                break
        if not hit:
            return None
        out.append(hit)
        apis.append(hit.split(" ")[0])
    if "apis_min" in form:
        n, names = form["apis_min"]
        hits = [h for h in (_has_api(ev, canon_api(x)) for x in names) if h]
        if len(hits) < n:
            return None
        out.extend(hits[:6])
        apis.extend(h.split(" ")[0] for h in hits)
    for rx in form.get("strings", []):
        m = re.search(rx, ev["text"], re.I | re.M)
        if not m:
            return None
        out.append(f"'{m.group()[:80]}'")
    if "strings_any" in form:
        m = None
        for rx in form["strings_any"]:
            m = re.search(rx, ev["text"], re.I | re.M)
            if m:
                break
        if not m:
            return None
        out.append(f"'{m.group().strip()[:80]}'")
    if "strings_min" in form:
        n, rx = form["strings_min"]
        seen = []
        for m in re.finditer(rx, ev["text"], re.I | re.M):
            v = m.group()
            if v.lower() not in (s.lower() for s in seen):
                seen.append(v)
            if len(seen) >= max(n, 6):
                break
        if len(seen) < n:
            return None
        out.append("strings " + " ".join(seen[:6]))
    if "exports" in form:
        want = {e.lower() for e in form["exports"]}
        got = [e for e in ev["exports"] if e.lower() in want]
        if not got:
            return None
        out.append("export " + ", ".join(got[:3]))
    if "exports_prefix" in form:
        prefix, n = form["exports_prefix"]
        got = [e for e in ev["exports"] if e.startswith(prefix)]
        if len(got) < n:
            return None
        out.append(f"{len(got)} exports {prefix}* (" + ", ".join(got[:4]) + (", …" if len(got) > 4 else "") + ")")
    for f in form.get("facts", []):
        if f not in ev["facts"]:
            return None
    if form.get("facts_any"):
        got = [f for f in form["facts_any"] if f in ev["facts"]]
        if not got:
            return None
        out.append("fact " + ", ".join(got))
    for f in form.get("not_facts", []):
        if f in ev["facts"]:
            return None
    facts = [f for f in form.get("facts", []) if f not in ("is_dll",)]
    if facts:
        out.append("fact " + ", ".join(facts))
    return out, apis


def evaluate(ev, trusted=False):
    """Run every rule. Returns hits sorted by family order then points.

    trusted: the file carries a valid signature from a trusted publisher;
    hits are kept for the analyst but carry 0 points.
    """
    hits = []
    for r in RULES:
        for form in r["when"]:
            res = _match_form(form, ev)
            if res is None:
                continue
            got, apis = res
            hits.append({
                "id": r["id"], "family": r["family"], "title": r["title"], "detail": r["detail"],
                "mitre": list(r["mitre"]) if r.get("mitre") else None,
                "points": 0 if trusted else r["points"],
                "evidence": got,
                "apis": sorted(set(apis)),
                "note": "trusted signer: informational" if trusted else "",
            })
            break
    order = {f: i for i, f in enumerate(FAMILIES)}
    hits.sort(key=lambda h: (order.get(h["family"], 99), -h["points"], h["id"]))
    return hits


def process_context(hits, strings):
    """Process names from the strings tied to a behavior family that fired."""
    fams = {h["family"] for h in hits}
    text = "\n".join(strings)
    out = []
    for name, (fam, why) in PROCESS_TARGETS.items():
        if fam in fams and re.search(r"(?<![\w.])" + re.escape(name) + r"\b", text, re.I):
            out.append({"name": name, "behavior": why, "standalone_ioc": False})
    return out
