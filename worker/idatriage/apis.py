"""
API / instruction knowledge base used by the IDA stage.

Categories follow Practical Malware Analysis (ch. 7 "Analyzing malicious
Windows programs", ch. 11-12 behavior/covert launching (the ch. 11 behavior
rules themselves live in the shared `behaviors` package), ch. 13 data encoding,
ch. 14 network signatures, ch. 16-17 anti-debugging / anti-VM) and the
project's malware-analysis-SKILL.md. Names are base names: the A/W suffix,
leading underscores, "__imp_" and "@N" stdcall decorations are stripped
before matching (see normalize()).

The table is passed to the IDAPython script as JSON, so it must stay plain
data (str -> dict with lists/str/int).
"""

import re

# category -> {"apis": [...], "mitre": (id, name), "weight": int, "high_risk": bool}
CATEGORIES = {
    "Process Injection": {
        "mitre": ("T1055", "Process Injection"), "weight": 3, "high_risk": True,
        "apis": ["VirtualAllocEx", "WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory",
                 "CreateRemoteThread", "CreateRemoteThreadEx", "RtlCreateUserThread", "NtCreateThreadEx",
                 "ZwCreateThreadEx", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "GetThreadContext",
                 "NtSetContextThread", "Wow64SetThreadContext", "NtMapViewOfSection", "ZwMapViewOfSection",
                 "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "NtCreateSection", "ptrace"],
    },
    "Process Hollowing / Thread Manipulation": {
        "mitre": ("T1055.012", "Process Hollowing"), "weight": 2, "high_risk": True,
        "apis": ["SuspendThread", "ResumeThread", "NtResumeThread", "NtSuspendProcess", "NtResumeProcess",
                 "OpenThread"],
    },
    "Hooking / Keylogging": {
        "mitre": ("T1056.001", "Keylogging"), "weight": 3, "high_risk": True,
        "apis": ["SetWindowsHookEx", "UnhookWindowsHookEx", "CallNextHookEx", "GetAsyncKeyState", "GetKeyState",
                 "GetKeyboardState", "MapVirtualKey", "RegisterRawInputDevices", "GetRawInputData",
                 "AttachThreadInput", "GetKeyNameText", "ToAscii", "ToAsciiEx", "ToUnicode", "ToUnicodeEx"],
    },
    "Screen / Clipboard Capture": {
        "mitre": ("T1113", "Screen Capture"), "weight": 2, "high_risk": False,
        "apis": ["BitBlt", "GetDC", "GetWindowDC", "CreateCompatibleBitmap", "CreateCompatibleDC",
                 "GetClipboardData", "OpenClipboard", "GetForegroundWindow", "GetWindowText"],
    },
    "Dynamic API Resolution": {
        "mitre": ("T1027.007", "Dynamic API Resolution"), "weight": 1, "high_risk": False,
        "apis": ["GetProcAddress", "LoadLibrary", "LoadLibraryEx", "LdrLoadDll", "LdrGetProcedureAddress",
                 "LdrGetDllHandle", "GetModuleHandle", "dlopen", "dlsym"],
    },
    "Execution": {
        "mitre": ("T1106", "Native API"), "weight": 1, "high_risk": False,
        "apis": ["CreateProcess", "CreateProcessAsUser", "CreateProcessWithToken", "CreateProcessWithLogon",
                 "WinExec", "ShellExecute", "ShellExecuteEx", "NtCreateUserProcess", "system", "execve", "execl",
                 "execvp", "popen", "fork", "vfork"],
    },
    "Process Discovery": {
        "mitre": ("T1057", "Process Discovery"), "weight": 1, "high_risk": False,
        "apis": ["CreateToolhelp32Snapshot", "Process32First", "Process32Next", "Module32First", "Module32Next",
                 "Thread32First", "Thread32Next", "EnumProcesses", "EnumProcessModules", "NtQuerySystemInformation",
                 "OpenProcess", "TerminateProcess"],
    },
    "System Discovery": {
        "mitre": ("T1082", "System Information Discovery"), "weight": 0, "high_risk": False,
        "apis": ["GetComputerName", "GetComputerNameEx", "GetUserName", "GetVersionEx", "RtlGetVersion",
                 "GetSystemInfo", "GetNativeSystemInfo", "GetAdaptersInfo", "GetAdaptersAddresses",
                 "GetVolumeInformation", "GetLogicalDrives", "GetDriveType", "uname", "gethostname"],
    },
    "Anti-Debugging": {
        "mitre": ("T1622", "Debugger Evasion"), "weight": 2, "high_risk": True,
        "apis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                 "ZwQueryInformationProcess", "NtSetInformationThread", "ZwSetInformationThread",
                 "OutputDebugString", "NtQueryObject", "DebugActiveProcess", "FindWindow",
                 "SetUnhandledExceptionFilter", "AddVectoredExceptionHandler", "NtClose",
                 "prctl"],
    },
    "Anti-VM / Sandbox Evasion (timing)": {
        "mitre": ("T1497.003", "Time Based Evasion"), "weight": 1, "high_risk": False,
        "apis": ["GetTickCount", "GetTickCount64", "QueryPerformanceCounter", "NtDelayExecution", "Sleep",
                 "SleepEx", "timeGetTime", "GetSystemTimeAsFileTime", "nanosleep", "usleep"],
    },
    "Persistence (Service)": {
        "mitre": ("T1543.003", "Windows Service"), "weight": 2, "high_risk": True,
        "apis": ["CreateService", "ChangeServiceConfig", "ChangeServiceConfig2", "StartService",
                 "OpenSCManager", "RegisterServiceCtrlHandler", "StartServiceCtrlDispatcher"],
    },
    "Registry": {
        "mitre": ("T1112", "Modify Registry"), "weight": 1, "high_risk": False,
        "apis": ["RegCreateKey", "RegCreateKeyEx", "RegSetValue", "RegSetValueEx", "RegOpenKey", "RegOpenKeyEx",
                 "RegDeleteKey", "RegDeleteKeyEx", "RegDeleteValue", "RegQueryValueEx", "RegEnumKey",
                 "RegEnumValue", "NtSetValueKey", "ZwSetValueKey", "SHSetValue"],
    },
    "Scheduled Task / COM": {
        "mitre": ("T1053.005", "Scheduled Task"), "weight": 1, "high_risk": False,
        "apis": ["CoCreateInstance", "CoInitialize", "CoInitializeEx", "CoInitializeSecurity",
                 "NetScheduleJobAdd"],
    },
    "Privilege Escalation / Token": {
        "mitre": ("T1134", "Access Token Manipulation"), "weight": 2, "high_risk": True,
        "apis": ["AdjustTokenPrivileges", "LookupPrivilegeValue", "OpenProcessToken", "OpenThreadToken",
                 "ImpersonateLoggedOnUser", "DuplicateToken", "DuplicateTokenEx", "SetTokenInformation",
                 "SetThreadToken", "RtlAdjustPrivilege", "setuid", "setgid"],
    },
    "Credential Access": {
        "mitre": ("T1003", "OS Credential Dumping"), "weight": 3, "high_risk": True,
        "apis": ["MiniDumpWriteDump", "LsaEnumerateLogonSessions", "LsaGetLogonSessionData",
                 "LsaRetrievePrivateData", "SamIConnect", "SamrQueryInformationUser", "CredEnumerate",
                 "CredRead", "CryptUnprotectData", "LogonUser", "NetUserEnum",
                 # PMA ch. 11: pwdump (samsrv.dll / advapi32 SystemFunction025/027), whosthere (msv1_0)
                 "SamIGetPrivateData", "SamrOpenDomain", "SamrOpenUser", "SamrEnumerateUsersInDomain",
                 "SamIFree_SAMPR_USER_INFO_BUFFER", "SystemFunction025", "SystemFunction027",
                 "LsaIOpenPolicyTrusted", "LsarOpenPolicy", "LsarQueryInformationPolicy",
                 "NlpGetPrimaryCredential"],
    },
    "Reverse Shell / Pipes": {
        "mitre": ("T1059.003", "Windows Command Shell"), "weight": 1, "high_risk": False,
        "apis": ["CreatePipe", "PeekNamedPipe", "CreateNamedPipe", "ConnectNamedPipe", "SetHandleInformation",
                 "DuplicateHandle", "WSADuplicateSocket"],
    },
    "Hooking (IAT / inline)": {
        "mitre": ("T1014", "Rootkit"), "weight": 2, "high_risk": True,
        "apis": ["ImageDirectoryEntryToData", "ImageDirectoryEntryToDataEx", "RtlImageDirectoryEntryToData",
                 "FlushInstructionCache", "DetourAttach", "DetourDetach", "DetourTransactionBegin",
                 "DetourTransactionCommit", "MH_CreateHook", "MH_EnableHook", "MH_Initialize", "Mhook_SetHook"],
    },
    "Network (WinINet / WinHTTP)": {
        "mitre": ("T1071.001", "Web Protocols"), "weight": 2, "high_risk": False,
        "apis": ["InternetOpen", "InternetConnect", "InternetOpenUrl", "InternetReadFile", "InternetWriteFile",
                 "HttpOpenRequest", "HttpSendRequest", "HttpSendRequestEx", "HttpAddRequestHeaders",
                 "HttpQueryInfo", "InternetSetOption", "InternetCrackUrl", "WinHttpOpen", "WinHttpConnect",
                 "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpReadData",
                 "WinHttpWriteData", "WinHttpAddRequestHeaders"],
    },
    "Network (Sockets)": {
        "mitre": ("T1095", "Non-Application Layer Protocol"), "weight": 1, "high_risk": False,
        "apis": ["WSAStartup", "WSASocket", "socket", "connect", "bind", "listen", "accept", "send", "recv",
                 "sendto", "recvfrom", "WSASend", "WSARecv", "gethostbyname", "getaddrinfo", "GetAddrInfo",
                 "inet_addr", "inet_pton", "htons", "DnsQuery", "DnsQuery_"],
    },
    "Ingress Tool Transfer": {
        "mitre": ("T1105", "Ingress Tool Transfer"), "weight": 3, "high_risk": True,
        "apis": ["URLDownloadToFile", "URLDownloadToCacheFile", "BITSAdmin", "FtpGetFile", "FtpPutFile"],
    },
    "Crypto / Encoding": {
        "mitre": ("T1027", "Obfuscated Files or Information"), "weight": 1, "high_risk": False,
        "apis": ["CryptEncrypt", "CryptDecrypt", "CryptCreateHash", "CryptHashData", "CryptDeriveKey",
                 "CryptAcquireContext", "CryptImportKey", "CryptGenKey", "CryptGenRandom", "CryptStringToBinary",
                 "CryptBinaryToString", "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey",
                 "BCryptOpenAlgorithmProvider", "RtlDecompressBuffer", "RtlCompressBuffer"],
    },
    "Embedded Resource / Dropper": {
        "mitre": ("T1027.009", "Embedded Payloads"), "weight": 1, "high_risk": False,
        "apis": ["FindResource", "FindResourceEx", "LoadResource", "LockResource", "SizeofResource",
                 "UpdateResource", "BeginUpdateResource", "EndUpdateResource"],
    },
    "Memory (RWX / unpacking)": {
        "mitre": ("T1620", "Reflective Code Loading"), "weight": 1, "high_risk": False,
        "apis": ["VirtualAlloc", "VirtualProtect", "VirtualProtectEx", "NtAllocateVirtualMemory",
                 "ZwAllocateVirtualMemory", "NtProtectVirtualMemory", "ZwProtectVirtualMemory",
                 "HeapCreate", "RtlMoveMemory", "mprotect", "mmap"],
    },
    "File Manipulation / Self-delete": {
        "mitre": ("T1070.004", "File Deletion"), "weight": 0, "high_risk": False,
        "apis": ["DeleteFile", "MoveFileEx", "SetFileAttributes", "CopyFile", "MoveFile", "GetTempPath",
                 "GetTempFileName", "unlink", "chmod", "remove"],
    },
    "Mutex (single instance)": {
        "mitre": None, "weight": 0, "high_risk": False,
        "apis": ["CreateMutex", "CreateMutexEx", "OpenMutex"],
    },
    "Driver / Kernel": {
        "mitre": ("T1014", "Rootkit"), "weight": 2, "high_risk": True,
        "apis": ["NtLoadDriver", "ZwLoadDriver", "DeviceIoControl", "IoCreateDevice", "IoCreateSymbolicLink",
                 "ObRegisterCallbacks", "PsSetCreateProcessNotifyRoutine", "PsSetLoadImageNotifyRoutine",
                 "KeServiceDescriptorTable", "MmGetSystemRoutineAddress"],
    },
}

# Instructions worth counting per function (PMA ch. 16-17: anti-debug / anti-VM,
# ch. 13: XOR encoding loops). mnemonic -> (label, category, mitre)
SPECIAL_INSNS = {
    "rdtsc": ("RDTSC timing check", "Anti-VM / Sandbox Evasion (timing)", ("T1497.003", "Time Based Evasion")),
    "cpuid": ("CPUID (hypervisor / vendor check)", "Anti-VM", ("T1497.001", "System Checks")),
    "sidt": ("SIDT (Red Pill)", "Anti-VM", ("T1497.001", "System Checks")),
    "sgdt": ("SGDT (VM detection)", "Anti-VM", ("T1497.001", "System Checks")),
    "sldt": ("SLDT (No Pill)", "Anti-VM", ("T1497.001", "System Checks")),
    "str": ("STR (VM detection)", "Anti-VM", ("T1497.001", "System Checks")),
    "smsw": ("SMSW (VM detection)", "Anti-VM", ("T1497.001", "System Checks")),
    "in": ("IN port I/O (VMware backdoor 'VX')", "Anti-VM", ("T1497.001", "System Checks")),
    "int3": ("INT 3 (anti-debug)", "Anti-Debugging", ("T1622", "Debugger Evasion")),
    "icebp": ("ICEBP / INT 1 (anti-debug)", "Anti-Debugging", ("T1622", "Debugger Evasion")),
}

# Operand patterns: PEB access (BeingDebugged / NtGlobalFlag / ProcessHeap checks).
PEB_PATTERNS = [r"fs:\s*(?:\[\s*)?30h", r"fs:30h", r"gs:\s*(?:\[\s*)?60h", r"gs:60h"]

# Strings that point to VM / sandbox / analysis-tool checks (PMA ch. 17).
ANTI_ANALYSIS_STRINGS = [
    "vmware", "vbox", "virtualbox", "qemu", "xen", "vmtoolsd", "vmwaretray", "vboxservice", "vboxtray",
    "sbiedll", "dbghelp.dll", "ollydbg", "x64dbg", "x32dbg", "windbg", "idaq", "ida64", "procmon", "procexp",
    "wireshark", "fiddler", "sandboxie", "cuckoo", "joebox", "hgfs", "vmci", "prl_", "parallels",
    "SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum", "HARDWARE\\ACPI\\DSDT\\VBOX",
]

ENTRY_NAMES = {"start", "_start", "main", "_main", "wmain", "_wmain", "WinMain", "_WinMain@16", "wWinMain",
               "DllMain", "_DllMain@12", "DllEntryPoint", "DriverEntry", "ServiceMain", "mainCRTStartup",
               "WinMainCRTStartup"}

_DECOR = re.compile(r"^(?:__imp__?|_imp_|j_|__)?_*(.*?)(?:@\d+)?$")


def normalize(name):
    """GetProcAddress@8 / __imp_CreateFileW / _connect -> base API name."""
    m = _DECOR.match(name or "")
    return m.group(1) if m else (name or "")


def build_index():
    """{base_api_name_lower: category} with A/W/ExA/ExW variants folded."""
    idx = {}
    for cat, info in CATEGORIES.items():
        for api in info["apis"]:
            idx.setdefault(api.lower(), cat)
    return idx


def lookup(name, index):
    """Return (base_name, category) or (base_name, None)."""
    base = normalize(name)
    low = base.lower()
    if low in index:
        return base, index[low]
    if low[-1:] in ("a", "w") and low[:-1] in index:
        return base, index[low[:-1]]
    return base, None


def script_config(decompile_top, max_strings, min_str_len, max_pseudo_lines, max_functions):
    """JSON handed to ida_export.py."""
    return {
        "categories": {c: {"apis": i["apis"], "weight": i["weight"]} for c, i in CATEGORIES.items()},
        "special_insns": {k: v[0] for k, v in SPECIAL_INSNS.items()},
        "peb_patterns": PEB_PATTERNS,
        "anti_analysis_strings": ANTI_ANALYSIS_STRINGS,
        "entry_names": sorted(ENTRY_NAMES),
        "decompile_top": decompile_top,
        "max_strings": max_strings,
        "min_str_len": min_str_len,
        "max_pseudo_lines": max_pseudo_lines,
        "max_functions": max_functions,
    }
