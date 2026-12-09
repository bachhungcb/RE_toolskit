"""
triage.constants — All constants, patterns, and lookup tables.
"""

VERSION = "1.3.0"

# ── Magic bytes for file-type detection ───────────────────
MAGIC_SIGS = {
    b"MZ":             "pe",
    b"\x7fELF":        "elf",
    b"PK\x03\x04":     "zip",       # also OOXML
    b"\xd0\xcf\x11\xe0": "ole",     # OLE2 (legacy Office)
    b"%PDF":           "pdf",
    b"\x89PNG":        "png",
    b"\xff\xd8\xff":   "jpeg",
    b"GIF8":           "gif",
    b"Rar!":           "rar",
    b"\x1f\x8b":       "gzip",
}

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".psd1",       # PowerShell
    ".vbs", ".vbe",                  # VBScript
    ".js", ".jse", ".wsc", ".wsf",  # JScript / WSF
    ".bat", ".cmd",                  # Batch
    ".hta",                          # HTML Application
    ".py", ".rb", ".pl", ".sh",     # Other scripts
}

OFFICE_EXTENSIONS = {
    ".doc", ".docx", ".docm",
    ".xls", ".xlsx", ".xlsm", ".xlsb",
    ".ppt", ".pptx", ".pptm",
    ".rtf", ".odt", ".ods", ".odp",
}

# ── Suspicious PE APIs by category ────────────────────────
SUSPICIOUS_APIS = {
    "Process Injection": [
        "VirtualAllocEx", "WriteProcessMemory", "NtWriteVirtualMemory",
        "CreateRemoteThread", "RtlCreateUserThread", "NtCreateThreadEx",
        "QueueUserAPC", "NtQueueApcThread", "SetThreadContext",
        "NtSetContextThread", "NtMapViewOfSection", "NtUnmapViewOfSection",
    ],
    "Process / Thread Manipulation": [
        "CreateProcess", "CreateProcessA", "CreateProcessW",
        "CreateProcessAsUserW", "OpenProcess", "TerminateProcess",
        "CreateThread", "SuspendThread", "ResumeThread",
        "NtSuspendProcess", "NtResumeProcess",
        "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
        "CreatePipe", "PeekNamedPipe",
    ],
    "Memory Manipulation": [
        "VirtualAlloc", "VirtualProtect", "VirtualProtectEx",
        "VirtualFree", "HeapCreate", "RtlMoveMemory",
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory",
    ],
    "File System": [
        "CreateFileA", "CreateFileW", "WriteFile", "ReadFile",
        "DeleteFileA", "DeleteFileW", "CopyFileA", "CopyFileW",
        "MoveFileA", "MoveFileW", "GetTempPathW", "GetTempFileNameW",
        "FindFirstFile", "FindNextFile", "RemoveDirectory",
        "SetFileAttributesA", "SetFileAttributesW",
    ],
    "Registry": [
        "RegCreateKeyEx", "RegSetValueEx", "RegOpenKeyEx",
        "RegDeleteKey", "RegDeleteValue", "RegQueryValueEx",
        "RegCreateKeyExA", "RegCreateKeyExW",
        "RegSetValueExA", "RegSetValueExW",
    ],
    "Networking": [
        "InternetOpenA", "InternetOpenW", "InternetConnectA",
        "InternetConnectW", "HttpOpenRequestA", "HttpSendRequestA",
        "InternetReadFile", "URLDownloadToFile", "URLDownloadToFileA",
        "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
        "WinHttpSendRequest", "WinHttpReceiveResponse",
        "WSAStartup", "socket", "connect", "send", "recv",
        "gethostbyname", "getaddrinfo", "InternetOpenUrlA",
        "InternetOpenUrlW", "URLDownloadToFileW", "URLDownloadToCacheFileA",
        "URLDownloadToCacheFileW", "WSASocketA", "WSASocketW",
        "bind", "listen", "accept", "WSAAccept",
    ],
    "Crypto": [
        "CryptEncrypt", "CryptDecrypt", "CryptCreateHash",
        "CryptHashData", "CryptDeriveKey", "CryptAcquireContext",
        "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey",
    ],
    "Evasion / Anti-Analysis": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "GetTickCount", "QueryPerformanceCounter",
        "OutputDebugString", "Sleep", "SleepEx",
        "NtDelayExecution", "SetUnhandledExceptionFilter",
        "NtSetInformationThread", "NtQuerySystemInformation",
    ],
    "Privilege Escalation": [
        "AdjustTokenPrivileges", "LookupPrivilegeValue",
        "LookupPrivilegeValueA", "LookupPrivilegeValueW", "RtlAdjustPrivilege",
        "OpenProcessToken", "ImpersonateLoggedOnUser",
        "DuplicateToken", "SetTokenInformation",
    ],
    "Persistence": [
        "CreateServiceA", "CreateServiceW",
        "StartServiceA", "StartServiceW",
        "RegSetValueExA", "RegSetValueExW",
    ],
    "Keylogging / Spying": [
        "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW",
        "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
        "GetClipboardData", "OpenClipboard", "GetForegroundWindow",
        "GetWindowTextA", "GetWindowTextW",
        "GetDC", "BitBlt", "CreateCompatibleBitmap",
        "GetKeyNameTextA", "GetKeyNameTextW", "MapVirtualKeyA", "MapVirtualKeyW",
        "ToAscii", "ToUnicode", "CallNextHookEx",
    ],
    # PMA ch. 11: GINA interception, pwdump / whosthere hash dumping
    "Credential Access": [
        "LsaEnumerateLogonSessions", "LsaGetLogonSessionData", "LsaRetrievePrivateData",
        "SamIConnect", "SamrQueryInformationUser", "SamIGetPrivateData",
        "MiniDumpWriteDump", "CredEnumerateA", "CredEnumerateW",
        "CredReadA", "CredReadW", "CryptUnprotectData",
    ],
    # PMA ch. 11: user-mode rootkits (IAT / inline hooking)
    "Hooking / Rootkit": [
        "ImageDirectoryEntryToData", "ImageDirectoryEntryToDataEx",
        "RtlImageDirectoryEntryToData", "FlushInstructionCache",
        "DetourAttach", "DetourTransactionCommit", "MH_CreateHook", "MH_EnableHook",
    ],
    "DLL Injection / Loading": [
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
        "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
    ],
}

# ── Known packer signatures in section names ──────────────
KNOWN_PACKERS = {
    "UPX":       ["UPX0", "UPX1", "UPX2", ".UPX"],
    "ASPack":    [".aspack", ".adata", "ASPack"],
    "Themida":   [".themida", ".Themida"],
    "VMProtect": [".vmp0", ".vmp1", ".vmp2", "VMP"],
    "PECompact": ["PEC2", "pec", "PECompact"],
    "MPRESS":    [".MPRESS1", ".MPRESS2"],
    "Petite":    [".petite"],
    "MEW":       ["MEW"],
    "FSG":       ["FSG!"],
    "NsPack":    [".nsp0", ".nsp1", "nsp"],
    "Enigma":    [".enigma1", ".enigma2"],
}

# ── Script malicious patterns ─────────────────────────────
SCRIPT_PATTERNS = {
    "powershell": {
        "Download Cradles": [
            r"(?:New-Object\s+(?:System\.)?Net\.WebClient)",
            r"(?:Invoke-WebRequest|iwr|wget|curl)\b",
            r"(?:Start-BitsTransfer)",
            r"(?:DownloadFile|DownloadString|DownloadData)\s*\(",
            r"(?:\[Net\.ServicePointManager\])",
        ],
        "Execution / Invoke": [
            r"(?:Invoke-Expression|iex)\b",
            r"(?:Invoke-Command|icm)\b",
            r"\.\s*Invoke\s*\(",
            r"(?:Start-Process|saps)\b",
            r"(?:New-Object\s+.*\.(?:Wscript|Shell))",
        ],
        "Obfuscation": [
            r"-(?:enc|encodedcommand)\b",
            r"\[Convert\]::FromBase64String",
            r"(?:\-join\s*['\"].*?['\"]\.ToCharArray\(\))",
            r"-replace\s+['\"][^'\"]+['\"],\s*['\"][^'\"]*['\"]",
            r"\[char\]\s*\d+",
            r"(?:\.Replace|\.Split|\.Reverse)\s*\(",
        ],
        "Persistence": [
            r"(?:New-ItemProperty|Set-ItemProperty).*(?:Run|RunOnce)",
            r"(?:Register-ScheduledTask|schtasks)",
            r"(?:New-Service)",
            r"(?:HKLM|HKCU).*\\\\Run",
        ],
        "Credential Access": [
            r"(?:Mimikatz|Invoke-Mimikatz)",
            r"(?:Get-Credential|ConvertTo-SecureString)",
            r"(?:System\.Security\.Cryptography)",
            r"(?:SAM|SYSTEM|SECURITY).*(?:hive|reg)",
        ],
        "Evasion": [
            r"(?:-(?:W|WindowStyle)\s+Hidden)",
            r"(?:-(?:Exec|ExecutionPolicy)\s+Bypass)",
            r"(?:Set-MpPreference\s+-DisableRealtimeMonitoring)",
            r"(?:Add-MpPreference\s+-ExclusionPath)",
            r"(?:AMSI|amsiInitFailed)",
        ],
    },
    "vbscript": {
        "Execution": [
            r"(?:CreateObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application))",
            r"(?:\.Run\s+|\.Exec\s+)",
            r"(?:GetObject\s*\()",
        ],
        "Download": [
            r"(?:MSXML2\.XMLHTTP|Microsoft\.XMLHTTP)",
            r"(?:ADODB\.Stream)",
            r"(?:\.Open\s+[\"']GET[\"'])",
            r"(?:\.responseBody|\.SaveToFile)",
        ],
        "Obfuscation": [
            r"(?:Chr\s*\(\s*\d+\s*\))",
            r"(?:Execute\s*\(|ExecuteGlobal\s*\()",
            r"(?:StrReverse\s*\()",
        ],
    },
    "javascript": {
        "Execution": [
            r"(?:WScript\.Shell|Shell\.Application)",
            r"(?:new\s+ActiveXObject\s*\()",
            r"(?:\.Run\s*\(|\.Exec\s*\()",
            r"(?:eval\s*\()",
        ],
        "Download": [
            r"(?:MSXML2\.XMLHTTP|XMLHttpRequest)",
            r"(?:\.open\s*\(\s*[\"']GET)",
            r"(?:\.responseText|\.responseBody)",
        ],
        "Obfuscation": [
            r"(?:String\.fromCharCode\s*\()",
            r"(?:unescape\s*\()",
            r"(?:atob\s*\()",
            r"(?:eval\s*\(.*(?:replace|split|reverse))",
        ],
    },
    "batch": {
        "Suspicious Commands": [
            r"(?:certutil\s+-(?:decode|urlcache))",
            r"(?:bitsadmin\s+/transfer)",
            r"(?:powershell\s+-)",
            r"(?:reg\s+(?:add|delete|export))",
            r"(?:schtasks\s+/create)",
            r"(?:net\s+user\s+)",
            r"(?:sc\s+(?:create|config|start))",
            r"(?:wmic\s+)",
            r"(?:mshta\s+)",
            r"(?:rundll32\s+)",
        ],
        "Evasion": [
            r"(?:@echo\s+off)",
            r"(?:>nul\s+2>&1)",
            r"(?:set\s+\w+=.*%\w+%)",
        ],
    },
}

# ── Office document suspicious keywords ───────────────────
OFFICE_SUSPICIOUS = {
    "Execution": [
        "Shell", "WScript.Shell", "ShellExecute", "CreateObject",
        "Wscript.Run", "MacScript", "Exec", "Run",
    ],
    "Download": [
        "URLDownloadToFile", "XMLHTTP", "MSXML2.XMLHTTP",
        "WinHttp", "ADODB.Stream", "Net.WebClient",
        "DownloadFile", "DownloadString", "Invoke-WebRequest",
    ],
    "File System": [
        "FileCopy", "Kill", "MkDir", "FileSystemObject",
        "CreateTextFile", "SaveToFile", "GetTempPath", "Environ",
    ],
    "Process / Command": [
        "PowerShell", "cmd.exe", "cmd /c", "powershell.exe",
        "certutil", "bitsadmin", "mshta", "regsvr32",
        "rundll32", "cscript", "wscript",
    ],
    "Obfuscation": [
        "Chr(", "ChrW(", "StrReverse", "Replace(",
        "CallByName", "Xor", "Base64", "FromBase64String",
    ],
    "Persistence": [
        "RegWrite", "RegRead", "CurrentVersion\\Run",
        "Startup", "Schedule.Service", "Schtasks",
    ],
    "Auto-Execution Triggers": [
        "Auto_Open", "AutoOpen", "Auto_Close", "AutoClose",
        "AutoExec", "AutoExit", "Document_Open", "Document_Close",
        "Workbook_Open", "Workbook_Close", "Auto_Activate",
    ],
}

# ── MITRE ATT&CK mapping from detected behaviors ─────────
MITRE_MAP = {
    "Process Injection":           ("T1055", "Process Injection"),
    "DLL Injection / Loading":     ("T1055.001", "DLL Injection"),
    "Keylogging / Spying":         ("T1056.001", "Keylogging"),
    "Networking":                  ("T1071", "Application Layer Protocol"),
    "Evasion / Anti-Analysis":     ("T1497", "Virtualization/Sandbox Evasion"),
    "Privilege Escalation":        ("T1134", "Access Token Manipulation"),
    "Persistence":                 ("T1543", "Create or Modify System Process"),
    "Registry":                    ("T1112", "Modify Registry"),
    "Crypto":                      ("T1027", "Obfuscated Files or Information"),
    "Download Cradles":            ("T1105", "Ingress Tool Transfer"),
    "Execution / Invoke":          ("T1059", "Command and Scripting Interpreter"),
    "Obfuscation":                 ("T1027", "Obfuscated Files or Information"),
    "Credential Access":           ("T1003", "OS Credential Dumping"),
    "Hooking / Rootkit":           ("T1014", "Rootkit"),
    "Auto-Execution Triggers":     ("T1137", "Office Application Startup"),
    "Suspicious Commands":         ("T1059.003", "Windows Command Shell"),
}

# ── Private IP ranges to filter out of IOCs ───────────────
PRIVATE_RANGES = [
    (r"^10\.",        "RFC1918"),
    (r"^172\.(1[6-9]|2[0-9]|3[01])\.", "RFC1918"),
    (r"^192\.168\.",  "RFC1918"),
    (r"^127\.",       "Loopback"),
    (r"^0\.",         "Current network"),
    (r"^169\.254\.",  "Link-local"),
    (r"^224\.",       "Multicast"),
    (r"^255\.",       "Broadcast"),
]

# Common false-positive domains to exclude
FP_DOMAINS = {
    "example.com", "microsoft.com", "windows.com", "w3.org",
    "xmlsoap.org", "openxmlformats.org", "schemas.microsoft.com",
    "purl.org", "apple.com", "adobe.com", "googleapis.com",
    "verisign.com", "symantec.com", "thawte.com", "digicert.com",
    "globalsign.com", "godaddy.com", "usertrust.com",
}

# ── Trusted publishers for digital signature verification ─
TRUSTED_PUBLISHERS = {
    "microsoft corporation", "microsoft windows",
    "microsoft code signing pca", "microsoft windows production pca",
    "microsoft windows publisher", "microsoft windows hardware compatibility publisher",
    "microsoft windows third party component ca",
    "intel corporation", "intel(r) software development products",
    "amd", "advanced micro devices",
    "nvidia corporation",
    "broadcom corporation", "broadcom inc.",
    "realtek semiconductor corp.", "realtek semiconductor",
    "dell inc.", "dell technologies",
    "hp inc.", "hewlett-packard", "hewlett packard enterprise",
    "lenovo", "lenovo (beijing) limited",
    "vmware, inc.", "vmware",
    "oracle corporation", "oracle america, inc.",
    "red hat, inc.",
    "google llc", "google inc.",
    "apple inc.",
    "mozilla corporation",
    "the openssl project",
    "python software foundation",
    "sysinternals", "sysinternals - www.sysinternals.com",
}

# ── Known Windows system DLLs ─────────────────────────────
WINDOWS_SYSTEM_DLLS = {
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll",
    "advapi32.dll", "gdi32.dll", "ws2_32.dll", "wsock32.dll",
    "shell32.dll", "ole32.dll", "oleaut32.dll", "comctl32.dll",
    "comdlg32.dll", "msvcrt.dll", "crypt32.dll", "wintrust.dll",
    "rpcrt4.dll", "secur32.dll", "shlwapi.dll", "wininet.dll",
    "urlmon.dll", "mswsock.dll", "dnsapi.dll", "iphlpapi.dll",
    "psapi.dll", "netapi32.dll", "samlib.dll", "setupapi.dll",
    "version.dll", "wtsapi32.dll", "dbghelp.dll", "imagehlp.dll",
    "mscoree.dll", "msi.dll", "cabinet.dll", "winhttp.dll",
    "bcrypt.dll", "ncrypt.dll", "sspicli.dll", "lsasrv.dll",
    "sspisrv.dll", "sechost.dll", "cfgmgr32.dll", "devobj.dll",
    "wldap32.dll", "cryptsp.dll", "rsaenh.dll", "nsi.dll",
    "clbcatq.dll", "profapi.dll", "userenv.dll",
}
