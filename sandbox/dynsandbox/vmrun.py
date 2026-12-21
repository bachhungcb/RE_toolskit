"""Thin wrapper around VMware's vmrun command line (Workstation Pro)."""
import subprocess
import time


class VMRunError(RuntimeError):
    pass


class VMRun:
    def __init__(self, exe, vmx, user, password, log=print):
        self.exe, self.vmx, self.user, self.password, self.log = exe, vmx, user, password, log

    def _run(self, *args, guest=False, timeout=300, check=True):
        cmd = [self.exe, "-T", "ws"]
        if guest:
            cmd += ["-gu", self.user, "-gp", self.password]
        cmd += [str(a) for a in args]
        shown = [("***" if guest and i == 6 else c) for i, c in enumerate(cmd)]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired as e:
            raise VMRunError(f"vmrun timed out after {timeout}s: {' '.join(shown[3:6])}") from e
        out = (p.stdout or "") + (p.stderr or "")
        if check and (p.returncode != 0 or out.strip().lower().startswith("error")):
            raise VMRunError(f"vmrun {args[0]} failed ({p.returncode}): {out.strip()}")
        return out.strip()

    # ---- VM state ----
    def list_running(self):
        return [line.strip().lower() for line in self._run("list").splitlines()[1:]]

    def is_running(self):
        return self.vmx.lower() in self.list_running()

    def snapshots(self):
        return [s.strip() for s in self._run("listSnapshots", self.vmx).splitlines()[1:] if s.strip()]

    def revert(self, snapshot):
        self.log(f"revert to snapshot '{snapshot}'")
        self._run("revertToSnapshot", self.vmx, snapshot, timeout=600)

    def start(self, gui=False):
        self.log("start VM")
        self._run("start", self.vmx, "gui" if gui else "nogui", timeout=600)

    def stop(self, hard=True):
        self._run("stop", self.vmx, "hard" if hard else "soft", timeout=300, check=False)

    def tools_state(self):
        return self._run("checkToolsState", self.vmx, check=False).lower()

    def wait_ready(self, timeout=300):
        """Wait until VMware Tools runs and a guest login works."""
        end = time.time() + timeout
        last = ""
        while time.time() < end:
            if "running" in self.tools_state():
                try:
                    if self.file_exists(r"C:\Windows\explorer.exe"):
                        return True
                except VMRunError as e:
                    last = str(e)
            time.sleep(5)
        raise VMRunError(f"guest not ready after {timeout}s {last}")

    # ---- guest operations (need VMware Tools + guest credentials) ----
    def file_exists(self, path):
        out = self._run("fileExistsInGuest", self.vmx, path, guest=True, check=False).lower()
        if "error" in out and "not exist" not in out:
            raise VMRunError(out)
        return "exists" in out and "not exist" not in out

    def mkdir(self, path):
        self._run("createDirectoryInGuest", self.vmx, path, guest=True, check=False)

    def copy_to_guest(self, host_path, guest_path):
        self._run("copyFileFromHostToGuest", self.vmx, host_path, guest_path, guest=True, timeout=600)

    def copy_from_guest(self, guest_path, host_path):
        self._run("copyFileFromGuestToHost", self.vmx, guest_path, host_path, guest=True, timeout=1200)

    def run_program(self, program, args=(), wait=False, interactive=True, timeout=300):
        """Start a program in the guest. Keep args free of spaces: vmrun re-joins
        them without quoting (the controller passes a .cmd file instead)."""
        opts = [] if wait else ["-noWait"]
        if interactive:
            opts += ["-activeWindow", "-interactive"]
        return self._run("runProgramInGuest", self.vmx, *opts, program, *args, guest=True, timeout=timeout)

    def capture_screen(self, host_path):
        self._run("captureScreen", self.vmx, host_path, guest=True, timeout=60, check=False)

    def processes(self):
        return self._run("listProcessesInGuest", self.vmx, guest=True, check=False)
