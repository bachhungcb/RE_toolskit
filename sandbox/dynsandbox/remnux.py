"""Packet capture and INetSim log collection on the REMnux VM over SSH.

Uses the OpenSSH client built into Windows 10/11 (ssh.exe / scp.exe) with a
key, so no Python dependency. On REMnux, tcpdump must be allowed to capture
without sudo (see README: setcap) and the user must be able to read
/var/log/inetsim/service.log.
"""
import shlex
import subprocess


class Remnux:
    def __init__(self, cfg, log=print):
        self.cfg = cfg
        self.log = log
        self.target = cfg["ssh"]
        self.base = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"]
        if cfg.get("ssh_key"):
            self.base += ["-i", cfg["ssh_key"]]
        self.pcap_remote = None
        self.tcpdump_pid = None
        self.log_offset = None

    def _ssh(self, command, timeout=60, check=True):
        p = subprocess.run(["ssh", *self.base, self.target, command], capture_output=True, text=True,
                           timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if check and p.returncode != 0:
            raise RuntimeError(f"ssh failed ({p.returncode}): {p.stderr.strip()}")
        return p.stdout

    def check(self):
        out = self._ssh("command -v tcpdump; getcap $(command -v tcpdump) 2>/dev/null; "
                        f"test -r {shlex.quote(self.service_log)} && echo LOG_OK; "
                        "systemctl is-active inetsim-lab inetsim 2>/dev/null | head -1")
        return out

    @property
    def service_log(self):
        return self.cfg.get("inetsim_log_dir", "/var/log/inetsim").rstrip("/") + "/service.log"

    def start(self, run_id):
        iface = self.cfg.get("interface", "ens33")
        self.pcap_remote = f"/tmp/dyn_{run_id}.pcap"
        try:
            size = self._ssh(f"stat -c %s {shlex.quote(self.service_log)} 2>/dev/null || echo 0").strip()
            self.log_offset = int(size or 0)
        except (RuntimeError, ValueError) as e:
            self.log(f"[remnux] cannot read INetSim log size: {e}")
            self.log_offset = None
        # SSH traffic between host and REMnux is excluded from the capture.
        cmd = (f"nohup tcpdump -i {shlex.quote(iface)} -U -s 0 -w {self.pcap_remote} 'not port 22' "
               f">/tmp/dyn_{run_id}.tcpdump.log 2>&1 & echo $!")
        try:
            pid = self._ssh(cmd).strip()
            self.log(f"[remnux] tcpdump started on {iface} (pid {pid})")
            self.tcpdump_pid = pid
        except RuntimeError as e:
            self.log(f"[remnux] tcpdump not started: {e}")
            self.pcap_remote = None

    def stop(self, pcap_local, inetsim_local):
        if self.pcap_remote and self.tcpdump_pid:
            self._ssh(f"kill -INT {self.tcpdump_pid} 2>/dev/null; sleep 2", check=False)
            p = subprocess.run(["scp", *self.base, f"{self.target}:{self.pcap_remote}", pcap_local],
                               capture_output=True, text=True, timeout=600,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if p.returncode == 0:
                self.log("[remnux] pcap downloaded")
            else:
                self.log(f"[remnux] pcap download failed: {p.stderr.strip()}")
            self._ssh(f"rm -f {self.pcap_remote} /tmp/dyn_*.tcpdump.log", check=False)
        if self.log_offset is not None:
            try:
                data = self._ssh(f"tail -c +{self.log_offset + 1} {shlex.quote(self.service_log)}", timeout=120)
                with open(inetsim_local, "w", encoding="utf-8") as f:
                    f.write(data)
                self.log(f"[remnux] INetSim log: {len(data.splitlines())} lines")
            except RuntimeError as e:
                self.log(f"[remnux] INetSim log not collected: {e}")
