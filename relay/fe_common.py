"""Used by relay.py: the link to the board (USB serial, or the laptop build for tests), HTTP to the verifier, and the logs.

Logs (folder logs\\ in the repository root, appended to, never overwritten; runs with the laptop build go to logs_sim\\):
  relay.log     every line the board sent, with the time
  timings.csv   one row per measured stage:  time, board, id_d, run, kind, stage, cycles, ms
                kind = boot (power-up self-test), enroll / registered (an enrollment on the board), req (a request built on the board), verdict (press to verdict)
"""
import csv
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(ROOT, "logs")
TIMEOUT = "\x00TIMEOUT"

def http(method, url, body=None, timeout=15):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

class SerialLink:
    def __init__(self, port, baud=115200):
        import serial
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port, baud, 0.2
        self.s.dtr = False
        self.s.rts = False
        self.s.open()
        self.stop = False

    def write(self, b): self.s.write(b); self.s.flush()

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass

    def readline(self, timeout=None):
        """One line, or None on EOF. With a timeout (seconds): TIMEOUT when nothing complete arrived in time."""
        buf = b""
        t0 = time.time()
        while True:
            if self.stop and not buf:
                return None
            if timeout is not None and time.time() - t0 > timeout:
                return TIMEOUT
            c = self.s.read(1)
            if c == b"\n":
                return buf.decode("ascii", "replace").rstrip("\r")
            if c:
                buf += c

class ExeLink:
    """No hardware: the laptop build of the board code (build\\<board>\\host.exe) fed with a recorded SRAM read."""

    def __init__(self, exe, sram):
        self.p = subprocess.Popen([exe, sram], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def write(self, b): self.p.stdin.write(b); self.p.stdin.flush()

    def close(self):
        try:
            self.p.terminate()
        except Exception:
            pass

    def readline(self, timeout=None):
        line = self.p.stdout.readline()
        return None if not line else line.decode("ascii", "replace").rstrip("\r\n")

def open_link(port="", exe="", sram="", baud=115200):
    if exe:
        return ExeLink(exe, sram)
    if port:
        return SerialLink(port, baud)
    return None

def parse_kv(line):
    """'@TIMING req hz=16000000 hmac=34907' -> ('req', {'hz': 16000000, 'hmac': 34907})"""
    parts = line.split()
    kind = parts[1] if len(parts) > 1 else ""
    return kind, {k: int(v) for k, v in (p.split("=", 1) for p in parts[2:] if "=" in p and p.split("=", 1)[1].lstrip("-").isdigit())}

class BoardLog:
    """Raw board log + timings.csv."""

    def __init__(self, tag="", sim=False):
        d = LOGS + "_sim" if sim else LOGS
        os.makedirs(d, exist_ok=True)
        self.raw_f = open(os.path.join(d, "relay.log"), "a", encoding="utf-8")
        path = os.path.join(d, "timings.csv")
        new = not os.path.exists(path)
        self.csv_f = open(path, "a", newline="", encoding="utf-8")
        self.w = csv.writer(self.csv_f)
        if new:
            self.w.writerow(["time", "board", "id_d", "run", "kind", "stage", "cycles", "ms"])
        self.board, self.id_d, self.run = "", 0, 0
        self.names = {}
        boards = os.path.join(ROOT, "boards")
        for b in (os.listdir(boards) if os.path.isdir(boards) else []):
            try:
                self.names[json.load(open(os.path.join(boards, b, "device.json")))["id_d"]] = b
            except Exception:
                pass
        self.raw(f"--- log opened {tag}")

    @staticmethod
    def now():
        return time.strftime("%Y-%m-%d %H:%M:%S")

    def raw(self, line):
        self.raw_f.write(f"{self.now()} {line}\n")
        self.raw_f.flush()

    def feed(self, line):
        """Call for every line from the board. Returns True if the line was a @TIMING / @BOOT line (already handled)."""
        self.raw(line)
        if line.startswith("@REQ "):
            try:
                self.id_d = int(line.split()[1])
                self.board = self.names.get(self.id_d, self.board)
            except (ValueError, IndexError):
                pass
            return False
        if line.startswith("@BOOT"):
            _, kv = parse_kv(line)
            self.id_d = kv.get("id_d", self.id_d)
            self.board = next((p.split("=", 1)[1] for p in line.split() if p.startswith("board=")), self.board)
            self.run = 0
            return True
        if line.startswith("@TIMING"):
            kind, kv = parse_kv(line)
            hz = kv.pop("hz", 16_000_000)
            if kind == "req":
                self.run += 1
            for stage, cyc in kv.items():
                if stage in ("corrected",):
                    continue
                self.w.writerow([self.now(), self.board, self.id_d, self.run, kind, stage, cyc, f"{cyc * 1000 / hz:.3f}"])
            if "corrected" in kv:
                self.w.writerow([self.now(), self.board, self.id_d, self.run, kind, "corrected_bits", kv["corrected"], ""])
            self.csv_f.flush()
            return True
        return False

    def close(self):
        for f in (self.raw_f, self.csv_f):
            try:
                f.close()
            except Exception:
                pass
