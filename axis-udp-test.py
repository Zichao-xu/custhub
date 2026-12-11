#!/usr/bin/env python3
"""Run with the AXIS-enabled CustHub binary and a stock CustHub binary."""

import base64
import contextlib
import os
from pathlib import Path
import re
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

LOOPBACK = "127.0.0.1"
PAYLOAD_MAX = 1199


def require(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"PASS {message}", flush=True)


def eventually(check, message, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            require(True, message)
            return
        time.sleep(0.1)
    require(False, message)


def free_port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class EchoServer(socketserver.UDPServer):
    max_packet_size = 65535


class Lab:
    def __init__(self, root, axis, stock, generate_fixture=True):
        self.root = root
        self.axis = axis
        self.stock = stock
        self.nodes = {}
        self.env = dict(os.environ, SSH_AUTH_SOCK="", CUSTHUB_DHT_OFF="1", CUSTHUB_IP6="",
                        CUSTHUB_NATF_OFF="1", CUSTHUB_NO_TCP_PUNCH="1",
                        CUSTHUB_REL_FIRST_S="3600", CUSTHUB_REL_URL="http://127.0.0.1:1",
                        CUSTHUB_MESH_OBS_S="3600")
        self.master = root / "master"
        if not generate_fixture:
            return
        self.command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.master)
        self.pubs = {}
        self.ports = {}
        self.control = {}
        for name in "rxy":
            directory = root / name
            directory.mkdir()
            self.pubs[name] = self.command(stock, "keygen", directory).strip()
            self.ports[name] = free_port()
            self.control[name] = free_port()

    def command(self, *args, check=True):
        result = subprocess.run(args, env=self.env, text=True, capture_output=True, timeout=12)
        if check and result.returncode:
            raise RuntimeError(f"{args}: {result.stdout}{result.stderr}")
        return result.stdout + result.stderr

    def ctl(self, name, *args, check=True):
        binary, _ = self.nodes[name]
        return self.command(binary, args[0], self.root / name, *args[1:], check=check)

    def signed(self, name, namespace, text):
        body = self.root / name
        body.write_text(text)
        with contextlib.suppress(FileNotFoundError):
            body.with_suffix(".sig").unlink()
        self.command("ssh-keygen", "-q", "-Y", "sign", "-f", self.master, "-n", namespace, body)
        return text + body.with_suffix(".sig").read_text()

    def roster(self, names, direct, version):
        trust = f"custhub-mesh-trust {version}\n"
        for name in names:
            hint = f" {LOOPBACK}:{self.ports[name]}" if name == "r" or direct else ""
            trust += f"node {name} {self.pubs[name]}{hint}\n"
        return self.signed("roster", "custhub-mesh-trust", trust + "--end--\n")

    def configure(self, direct):
        trust = self.roster(self.pubs, direct, 1)
        master_pub = self.master.with_suffix(".pub").read_text().strip()
        for name in self.pubs:
            directory = self.root / name
            (directory / "trust").write_text(trust)
            listen = f"listen {LOOPBACK}:{self.ports[name]}" if name == "r" or direct else "relay off"
            (directory / "conf").write_text(
                f"master {master_pub}\nctl {LOOPBACK}:{self.control[name]}\nlog {directory}/log\n"
                f"upnp off\n{listen}\n" + ("dump 1\n" if name == "r" else "")
            )
            # Discard discovery history between different topologies.
            for stale in ("peers", "dump"):
                with contextlib.suppress(FileNotFoundError):
                    (directory / stale).unlink()

    def grant(self, lifetime=3600):
        now = int(time.time())
        text = f"custhub-pass v1\nkey {self.pubs['x']}\nto all\nsvc port:*\n"
        for label, timestamp in (("from", now - 3600), ("until", now + lifetime)):
            text += f"{label} {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(timestamp))}\n"
        (self.root / "x" / "pass").write_text(self.signed("permit", "custhub-pass", text + "--end--\n"))

    def start(self, name, stock=False):
        self.stop(name)
        binary = self.stock if stock else self.axis
        directory = self.root / name
        with (directory / "stderr").open("ab") as output:
            process = subprocess.Popen((binary, "run", directory), env=self.env,
                                       stdout=output, stderr=subprocess.STDOUT)
        self.nodes[name] = binary, process
        deadline = time.monotonic() + 10
        while process.poll() is None and time.monotonic() < deadline:
            try:
                self.ctl(name, "ctl", "TRUST")
                return
            except RuntimeError:
                time.sleep(0.1)
        raise RuntimeError(f"{name} control port failed to start")

    def stop(self, name):
        if name in self.nodes:
            _, process = self.nodes.pop(name)
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def close(self):
        for name in list(self.nodes):
            self.stop(name)

    def log(self, name):
        path = self.root / name / "log"
        return path.read_text(errors="replace") if path.exists() else ""

    def forward(self, local, target, mode, check=True):
        return self.ctl("x", "forward", f"{LOOPBACK}:{local}", "y", str(target), mode, check=check)

    def listed(self, port, text):
        return any(f"{LOOPBACK}:{port}" in line and text in line
                   for line in self.ctl("x", "forward", check=False).splitlines())

    def dropped(self, port):
        for line in self.ctl("x", "forward").splitlines():
            if f"{LOOPBACK}:{port} " in line:
                return int(re.search(r"丢包 (\d+)", line)[1])
        raise AssertionError(f"forward on {port} is missing")


def exchange(sock, port, data):
    sock.sendto(data, (LOOPBACK, port))
    try:
        return sock.recvfrom(65535)[0] == data
    except socket.timeout:
        return False


def verify(lab, echo_port):
    axis_port, ordinary_port = free_port(), free_port()
    lab.configure(direct=False)
    lab.start("r", stock=True)
    lab.start("x")
    lab.start("y")
    with socket.socket(type=socket.SOCK_DGRAM) as first, socket.socket(type=socket.SOCK_DGRAM) as second:
        first.settimeout(0.3)
        second.settimeout(0.3)
        eventually(lambda: "  y " in lab.ctl("x", "ls", check=False), "test peers visible")
        lab.ctl("y", "expose", str(echo_port))
        require("已开 UDP (AXIS)" in lab.forward(axis_port, echo_port, "--axis-udp"), "explicit AXIS listener")
        eventually(lambda: not exchange(first, axis_port, b"denied") and
                   lab.listed(axis_port, "没有通行证"), "AXIS transfer denied without a pass")
        lab.grant()
        marker = b"axis-udp-pilot:" + os.urandom(32)
        eventually(lambda: exchange(first, axis_port, marker), "AXIS UDP round trip through a stock relay")
        require("经 r 中转, AXIS" in lab.log("y"), "relay path recorded at target")
        dump = (lab.root / "r" / "dump").read_bytes()
        require(b"\x01\x01\x00\x00" in dump and marker not in dump, "relay forwarded AXIS handshake without echo plaintext")
        require(exchange(second, axis_port, b"second client"), "two local clients have separate sessions")
        require(exchange(first, axis_port, b""), "zero-length UDP datagram survives")
        require(exchange(first, axis_port, os.urandom(PAYLOAD_MAX)), "1199-byte AXIS datagram survives")
        drops = lab.dropped(axis_port)
        require(not exchange(first, axis_port, os.urandom(PAYLOAD_MAX + 1)) and
                lab.dropped(axis_port) == drops + 1, "oversize AXIS datagram is counted and dropped")
        lab.forward(ordinary_port, echo_port, "--udp")
        before = lab.log("y").count("经 r 中转, AXIS")
        eventually(lambda: exchange(second, ordinary_port, os.urandom(6000)), "ordinary UDP still forwards 6000 bytes")
        require(lab.log("y").count("经 r 中转, AXIS") > before, "ordinary UDP automatically negotiates AXIS")
        require(lab.listed(ordinary_port, "UDP ") and not lab.listed(ordinary_port, "UDP (AXIS)"),
                "the existing forward keeps its normal UDP display")
        udp_limit = 65400
        if sys.platform == "darwin":
            udp_limit = min(udp_limit, int(lab.command("/usr/sbin/sysctl", "-n", "net.inet.udp.maxdgram")))
        eventually(lambda: exchange(second, ordinary_port, os.urandom(udp_limit)),
                   "automatic AXIS forwards the full existing UDP datagram size")
        lab.ctl("y", "expose", "del", str(echo_port))
        eventually(lambda: lab.listed(axis_port, "端口已收回"), "revoked exposure closes an active AXIS session")
        lab.ctl("y", "expose", str(echo_port))
        eventually(lambda: exchange(first, axis_port, b"reopened"), "exposure can be reopened")
        lab.start("r", stock=True)
        eventually(lambda: exchange(first, axis_port, b"relay restarted"), "AXIS recovers after relay path loss")

        relay_roster = base64.b64encode(lab.roster("ry", direct=False, version=2).encode()).decode()
        lab.ctl("y", "ctl", f"TRUSTPUT {relay_roster}")
        eventually(lambda: "名单 v1 → v2" in lab.log("y"), "signed roster update reached receiver")
        eventually(lambda: not exchange(first, axis_port, b"revoked member"),
                   "membership removal blocks traffic on the relayed AXIS session")

        lab.close()
        lab.configure(direct=False)
        lab.start("r", stock=True)
        lab.start("y", stock=True)
        lab.start("x")
        lab.ctl("y", "expose", str(echo_port))
        lab.forward(axis_port, echo_port, "--axis-udp")
        lab.forward(ordinary_port, echo_port, "--udp")
        eventually(lambda: not exchange(first, axis_port, b"legacy") and
                   (lab.listed(axis_port, "未启用 AXIS UDP") or lab.listed(axis_port, "不认识的服务")),
                   "stock target declines AXIS mode")
        eventually(lambda: exchange(second, ordinary_port, b"stock UDP"), "ordinary UDP interoperates with stock target")

        lab.close()
        lab.configure(direct=True)
        lab.start("r", stock=True)
        lab.start("y")
        lab.start("x")
        lab.ctl("y", "expose", str(echo_port))
        lab.forward(axis_port, echo_port, "--axis-udp")
        eventually(lambda: exchange(first, axis_port, b"direct") and
                   ("直连 TCP, AXIS" in lab.log("y") or "直连 UDP, AXIS" in lab.log("y")),
                   "AXIS UDP round trip over the direct path")
        lab.start("x")
        eventually(lambda: exchange(first, axis_port, b"persisted"), "AXIS forwarding survives a client restart")
        require(lab.listed(axis_port, "UDP (AXIS)"), "forward list identifies the persisted mode")
        lab.start("x", stock=True)
        eventually(lambda: "本机没有转发" in lab.ctl("x", "forward", check=False),
                   "stock client ignores the persisted AXIS listener")
        require(not exchange(first, axis_port, b"stock client"), "stock client leaves the AXIS UDP port closed")
        with socket.socket() as tcp:
            tcp.settimeout(0.3)
            require(tcp.connect_ex((LOOPBACK, axis_port)) != 0, "stock client leaves the AXIS TCP port closed")
        lab.start("x")
        eventually(lambda: exchange(first, axis_port, b"pilot restored"), "AXIS configuration survives a stock client restart")
        lab.grant(lifetime=-290)  # Leaves ten seconds in CustHub's five-minute clock-skew window.
        eventually(lambda: exchange(second, axis_port, b"short pass"), "short-lived pass authorizes a new AXIS session")
        eventually(lambda: not exchange(second, axis_port, b"expired") and
                   lab.listed(axis_port, "通行证已过期"), "pass expiry closes an active AXIS session")
        lab.ctl("x", "forward", "del", str(axis_port))
        require(not exchange(first, axis_port, b"removed"), "deleting AXIS forwarding closes the local listener")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} AXIS_BINARY STOCK_BINARY")
    with tempfile.TemporaryDirectory(prefix="custhub-axis-test-") as tmp:
        lab = Lab(Path(tmp), *(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
        with EchoServer((LOOPBACK, 0), Echo) as echo:
            worker = threading.Thread(target=echo.serve_forever, daemon=True)
            worker.start()
            try:
                verify(lab, echo.server_address[1])
            except Exception:
                for name in lab.pubs:
                    print(f"--- {name} log ---\n{lab.log(name)[-4500:]}", file=sys.stderr)
                raise
            finally:
                lab.close()
                echo.shutdown()
                worker.join()


if __name__ == "__main__":
    main()
