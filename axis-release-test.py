#!/usr/bin/env python3
"""Exercise a signed AXIS pilot bundle with real CustHub processes."""

import argparse
from functools import partial
import http.server
from pathlib import Path
import runpy
import shutil
import socket
import socketserver
import tempfile
import threading
import time

helpers = runpy.run_path(str(Path(__file__).with_name("axis-udp-test.py")))
Lab, Echo = helpers["Lab"], helpers["Echo"]
eventually, require = helpers["eventually"], helpers["require"]
exchange, free_port = helpers["exchange"], helpers["free_port"]


class ReleaseHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.server.offer.is_set() and self.server.expanded and self.path.endswith("/custhub3.release"):
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.server.expanded)))
            self.end_headers()
            self.wfile.write(self.server.expanded)
        elif self.server.offer.is_set():
            super().do_GET()
        else:
            self.send_error(404)

    def log_message(self, *_):
        pass


def clone_lab(root, fixture, release, stock):
    lab = Lab(root, stock, stock, generate_fixture=False)
    lab.env.update(CUSTHUB_REL_URL=f"http://127.0.0.1:{release.server_address[1]}/",
                   CUSTHUB_REL_FIRST_S="1", CUSTHUB_REL_CHECK_S="2",
                   CUSTHUB_REL_TRIAL_S="6", CUSTHUB_MESH_LONELY_S="3600")
    paths = {}
    for name in "rxy":
        node = root / name
        shutil.copytree(fixture / name, node)
        conf = node / "conf"
        lines = [f"log {node / 'log'}" if line.startswith("log ") else line
                 for line in conf.read_text().splitlines()]
        conf.write_text("\n".join(lines) + "\n")
        paths[name] = root / f"binary-{name}"
        shutil.copy2(stock, paths[name])
    return lab, paths


def start(lab, paths, name):
    lab.stock = paths[name]
    lab.start(name, stock=True)


def version_of(lab, path):
    return lab.command(path, "version").split()[1]


def connected_trial(root, fixture, release, stock, version, expanded):
    root.mkdir()
    lab, paths = clone_lab(root, fixture, release, stock)
    old = version_of(lab, stock)
    with socketserver.UDPServer(("127.0.0.1", 0), Echo) as echo:
        thread = threading.Thread(target=echo.serve_forever, daemon=True)
        thread.start()
        try:
            for name in "rxy":
                start(lab, paths, name)
            target = echo.server_address[1]
            ordinary = free_port()
            axis_port = free_port()
            lab.ctl("y", "expose", str(target))
            lab.forward(ordinary, target, "--udp")
            node_files = [root / name / file for name in "xy" for file in ("conf", "trust", "node.key")]
            node_files.append(root / "x" / "pass")
            before = [path.read_bytes() for path in node_files]
            with socket.socket(type=socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.25)
                eventually(lambda: exchange(sock, ordinary, b"stock"),
                           "stock UDP reaches the service before upgrade")
                release.offer.set()
                eventually(lambda: all(f"{version} 转正" in lab.log(name) for name in "xy"),
                           "both pilot nodes install the signed package and rejoin")
                eventually(lambda: "灰度版本, 不含本机" in lab.log("r"),
                           "stock relay sees the manifest and skips installation")
                require(version_of(lab, paths["r"]) == old, "relay stays on its original version")
                require([path.read_bytes() for path in node_files] == before,
                        "node identities, roster, pass and forwarding settings survive upgrade")
                require(all(paths[name].with_suffix(".old").read_bytes() == stock.read_bytes() for name in "xy"),
                        "successful upgrade keeps the exact prior executable on disk")
                eventually(lambda: exchange(sock, ordinary, b"ordinary"),
                           "existing UDP forwarding resumes with its original port")
                lab.forward(axis_port, target, "--axis-udp")
                payload = b"a" * 1199
                eventually(lambda: exchange(sock, axis_port, payload),
                           "the opt-in AXIS port delivers 1199 bytes through the stock relay")
                require("经 r 中转, AXIS" in lab.log("y"), "receiver confirms stock relay carried AXIS traffic")
                require(exchange(sock, ordinary, b"b" * 6000), "ordinary port still delivers 6000-byte datagrams")

                for name in "xy":
                    lab.stop(name)
                    (root / name / "upgrade.bad").write_text(f"{version} 2\n")
                    restore = paths[name].with_suffix(".restore")
                    shutil.copy2(paths[name].with_suffix(".old"), restore)
                    restore.replace(paths[name])
                for name in "xy":
                    start(lab, paths, name)
                eventually(lambda: exchange(sock, ordinary, b"restored"),
                           "manual rollback restores service on the original UDP port")
                require(not exchange(sock, axis_port, b"pilot retired"), "stock version leaves the pilot port inactive")
                time.sleep(5)
                require(all(version_of(lab, paths[name]) == old for name in "xy"),
                        "rollback holds while the signed package is still offered and cached")
                if expanded:
                    release.expanded = expanded
                    eventually(lambda: f"{version} 转正" in lab.log("r"),
                               "a newer signature admits the previously excluded relay to the same release")
                    eventually(lambda: exchange(sock, ordinary, b"relay upgraded"),
                               "original forwarding resumes after the relay upgrades")
                    release.expanded = None
        except Exception:
            for name in "rxy":
                print(f"--- {name} ---\n{lab.log(name)[-4000:]}", flush=True)
            raise
        finally:
            lab.close()
            echo.shutdown()
            thread.join()


def unreachable_trial(root, fixture, release, stock, version):
    root.mkdir()
    lab, paths = clone_lab(root, fixture, release, stock)
    old = version_of(lab, stock)
    try:
        start(lab, paths, "x")
        eventually(lambda: f"回滚 {version} → {old}" in lab.log("x"),
                   "a pilot node unable to rejoin automatically rolls back")
        rejected = root / "x" / "upgrade.bad"
        eventually(lambda: rejected.exists() and rejected.read_text().split() == [version, "2"],
                   "automatic retry stops after the second failed trial", timeout=35)
        eventually(lambda: version_of(lab, paths["x"]) == old, "automatic rollback restores the original version")
    except Exception:
        print(f"--- x ---\n{lab.log('x')[-4000:]}", flush=True)
        raise
    finally:
        lab.close()


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare")
    prepare.add_argument("fixture", type=Path)
    prepare.add_argument("stock", type=Path)
    run = commands.add_parser("run")
    run.add_argument("fixture", type=Path)
    run.add_argument("package", type=Path)
    run.add_argument("stock", type=Path)
    run.add_argument("--expanded-manifest", type=Path)
    args = parser.parse_args()
    fixture, stock = args.fixture.resolve(), args.stock.resolve(strict=True)
    if args.command == "prepare":
        fixture.mkdir()
        lab = Lab(fixture, stock, stock)
        lab.configure(direct=False)
        lab.grant()
        return

    package = args.package.resolve(strict=True)
    if not any(shutil.which(tool) for tool in ("curl", "wget", "uclient-fetch")):
        parser.error("The stock daemon needs curl, wget or uclient-fetch to retrieve the local release")
    manifest = (package / "custhub3.release").read_text().splitlines()
    version = next(line.split()[1] for line in manifest if line.startswith("version "))
    expanded = args.expanded_manifest.read_bytes() if args.expanded_manifest else None
    with tempfile.TemporaryDirectory(prefix="axis-release-test-") as directory:
        root = Path(directory)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), partial(ReleaseHandler, directory=package)) as release:
            release.offer = threading.Event()
            release.expanded = None
            release_thread = threading.Thread(target=release.serve_forever, daemon=True)
            release_thread.start()
            try:
                connected_trial(root / "connected", fixture, release, stock, version, expanded)
                unreachable_trial(root / "unreachable", fixture, release, stock, version)
            finally:
                release.shutdown()
                release_thread.join()


if __name__ == "__main__":
    main()
