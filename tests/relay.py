"""Runs coturn, a TURN server, on this computer."""
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time

NAME, PASSWORD = "viewer", "a secret: with a colon"


class Relay:
    def __init__(self, *options):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.address = s.getsockname()
        self.folder = tempfile.mkdtemp()
        # coturn only passes datagrams on to this computer if told to.
        self.process = subprocess.Popen(
            ["turnserver", "-n", "--log-file=stdout", "--no-cli", "--no-tls", "--no-dtls", "--allow-loopback-peers", "--fingerprint",
             "--lt-cred-mech", "--realm=test", f"--user={NAME}:{PASSWORD}", "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1",
             f"--listening-port={self.address[1]}", f"--userdb={self.folder}/db", f"--pidfile={self.folder}/pid", *options],
            stdout=open(f"{self.folder}/log", "w"), stderr=subprocess.STDOUT)
        # It is up once it answers.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.1)
            for _ in range(100):
                assert self.process.poll() is None, self.log()
                s.sendto(bytes.fromhex("000100002112a442") + bytes(12), self.address)
                try:
                    s.recv(1000)
                    return
                except OSError:
                    time.sleep(0.05)
        raise AssertionError("the TURN server does not answer: " + self.log())

    def log(self):
        return pathlib.Path(f"{self.folder}/log").read_text()

    def stop(self):
        self.process.terminate()
        self.process.wait(10)
        shutil.rmtree(self.folder)
