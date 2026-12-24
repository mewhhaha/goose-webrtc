"""Runs build/driver.elf, which holds one webrtc::Peer and has no sockets."""
import ipaddress
import json
import pathlib
import struct
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def clock():
    return time.time_ns() // 1000


def pack_address(address):
    ip = ipaddress.ip_address(address[0])
    raw = ip.packed if ip.version == 6 else bytes(10) + b"\xff\xff" + ip.packed
    return raw + struct.pack("<H", address[1])


def unpack_address(raw):
    ip = ipaddress.IPv6Address(raw[:16])
    return str(ip.ipv4_mapped or ip), struct.unpack("<H", raw[16:18])[0]


class Peer:
    def __init__(self):
        self.process = subprocess.Popen([ROOT / "build/driver.elf"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        assert self.process.wait(10) == 0

    def call(self, op, body=b"", now=None):
        body = op.encode() + struct.pack("<q", clock() if now is None else now) + body
        self.process.stdin.write(struct.pack("<I", len(body)) + body)
        self.process.stdin.flush()
        head = self.process.stdout.read(4)
        assert len(head) == 4, f"the driver died with {self.process.wait()}"
        return self.process.stdout.read(struct.unpack("<I", head)[0])

    def open(self, bitrate=2_500_000, opus=False, most=20_000_000, channels=False, relay_only=False):
        self.call("o", struct.pack("<qqB", bitrate, most, opus + 2 * channels + 4 * relay_only))

    def add_address(self, address):
        self.call("l", pack_address(address))

    def discover(self, server):
        self.call("d", pack_address(server))

    def open_relay(self, server, name, password, now=None):
        self.call("y", pack_address(server) + bytes([len(name)]) + name.encode() + password.encode(), now)

    def add_relay(self):
        """Offers the relay's address. info()["relay"] has to be 2."""
        self.call("w")

    def close_relay(self, now=None):
        return self.packets(self.call("z", b"", now))

    def accept(self, offer, now=None):
        out = self.call("a", offer.encode() if isinstance(offer, str) else offer, now)
        return out[0] == 1, out[1:].decode("utf-8", "replace")

    def add_candidate(self, text):
        return self.call("c", text.encode())[0] == 1

    def receive(self, source, data, now=None):
        return self.call("r", pack_address(source) + data, now)[0] == 1

    def frame(self, width, height, kind):
        out = self.call("f", struct.pack("<qqc", width, height, kind.encode()))
        return struct.unpack("<I", out)[0] if out else None

    def sound(self, samples, channels, rate, now=None):
        self.call("s", struct.pack("<qB", rate, channels) + samples, now)

    def opus(self, packet, now=None):
        self.call("p", packet, now)

    def messages(self):
        """What has come on data channels: number, name, text or bytes."""
        raw, at, out = self.call("m"), 0, []
        while at < len(raw):
            channel, text, named, size = struct.unpack("<HBBI", raw[at:at + 8])
            name, data = raw[at + 8:at + 8 + named].decode(), raw[at + 8 + named:at + 8 + named + size]
            out.append((channel, name, data.decode("utf-8", "replace") if text else data))
            at += 8 + named + size
        return out

    def send(self, channel, message):
        text = isinstance(message, str)
        return self.call("g", struct.pack("<HB", channel, text) + (message.encode() if text else message)) == b"\1"

    @staticmethod
    def packets(raw):
        at, out = 0, []
        while at < len(raw):
            size = struct.unpack("<H", raw[at + 18:at + 20])[0]
            out.append((unpack_address(raw[at:]), raw[at + 20:at + 20 + size]))
            at += 20 + size
        return out

    def poll(self, now=None):
        """Everything to send now, and when to ask again."""
        raw = self.call("n", b"", now)
        return self.packets(raw[8:]), struct.unpack("<q", raw[:8])[0]

    def close(self, now=None):
        return self.packets(self.call("x", b"", now))

    def info(self):
        return json.loads(self.call("i"))
