"""Checks against published vectors, libsrtp and OpenSSL, and hostile input."""
import hashlib
import hmac
import os
import random
import re
import socket
import struct
import time
import zlib

import pylibsrtp
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import SSL, crypto

import relay
from peer import Peer

CM, GCM = 1, 7
BROWSER = "192.0.2.7", 40000
PASSWORD = "0123456789abcdefghijklmn"
OFFER = """v=0
o=- 1 2 IN IP4 127.0.0.1
s=-
t=0 0
a=group:BUNDLE 0 1 2
m=video 9 UDP/TLS/RTP/SAVPF 96 102 103 108 109
c=IN IP4 0.0.0.0
a=candidate:1 1 udp 2113937151 x.local 40710 typ host
a=candidate:2 1 udp 1677729535 192.0.2.7 40000 typ srflx raddr 0.0.0.0 rport 0
a=ice-ufrag:abcd
a=ice-pwd:%s
a=fingerprint:sha-256 %s
a=setup:actpass
a=mid:0
a=extmap:4 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01
a=recvonly
a=rtcp-mux
a=rtpmap:96 VP8/90000
a=rtpmap:102 H264/90000
a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f
a=rtpmap:108 H264/90000
a=rtcp-fb:108 transport-cc
a=rtcp-fb:108 nack
a=rtcp-fb:108 nack pli
a=fmtp:108 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f
a=rtpmap:109 rtx/90000
a=fmtp:109 apt=108
m=audio 9 UDP/TLS/RTP/SAVPF 111 0
c=IN IP4 0.0.0.0
a=mid:1
a=recvonly
a=rtcp-mux
a=rtpmap:111 opus/48000/2
a=rtpmap:0 PCMU/8000
m=application 9 UDP/DTLS/SCTP webrtc-datachannel
c=IN IP4 0.0.0.0
a=mid:2
a=sctp-port:5000
""".replace("\n", "\r\n")

# RFC 5769, sections 2.1 to 2.3.
STUN = {
    "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff"
    "80290008932ff9b151263b36000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249"
    "c1b571a280280004e57a3bcf": "true true 1 0:0:0:0:0:0:0:0 0 1845494271",
    "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643"
    "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96": "true true 257 192.0.2.1 32853 0",
    "010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000140002a1470113a9fa"
    "a5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c":
        "true true 257 2001:db8:1234:5678:11:2233:4455:6677 32853 0",
}


def test_stun(peer):
    password = b"VOkJxbRl1RmTxUk/WvJxBt"
    for message, expected in STUN.items():
        raw = bytes.fromhex(message)
        body = bytes([len(password)]) + password
        assert peer.call("t", body + raw).decode() == expected, peer.call("t", body + raw)
        for i in range(len(raw)):
            if i in range(len(raw) - 8, len(raw) - 4):
                continue  # without a recognizable checksum the integrity still holds
            broken = bytearray(raw)
            broken[i] ^= 1
            assert not peer.call("t", body + broken).startswith(b"true true"), i


def policy(profile, key, inbound):
    names = {CM: pylibsrtp.Policy.SRTP_PROFILE_AES128_CM_SHA1_80, GCM: pylibsrtp.Policy.SRTP_PROFILE_AEAD_AES_128_GCM}
    kind = pylibsrtp.Policy.SSRC_ANY_INBOUND if inbound else pylibsrtp.Policy.SSRC_ANY_OUTBOUND
    return pylibsrtp.Policy(key=key, ssrc_type=kind, srtp_profile=names[profile])


def test_srtp(peer):
    rng = random.Random(1)
    for profile in CM, GCM:
        for _ in range(60):
            key = rng.randbytes(28 if profile == GCM else 30)
            size = rng.choice([1, 15, 16, 17, 64, 200, 1100])
            sequence = rng.randrange(0x8000)
            rtp = b"\x80\x60" + struct.pack(">HII", sequence, 1234, rng.getrandbits(32)) + rng.randbytes(size)
            ours = peer.call("u", bytes([profile]) + b"r" + key + rtp, now=sequence)
            assert pylibsrtp.Session(policy(profile, key, True)).unprotect(ours) == rtp
            rtcp = b"\x80\xc8" + struct.pack(">HI", 6, rng.getrandbits(32)) + rng.randbytes(20)
            index = rng.randrange(1, 1 << 30)
            ours = peer.call("u", bytes([profile]) + b"c" + key + rtcp, now=index)
            assert pylibsrtp.Session(policy(profile, key, True)).unprotect_rtcp(ours) == rtcp
            theirs = pylibsrtp.Session(policy(profile, key, False)).protect_rtcp(rtcp)
            assert peer.call("u", bytes([profile]) + b"o" + key + theirs) == rtcp
            broken = bytearray(theirs)
            broken[rng.randrange(len(broken))] ^= 1 << rng.randrange(8)
            assert peer.call("u", bytes([profile]) + b"o" + key + bytes(broken)) == b""


def stun(kind, transaction, attributes, password):
    body = b"".join(struct.pack(">HH", k, len(v)) + v + bytes(-len(v) % 4) for k, v in attributes)
    if password is not None:
        key = password.encode() if isinstance(password, str) else password
        head = struct.pack(">HHI", kind, len(body) + 24, 0x2112A442) + transaction
        body += struct.pack(">HH", 8, 20) + hmac.digest(key, head + body, "sha1")
    head = struct.pack(">HHI", kind, len(body) + 8, 0x2112A442) + transaction
    return head + body + struct.pack(">HHI", 0x8028, 4, zlib.crc32(head + body) ^ 0x5354554E)


class Browser:
    """Plays the browser's part with OpenSSL and libsrtp."""

    def __init__(self, profile, curve):
        key = crypto.PKey()
        private = ec.generate_private_key(ec.SECP256R1())
        key = crypto.PKey.from_cryptography_key(private)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
        import datetime
        day = datetime.datetime(2026, 1, 1)
        self.certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
                            .serial_number(77).not_valid_before(day).not_valid_after(day.replace(year=2040))
                            .sign(private, hashes.SHA256()))
        context = SSL.Context(SSL.DTLS_METHOD)
        context.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, lambda *_: True)
        context.use_certificate(crypto.X509.from_cryptography(self.certificate))
        context.use_privatekey(key)
        context.set_tlsext_use_srtp({CM: b"SRTP_AES128_CM_SHA1_80", GCM: b"SRTP_AEAD_AES_128_GCM"}[profile])
        context.set_options(SSL.OP_CIPHER_SERVER_PREFERENCE)
        SSL._lib.SSL_CTX_set1_curves_list(context._context, curve)
        self.dtls = SSL.Connection(context)
        self.dtls.set_accept_state()
        self.dtls.set_ciphertext_mtu(1200)
        self.profile = profile
        self.content = []
        self.done = False
        self.refused = False

    def offer(self):
        digest = hashlib.sha256(self.certificate.public_bytes(crypto_encoding())).hexdigest().upper()
        return OFFER % (PASSWORD, ":".join(re.findall("..", digest)))

    def handle(self, data):
        self.dtls.bio_write(data)
        return self.advance()

    def advance(self):
        out = []
        if not self.done:
            try:
                self.dtls.do_handshake()
                self.done = True
            except SSL.WantReadError:
                pass
            except SSL.Error:
                self.refused = True
        else:
            try:
                while True:
                    self.content.append(self.dtls.recv(2000))
            except (SSL.WantReadError, SSL.ZeroReturnError):
                pass
        try:
            while True:
                out.append(self.dtls.bio_read(1500))
        except SSL.WantReadError:
            return out

    def sessions(self):
        salt = 12 if self.profile == GCM else 14
        raw = self.dtls.export_keying_material(b"EXTRACTOR-dtls_srtp", 2 * (16 + salt))
        keys = [raw[i * 16:i * 16 + 16] + raw[32 + i * salt:32 + (i + 1) * salt] for i in range(2)]
        return pylibsrtp.Session(policy(self.profile, keys[0], True)), pylibsrtp.Session(policy(self.profile, keys[1], False))


def crypto_encoding():
    from cryptography.hazmat.primitives.serialization import Encoding
    return Encoding.DER


def split_records(datagram):
    at, out = 0, []
    while at < len(datagram):
        end = at + 13 + struct.unpack(">H", datagram[at + 11:at + 13])[0]
        out.append(datagram[at:end])
        at = end
    return out


class Call:
    """One connection attempt with a clock of its own."""

    def __init__(self, peer, profile=CM, curve=b"X25519:P-256", mangle=None, change=lambda offer: offer, channels=False, relay_only=False):
        self.peer, self.now, self.mangle = peer, 1_000_000, mangle
        self.browser = Browser(profile, curve)
        self.media = []
        peer.open(channels=channels, relay_only=relay_only)
        self.prepare()
        ok, self.answer = peer.accept(change(self.browser.offer()), self.now)
        assert ok, self.answer
        self.ufrag = re.search(r"a=ice-ufrag:(\S+)", self.answer)[1]
        self.password = re.search(r"a=ice-pwd:(\S+)", self.answer)[1]
        self.sent_flights = []

    def prepare(self):
        self.peer.add_address(("10.0.0.1", 5000))

    def request(self, extra=()):
        attributes = [(6, f"{self.ufrag}:abcd".encode()), (0x24, b"\x6e\0\0\xff"), (0x802A, bytes(8)), *extra]
        return stun(1, os.urandom(12), attributes, self.password)

    def run(self, steps=80, step=50_000):
        self.peer.receive(BROWSER, self.request([(0x25, b"")]), self.now)
        for _ in range(steps):
            packets, _ = self.peer.poll(self.now)
            for to, data in packets:
                assert to == BROWSER, to
                self.take(data)
            if self.browser.done and self.peer.info()["state"] != 1:
                break
            self.now += step
        return self.peer.info()

    def take(self, data):
        if data[0] == 0:
            transaction = data[8:20]
            mapped = struct.pack(">BBHI", 0, 1, 5000 ^ 0x2112, 0x0A000001 ^ 0x2112A442)
            self.peer.receive(BROWSER, stun(0x101, transaction, [(0x20, mapped)], PASSWORD), self.now)
        elif data[0] == 1:
            pass
        elif 20 <= data[0] < 64:
            replies = self.browser.handle(data)
            self.sent_flights.append(replies)
            for reply in self.mangle(replies) if self.mangle else replies:
                self.peer.receive(BROWSER, reply, self.now)
        else:
            self.media.append(data)


def test_handshake(peer):
    for profile in CM, GCM:
        for curve, group in (b"X25519:P-256", 29), (b"P-256", 23):
            call = Call(peer, profile, curve)
            info = call.run()
            assert not call.browser.refused
            assert info["state"] == 2 and info["profile"] == profile and info["group"] == group, info
            shown = call.browser.dtls.get_peer_certificate().to_cryptography()
            shown.public_key().verify(shown.signature, shown.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
            printed = re.search(r"fingerprint:sha-256 (\S+)", call.answer)[1].replace(":", "").lower()
            assert shown.fingerprint(hashes.SHA256()).hex() == printed
            check_media(peer, call)
    assert "m=application 0 UDP/DTLS/SCTP webrtc-datachannel" in call.answer


def rtp_payload(packet):
    at = 12
    if packet[0] & 0x10:
        at += 4 + 4 * struct.unpack(">H", packet[14:16])[0]
    return packet[at:]


def check_media(peer, call):
    """Puts pictures together from the packets, with some lost and repeated."""
    inbound, outbound = call.browser.sessions()
    now = call.now
    peer.call("f", struct.pack("<qqc", 640, 360, b"n"), now)
    packets, ssrc = {}, None
    lost = None
    for round_ in range(400):
        now += 2000
        for _, data in peer.poll(now)[0]:
            if data[0] < 128:
                call.now = now
                call.take(data)
                continue
            if 200 <= data[1] <= 207:
                report = inbound.unprotect_rtcp(data)
                assert report[1] == 200
                continue
            packet = inbound.unprotect(data)
            kind = packet[1] & 127
            sequence = struct.unpack(">H", packet[2:4])[0]
            assert len(data) <= 1200
            if kind == 108:
                ssrc = packet[8:12]
                if len(packets) == 5 and lost is None:
                    lost = sequence
                    continue
                packets[sequence] = packet
            else:
                assert kind == 109
                original = rtp_payload(packet)
                assert struct.unpack(">H", original[:2])[0] == lost
                packets[lost] = packet[:1] + bytes([packet[1]]) + original[:2] + packet[4:12] + original[2:]
                packets[lost] = bytes([0x80]) + packets[lost][1:]
        if round_ == 50:
            assert lost is not None
            nack = b"\x81\xcd" + struct.pack(">HI", 3, 1) + ssrc + struct.pack(">HH", lost, 0)
            sealed = outbound.protect_rtcp(nack)
            peer.receive(BROWSER, sealed, now)
            peer.receive(BROWSER, sealed, now)
    first = min(packets)
    assert sorted(packets) == list(range(first, first + len(packets)))
    stream = b""
    for sequence in sorted(packets):
        payload = rtp_payload(packets[sequence])
        kind = payload[0] & 31
        if kind == 24:
            at = 1
            while at < len(payload):
                size = struct.unpack(">H", payload[at:at + 2])[0]
                stream += b"\0\0\0\1" + payload[at + 2:at + 2 + size]
                at += 2 + size
        elif kind == 28:
            if payload[1] & 0x80:
                stream += b"\0\0\0\1" + bytes([payload[0] & 0xE0 | payload[1] & 31])
            stream += payload[2:]
        else:
            stream += b"\0\0\0\1" + payload
        last = sequence == max(packets)
        assert bool(packets[sequence][1] & 0x80) == last
    import av
    decoder = av.CodecContext.create("h264", "r")
    frames = decoder.decode(av.Packet(stream)) + decoder.decode(None)
    assert len(frames) == 1 and (frames[0].width, frames[0].height) == (640, 360)


def test_nonces(peer):
    """No two packets share a nonce, also when the browser asks for repeats."""
    def without_rtx(offer):
        return re.sub(r"a=(rtpmap|fmtp):109[^\r]*\r\n", "", offer)

    for change in without_rtx, lambda offer: offer:
        call = Call(peer, GCM, change=change)
        assert call.run()["state"] == 2
        repeats = change is not without_rtx
        assert ("a=rtcp-fb:108 nack\r\n" in call.answer) == ("rtx/90000" in call.answer) == repeats
        assert "a=rtcp-fb:108 nack pli\r\n" in call.answer
        inbound, outbound = call.browser.sessions()
        ssrc = struct.pack(">I", int(re.search(r"a=ssrc:(\d+)", call.answer)[1]))
        sealed, starts = {}, []
        for picture in range(3):
            peer.call("f", struct.pack("<qqc", 640, 360, b"n"), call.now)
            fresh = True
            for _ in range(300):
                call.now += 2000
                for _, data in peer.poll(call.now)[0]:
                    if data[0] < 128 or 200 <= data[1] <= 207:
                        if data[0] < 128:
                            call.take(data)
                        continue
                    nonce = data[8:12] + data[2:4]
                    assert nonce not in sealed, "a nonce was used twice"
                    sealed[nonce] = data
                    if data[1] & 127 == 108:
                        if fresh:
                            starts.append(rtp_payload(inbound.unprotect(data))[0] & 31)
                            fresh = False
                        nack = b"\x81\xcd" + struct.pack(">HI", 3, 1) + ssrc + data[2:4] + b"\0\0"
                        peer.receive(BROWSER, outbound.protect_rtcp(nack), call.now)
            call.now += 2_000_000
            if picture == 1:
                loss = b"\x81\xce" + struct.pack(">HI", 2, 1) + ssrc
                peer.receive(BROWSER, outbound.protect_rtcp(loss), call.now)
        # The first picture is a key picture, and so is the one asked for.
        assert starts[0] == starts[2] == 24 != starts[1], starts
        assert (peer.info()["repeated"] > 0) == repeats


def test_clock(peer):
    """The clock in the arrival reports starts again every 12 days."""
    call = Call(peer)
    assert call.run()["state"] == 2
    _, outbound = call.browser.sessions()
    wrap = (1 << 24) * 64000
    ahead = wrap - call.now - 3_000_000
    rates, reported = [], 0
    for step in range(3000):
        call.now += 2000
        if step % 16 == 0:
            peer.call("f", struct.pack("<qqc", 640, 360, b"n" if step < 2000 else b"m"), call.now)
        arrived = []
        for _, data in peer.poll(call.now)[0]:
            if data[0] < 128:
                call.take(data)
            elif data[1] & 127 == 108:
                at = 16
                while data[at] >> 4 != 4:
                    at += 2 + (data[at] & 15)
                arrived.append(struct.unpack(">H", data[at + 1:at + 3])[0])
        if arrived:
            assert arrived == list(range(arrived[0], arrived[0] + len(arrived)))
            clock = (call.now + ahead) % wrap
            body = struct.pack(">IIHHI", 1, 1, arrived[0], len(arrived), clock // 64000 << 8 | reported & 255)
            body += struct.pack(">HH", 0x4000 | len(arrived), clock % 64000 // 250) + bytes(2 * len(arrived) - 2)
            body += bytes(-len(body) % 4)
            peer.receive(BROWSER, outbound.protect_rtcp(b"\x8f\xcd" + struct.pack(">H", len(body) // 4) + body), call.now)
            reported += 1
        rates.append(peer.info()["arriving"])
        assert peer.info()["waiting"] < 5000
    assert min(rates[600:1400]) > 1_000_000, "before"
    assert min(rates[1800:2000]) > 1_000_000, "after"
    assert max(rates[2600:]) < 500_000, "quiet"


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


assert crc32c(b"123456789") == 0xE3069283


def chunk(kind, flags, body):
    return struct.pack(">BBH", kind, flags, 4 + len(body)) + body + bytes(-len(body) % 4)


class Association:
    """The browser's side of SCTP, one packet at a time."""

    def __init__(self, peer, first=0xFFFFFFF0):
        self.peer, self.call = peer, Call(peer, channels=True)
        assert self.call.run()["state"] == 2
        self.first, self.tag, self.chunks = first, 0, []
        self.send(chunk(1, 0, struct.pack(">IIHHI", 77, 100_000, 1024, 1024, first)))
        kind, _, body = self.chunks.pop()
        self.tag, _, _, _, self.theirs = struct.unpack(">IIHHI", body[:16])
        assert kind == 2 and body[16:20] == b"\0\x07\0\x14"
        self.send(chunk(10, 0, body[20:36]))
        assert self.chunks.pop()[0] == 11

    def send(self, *chunks):
        packet = struct.pack(">HHII", 5000, 5000, self.tag, 0) + b"".join(chunks)
        self.raw(packet[:8] + struct.pack("<I", crc32c(packet)) + packet[12:])

    def raw(self, packet):
        call = self.call
        call.browser.dtls.send(packet)
        for data in call.browser.advance():
            self.peer.receive(BROWSER, data, call.now)
        self.poll()

    def poll(self, later=0):
        self.call.now += later
        browser = self.call.browser
        for _, data in self.peer.poll(self.call.now)[0]:
            self.call.take(data)
        for packet in browser.content:
            assert struct.unpack("<I", packet[8:12])[0] == crc32c(packet[:8] + bytes(4) + packet[12:])
            assert struct.unpack(">HHI", packet[:8]) == (5000, 5000, 77) and len(packet) <= 1150
            at = 12
            while at < len(packet):
                kind, flags, size = struct.unpack(">BBH", packet[at:at + 4])
                self.chunks.append((kind, flags, packet[at + 4:at + size]))
                at += (size + 3) // 4 * 4
        browser.content.clear()

    def data(self, number, stream, order, kind, data, flags=3):
        return chunk(0, flags, struct.pack(">IHHI", (self.first + number) & 0xFFFFFFFF, stream, order, kind) + data)

    def opening(self, number, stream, name, kind=0):
        return self.data(number, stream, 0, 50, struct.pack(">BBHIHH", 3, kind, 0, 0, len(name), 0) + name)

    def report(self):
        """The last report: up to where all came, and the runs after that."""
        body = [c[2] for c in self.chunks if c[0] == 3][-1]
        done, room, count, _ = struct.unpack(">IIHH", body[:12])
        return (done - self.first) & 0xFFFFFFFF, [struct.unpack(">HH", body[12 + 4 * i:16 + 4 * i]) for i in range(count)], room


def test_channels(peer):
    a = Association(peer)
    # Unordered data may come before its channel. Numbers wrap on the way.
    a.send(a.data(1, 3, 0, 51, b"early", 7))
    assert a.report()[:2] == (0xFFFFFFFF, [(2, 2)]) and peer.messages() == []
    a.send(a.opening(0, 3, b"loose", 0x81))
    assert a.report()[:2] == (1, []) and peer.messages() == [(3, "loose", "early")]
    assert [c[2][4:] for c in a.chunks if c[0] == 0] == [b"\0\x03\0\0\0\0\0\x32\x02"]
    a.send(chunk(3, 0, struct.pack(">IIHH", a.theirs, 100_000, 0, 0)))
    a.send(a.opening(2, 5, b"keys"))
    a.send(chunk(3, 0, struct.pack(">IIHH", a.theirs + 1, 100_000, 0, 0)))
    # Pieces in the worst order, all of them twice.
    pieces = [a.data(3, 5, 1, 53, b"A" * 1000, 2), a.data(4, 5, 1, 53, b"B" * 1000, 0), a.data(5, 5, 1, 53, b"C", 1),
              a.data(6, 5, 2, 51, b"next"), a.data(7, 3, 0, 51, b"at once", 7)]
    for piece in reversed(pieces[1:]):
        a.send(piece)
        a.send(piece)
    assert a.report()[:2] == (2, [(2, 5)]) and peer.messages() == [(3, "loose", "at once")]
    a.send(pieces[0])
    assert a.report()[:2] == (7, []) and peer.messages() == [(5, "keys", b"A" * 1000 + b"B" * 1000 + b"C"), (5, "keys", "next")]
    # The browser gives up on 8 and 9: half a message and a whole one.
    a.send(a.data(8, 5, 3, 51, b"half", 2), a.data(10, 5, 5, 51, b"after"))
    assert peer.messages() == []
    a.send(chunk(192, 0, struct.pack(">IHH", (a.first + 9) & 0xFFFFFFFF, 5, 4)))
    assert a.report()[0] == 10 and peer.messages() == [(5, "keys", "after")]
    # Our messages: repeated until they arrive, and at once after three reports.
    a.chunks.clear()
    for i in range(6):
        assert peer.send(5, f"m{i}")
    a.poll()
    assert [c[2][12:] for c in a.chunks] == [b"m0", b"m1", b"m2", b"m3", b"m4", b"m5"]
    a.chunks.clear()
    for i in range(3):
        a.send(chunk(3, 0, struct.pack(">IIHHHH", (a.theirs + 1) & 0xFFFFFFFF, 100_000, 1, 0, 2, 3 + i)))
    assert [c[2][12:] for c in a.chunks] == [b"m0"]
    a.poll(later=2_000_000)
    assert b"m0" in [c[2][12:] for c in a.chunks][1:]
    a.send(chunk(3, 0, struct.pack(">IIHH", (a.theirs + 7) & 0xFFFFFFFF, 0, 0, 0)))
    # No room at the browser: one message asks, the others wait.
    a.chunks.clear()
    assert peer.send(5, b"x" * 5000) and not peer.send(5, b"x" * 16385) and not peer.send(9, b"x")
    a.poll()
    assert len(a.chunks) == 1
    for done in range(8, 13):
        a.send(chunk(3, 0, struct.pack(">IIHH", (a.theirs + done) & 0xFFFFFFFF, 100_000, 0, 0)))
    sent = {c[2][:4]: c[2][12:] for c in a.chunks if c[0] == 0}
    assert b"".join(sent.values()) == b"x" * 5000
    # Closing: the answer, and the same for the other direction until confirmed.
    a.chunks.clear()
    reset = struct.pack(">HHIIIH", 13, 18, a.first, 0, (a.first + 10) & 0xFFFFFFFF, 5) + b"\0\0"
    a.send(chunk(130, 0, reset))
    a.send(chunk(130, 0, reset))
    answers = [c[2] for c in a.chunks if c[0] == 130]
    assert answers.count(struct.pack(">HHII", 16, 12, a.first, 1)) == 2
    assert sum(x[:2] == b"\0\x0d" and x[16:18] == b"\0\x05" for x in answers) == 1
    a.poll(later=1_000_000)
    assert sum(c[2][:2] == b"\0\x0d" for c in a.chunks if c[0] == 130) == 2
    a.send(chunk(130, 0, struct.pack(">HHII", 16, 12, a.theirs, 1)))
    a.chunks.clear()
    a.poll(later=2_000_000)
    assert not a.chunks and not peer.send(5, "gone")
    # The number can be used again.
    a.send(a.opening(11, 5, b"new"), a.data(12, 5, 1, 56, b"\0"))
    assert peer.messages() == [(5, "new", "")] and peer.send(5, "hello")
    # Who does not take the messages gets no more than there is room for.
    for i in range(13, 1100):
        a.send(a.data(i, 3, 0, 51, b"flood", 7))
    done, _, room = a.report()
    assert done == 1036 and room < 1100, (done, room)
    assert len(peer.messages()) == 1024
    a.send(a.data(1037, 3, 0, 51, b"flood", 7))
    assert a.report()[0] == 1037 and a.report()[2] > 100_000

    # One lost packet holds up many small messages, and every second one is a
    # position that the browser gives up on.
    a = Association(peer)
    a.send(a.opening(0, 1, b"keys"), a.opening(1, 3, b"moves", 0x81))
    for i in range(150):
        a.send(a.data(3 + 2 * i, 1, 2 + i, 51, b"key %d" % i))
    assert a.report()[:2] == (1, [(k, k) for k in range(2, 302, 2)]) and peer.messages() == []
    a.send(a.data(2, 1, 1, 51, b"lost"), chunk(192, 0, struct.pack(">I", (a.first + 300) & 0xFFFFFFFF)))
    assert a.report()[:2] == (301, [])
    assert [m[2] for m in peer.messages()] == ["lost"] + [f"key {i}" for i in range(150)]
    # A long report shares a packet with a long answer, which `poll` measures.
    for i in range(220):
        a.send(a.data(303 + 2 * i, 3, 0, 51, b"x", 7))
    a.send(a.data(303, 3, 0, 51, b"x", 7), chunk(4, 0, b"h" * 560))
    assert any(c[0] == 5 and len(c[2]) == 560 for c in a.chunks) and len(a.report()[1]) > 100
    # The same the other way: nothing is refused while the first is missing.
    a.chunks.clear()
    for i in range(300):
        assert peer.send(1, f"back {i}")
        a.poll()
    a.poll(later=2_000_000)
    for _ in range(100):
        got = {(struct.unpack(">I", c[2][:4])[0] - a.theirs) & 0xFFFFFFFF: c[2][12:] for c in a.chunks if c[0] == 0}
        done = 1
        while done + 1 in got:
            done += 1
        if done == 301:
            break
        a.send(chunk(3, 0, struct.pack(">IIHH", (a.theirs + done) & 0xFFFFFFFF, 100_000, 0, 0)))
    assert [got[i + 2] for i in range(300)] == [b"back %d" % i for i in range(300)]

    call = Call(peer)
    assert "m=application 0 " in call.answer and "sctp-port" not in call.answer


def test_stray_messages(peer):
    """Messages on streams that no channel uses do not hold up the others."""
    a = Association(peer)
    a.send(a.opening(0, 1, b"keys"))
    for i in range(1, 1100):
        a.send(a.data(i, 7, i, 51, b"stray"))
    a.send(a.data(1100, 1, 1, 51, b"key"))
    assert a.report()[0] == 1100 and a.report()[2] > 1_000_000, a.report()
    assert peer.messages() == [(1, "keys", "key")]
    # While the message that opens a channel may still come, what follows waits.
    a.send(a.data(1102, 9, 1, 51, b"first"), a.data(1103, 9, 0, 51, b"loose", 7))
    assert peer.messages() == []
    a.send(a.opening(1101, 9, b"late"))
    assert peer.messages() == [(9, "late", "first"), (9, "late", "loose")]
    # The same if that message comes in pieces.
    opening = struct.pack(">BBHIHH", 3, 0, 0, 0, 5, 0) + b"split"
    a.send(a.data(1104, 11, 0, 50, opening[:6], 2), a.data(1106, 11, 1, 51, b"second"))
    a.send(a.data(1105, 11, 0, 50, opening[6:], 1))
    assert peer.messages() == [(11, "split", "second")]
    # One channel more than there is room for: its messages go as well.
    for i in range(17):
        a.send(a.opening(1107 + i, 21 + 2 * i, b"many"))
    for i in range(1124, 2200):
        a.send(a.data(i, 53, 1, 51, b"stray"))
    a.send(a.data(2200, 1, 2, 51, b"key"))
    assert peer.messages() == [(1, "keys", "key")]


def test_hostile_channels(peer):
    """A page that writes nonsense into its data channels harms nobody."""
    rng = random.Random(6)
    for round_ in range(12):
        a = Association(peer, first=rng.choice([0, 0xFFFFFF80, 0x7FFFFFC0]))
        a.send(a.opening(0, 1, b"a"), a.opening(1, 3, b"b" * 200, 0x80))
        number = 2
        for i in range(400):
            chunks = []
            for _ in range(rng.choice([1, 1, 2, 5])):
                near = (number + rng.randrange(-3, 40)) if rng.random() < 0.9 else rng.getrandbits(32)
                what = rng.randrange(9)
                if what < 4:
                    chunks.append(a.data(near, rng.choice([1, 3, 5, 2000]), rng.randrange(4), rng.choice([50, 51, 53, 56, 9]),
                                         rng.randbytes(rng.choice([0, 1, 12, 13, 700])), rng.randrange(8)))
                    number += 1
                elif what == 4:
                    chunks.append(chunk(3, 0, struct.pack(">IIHH", (a.theirs + rng.randrange(-2, 9)) & 0xFFFFFFFF, rng.choice([0, 5000]),
                                                          rng.randrange(4), 0) + rng.randbytes(4 * rng.randrange(4))))
                elif what == 5:
                    chunks.append(chunk(192, 0, struct.pack(">I", (a.first + near) & 0xFFFFFFFF) + rng.randbytes(rng.randrange(9))))
                elif what == 6:
                    chunks.append(chunk(130, 0, struct.pack(">HHIIIH", rng.choice([13, 16]), rng.choice([16, 18, 12, 3]),
                                                            (a.first + rng.randrange(4)) & 0xFFFFFFFF, rng.randrange(3), a.first, 1) + b"\0\0"))
                elif what == 7:
                    chunks.append(chunk(rng.choice([4, 9, 10, 11, 2, 64, 200]), rng.randrange(256), rng.randbytes(rng.randrange(700))))
                else:
                    broken = bytearray(a.opening(near, rng.randrange(40), b"name"))
                    broken[rng.randrange(len(broken))] ^= 1 << rng.randrange(8)
                    chunks.append(bytes(broken))
            joined = b"".join(chunks)[:1100]
            a.send(joined[:rng.randrange(len(joined) + 1)] if rng.random() < 0.2 else joined)
            if rng.random() < 0.3:
                peer.messages()
            peer.send(rng.choice([1, 3, 5]), rng.randbytes(rng.choice([0, 5, 3000])))
            a.poll(later=rng.choice([0, 1000, 400_000]) if i % 3 == 0 else 0)
            a.chunks.clear()
            if rng.random() < 0.05:
                a.raw(rng.randbytes(rng.randrange(1, 60)))
            peer.receive(BROWSER, a.call.request(), a.call.now)
        assert peer.info()["state"] == 2, peer.info()


def test_repeats(peer):
    """Handshakes survive loss, duplicates and a wrong order."""
    rng = random.Random(3)
    for seed in range(12):
        def mangle(replies):
            out = [record for reply in replies for record in split_records(reply)]
            rng.shuffle(out)
            return [r for r in out for _ in range(rng.choice([0, 1, 1, 1, 2]))]
        call = Call(peer, mangle=mangle)
        info = None
        for _ in range(30):
            info = call.run(steps=5, step=100_000)
            if info["state"] == 2:
                break
            if call.now > 25_000_000:
                break
            # OpenSSL's timer runs on real time, so repeat for it.
            for reply in mangle(next((f for f in reversed(call.sent_flights) if f), [])):
                peer.receive(BROWSER, reply, call.now)
        assert info["state"] == 2, (seed, info)


def test_imposters(peer):
    """A wrong certificate, a wrong password and strangers get nowhere."""
    call = Call(peer)
    call.browser = Browser(CM, b"X25519:P-256")
    info = call.run()
    assert info["state"] == 3 and "certificate" in info["problem"], info

    call = Call(peer)
    call.password = "x" * 24
    info = call.run(steps=3)
    assert info["state"] == 1 and not call.sent_flights

    call = Call(peer)
    call.run()
    assert not peer.receive(("192.0.2.8", 9), b"\x80\xc8" + bytes(40), call.now)


def test_forgets_key(peer):
    """However a connection ends, the peer's copy of the private key goes."""
    call = Call(peer)
    assert call.run()["key"]
    peer.close(call.now)
    assert not peer.info()["key"]
    call = Call(peer)
    call.browser = Browser(CM, b"X25519:P-256")
    info = call.run()
    assert info["state"] == 3 and not info["key"], info
    # The caller's own key still serves the next connection.
    assert Call(peer).run()["state"] == 2


def test_silence(peer):
    """A browser that vanishes is noticed after the timeout, not before."""
    call = Call(peer)
    call.run()
    start = call.now
    while peer.info()["state"] == 2:
        call.now += 100_000
        peer.poll(call.now)
        assert call.now - start < 10_000_000
    assert 4_000_000 < call.now - start < 8_000_000 and "gone" in peer.info()["problem"]


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.choice([1, 1, 2, 8])):
        what = rng.randrange(4)
        if what == 0 and data:
            data[rng.randrange(len(data))] = rng.choice([0, 1, 127, 128, 255, rng.randrange(256)])
        elif what == 1:
            del data[rng.randrange(len(data) + 1):]
        elif what == 2 and data:
            at = rng.randrange(len(data))
            data[at:at] = data[at:at + rng.randrange(40)]
        elif data:
            at = rng.randrange(len(data))
            del data[at:at + rng.randrange(20)]
    return bytes(data)


def test_hostile(peer):
    rng = random.Random(4)

    for _ in range(3000):
        peer.open()
        peer.accept(mutate(rng, (OFFER % (PASSWORD, ":".join(["AB"] * 32))).encode()))
        peer.poll()
    # The server's half of the handshake, each time with something broken.
    for _ in range(150):
        call = Call(peer, mangle=lambda replies: [mutate(rng, r) if rng.random() < 0.7 else r for r in replies])
        call.run(steps=8, step=300_000)
        for _ in range(20):
            peer.receive(BROWSER, mutate(rng, call.request()), call.now)
    # An authentic browser that sends nonsense in its reports.
    call = Call(peer)
    call.run()
    _, outbound = call.browser.sessions()
    peer.call("f", struct.pack("<qqc", 640, 360, b"n"), call.now)
    ssrc = int(re.search(r"a=ssrc:(\d+)", call.answer)[1])
    for i in range(20000):
        call.now += 1000
        kind, count = rng.choice([(201, 1), (205, 1), (205, 15), (206, 1), (206, 4), (200, 1), (203, 1)])
        words = rng.randrange(12)
        body = struct.pack(">II", 1, ssrc) + rng.randbytes(words * 4)
        if rng.random() < 0.5 and count == 15 and words > 2:
            body = body[:8] + struct.pack(">HH", rng.randrange(200), rng.randrange(1, 300)) + body[12:]
        size = len(body) // 4 + rng.choice([0, 0, 0, 0, 1, -1])
        peer.receive(BROWSER, outbound.protect_rtcp(bytes([0x80 | count, kind]) + struct.pack(">H", size) + body), call.now)
        if i % 50 == 0:
            for _, data in peer.poll(call.now)[0]:
                call.take(data)
            assert 300_000 <= peer.info()["bitrate"] <= 20_000_000
    assert peer.info()["state"] == 2, peer.info()


SERVER = "198.51.100.1", 3478
RELAYED = "198.51.100.1", 50000


def address_attribute(kind, address):
    a, b = struct.unpack(">HH", bytes(map(int, address[0].split("."))))
    return kind, struct.pack(">BBHHH", 0, 1, address[1] ^ 0x2112, a ^ 0x2112, b ^ 0xA442)


def read_address(value):
    port, a, b = struct.unpack(">HHH", value[2:8])
    return ".".join(map(str, struct.pack(">HH", a ^ 0x2112, b ^ 0xA442))), port ^ 0x2112


class Turn:
    """A strict TURN server between the peer and a browser, on the test's own
    clock. Has the peer's functions, so that a Call can use it instead."""

    def __init__(self, peer, name="ann", password="pa:ss"):
        self.peer, self.name = peer, name
        self.key = hashlib.md5(f"{name}:realm:{password}".encode()).digest()
        self.until = 0
        self.permitted, self.channels, self.log = {}, {}, []
        self.nonce_life = 500_000_000
        self.refuse = None                          # error for allocations
        self.only = False                           # nothing may go past it
        self.held = False                           # an allocation of an earlier program

    def __getattr__(self, name):
        return getattr(self.peer, name)

    def nonce(self, now):
        return b"nonce %d" % (now // self.nonce_life)

    def answer(self, data, now):
        """What the server says to a request. None if it is something to pass on."""
        kind, transaction, at, values = struct.unpack(">H", data[:2])[0], data[8:20], 20, {}
        while at < len(data):
            what, size = struct.unpack(">HH", data[at:at + 4])
            if what == 8:
                covered = data[:2] + struct.pack(">H", at + 4) + data[4:at]
                values[8] = hmac.digest(self.key, covered, "sha1") == data[at + 4:at + 24]
            values[what] = data[at + 4:at + 4 + size] if what != 8 else values[8]
            at += 4 + (size + 3 & ~3)
        if kind == 0x16:
            who = read_address(values[0x12])
            return (who, values[0x13]) if self.permitted.get(who[0], 0) > now else None

        def error(code, *more):
            self.log.append((now, kind, code))
            return stun(kind | 0x110, transaction, [(9, bytes([0, 0, code // 100, code % 100]) + b"no"), *more], None)

        def success(*attributes):
            self.log.append((now, kind, 0))
            return stun(kind | 0x100, transaction, attributes, self.key)

        asks = (0x14, b"realm"), (0x15, self.nonce(now))
        if 8 not in values or values[6] != self.name.encode() or not values[8]:
            return error(401, *asks)
        if values[0x15] != self.nonce(now):
            return error(438, *asks)
        if kind == 3:
            assert values[0x19] == b"\x11\0\0\0"
            if self.held or self.until > now:
                return error(437)
            if self.refuse:
                return error(self.refuse)
            self.until = now + 600_000_000
            return success(address_attribute(0x16, RELAYED), address_attribute(0x20, ("203.0.113.5", 1234)), (0xD, struct.pack(">I", 600)))
        if kind == 4:
            life = struct.unpack(">I", values[0xD])[0] if 0xD in values else 600
            if life == 0 and self.held:
                self.held = False
            elif self.until <= now:
                return error(437)
            self.until = now + life * 1_000_000
            return success((0xD, struct.pack(">I", life)))
        assert kind == 9, kind
        if self.until <= now:
            return error(437)
        number, who = struct.unpack(">H", values[0xC][:2])[0], read_address(values[0x12])
        assert 0x4000 <= number < 0x5000
        for other, (address, until) in self.channels.items():
            assert (other == number) == (address == who) or until + 300_000_000 < now, "a channel changed its address"
        self.channels[number] = who, now + 600_000_000
        self.permitted[who[0]] = now + 300_000_000
        return success()

    def poll(self, now):
        """Hands on what the peer sends through the server."""
        out = []
        while True:
            packets, wake = self.peer.poll(now)
            again = False
            for to, data in packets:
                if to != SERVER:
                    # A direct way, which leads nowhere here.
                    assert not self.only, to
                    continue
                assert len(data) <= 1204
                if data[0] >> 6 == 1:
                    number, size = struct.unpack(">HH", data[:4])
                    assert size == len(data) - 4
                    who, until = self.channels[number]
                    assert until > now and self.until > now and self.permitted[who[0]] > now, "sent into the void"
                    out.append((who, data[4:]))
                    continue
                reply = self.answer(data, now)
                if isinstance(reply, tuple):
                    out.append(reply)
                elif reply:
                    self.peer.receive(SERVER, reply, now)
                    again = True
            if not again:
                return out, wake

    def wrapped(self, source, data, now):
        for number, (who, until) in self.channels.items():
            if who == source and until > now:
                return struct.pack(">HH", number, len(data)) + data
        return stun(0x17, os.urandom(12), [address_attribute(0x12, source), (0x13, data)], None)

    def receive(self, source, data, now):
        if self.until <= now or self.permitted.get(source[0], 0) <= now:
            return False
        return self.peer.receive(SERVER, self.wrapped(source, data, now), now)

    def allocate(self, now, password="pa:ss"):
        self.peer.open_relay(SERVER, self.name, password, now)
        self.poll(now)
        return self.peer.info()


class RelayCall(Call):
    """A call that only the relay carries."""

    def __init__(self, peer, **more):
        turn = Turn(peer)
        info = turn.allocate(1_000_000)
        assert info["relay"] == 2, info
        turn.only = more.get("relay_only", False)
        super().__init__(turn, **more)

    def prepare(self):
        self.peer.add_relay()

    def run(self, *args, **more):
        for _ in range(2):                          # opens the channel
            self.now += 50_000
            self.peer.poll(self.now)
        return super().run(*args, **more)


def test_relay(peer):
    call = RelayCall(peer, relay_only=True)
    lines = re.findall(r"a=candidate:\d+ 1 udp (\d+) (.*)", call.answer)
    assert [l[1].strip() for l in lines] == ["198.51.100.1 50000 typ relay raddr 0.0.0.0 rport 0"], lines
    info = call.run()
    assert info["state"] == 2 and info["relayed"], info
    # Nobody gets in past the relay.
    assert not peer.receive(BROWSER, call.request(), call.now)
    check_media(call.peer, call)

    # The page moves to a port that nobody announced, as behind a strict router.
    fresh = BROWSER[0], 41000
    assert call.peer.receive(fresh, call.request(), call.now)
    seen = [to for to, _ in call.peer.poll(call.now)[0]]
    assert fresh in seen, seen

    # Hours with the same relay: nothing may expire, and nothing be asked in a hurry.
    turn, start = call.peer, call.now
    turn.log.clear()
    while call.now - start < 3 * 3600_000_000:
        packets, wake = turn.poll(call.now)
        for _, data in packets:
            if data[0] < 128:
                call.take(data)
        assert wake > call.now
        call.now = wake
    assert peer.info()["state"] == 2 and peer.info()["relayed"], peer.info()
    counts = {kind: sum(1 for _, k, e in turn.log if k == kind and e == 0) for kind in (3, 4, 9)}
    assert counts[3] == 0 and 18 <= counts[4] <= 21 and 44 <= counts[9] <= 50, counts
    assert sum(1 for _, _, e in turn.log if e) <= 24, turn.log

    # Closing tells the browser and then gives the address back.
    farewell = peer.close(call.now)
    assert len(farewell) == 2 and all(to == SERVER and data[0] >> 6 == 1 for to, data in farewell)
    [(to, data)] = peer.close_relay(call.now)
    turn.answer(data, call.now)
    assert to == SERVER and turn.until == call.now
    assert peer.close_relay(call.now) == []


def test_relay_beside(peer):
    """With both ways open, the direct one is better."""
    call = RelayCall(peer)
    kinds = re.findall(r"a=candidate:.* (\S+) (\d+) typ (\S+)", call.answer)
    assert kinds == [("203.0.113.5", "1234", "srflx"), (*map(str, RELAYED), "relay")], kinds
    assert call.run()["relayed"]
    direct = Call.request(call, [(0x25, b"")])
    assert peer.receive(BROWSER, direct, call.now)
    for _ in range(20):
        call.now += 100_000
        for to, data in peer.poll(call.now)[0]:
            if to == BROWSER and data[0] == 0:
                reply = stun(0x101, data[8:20], [address_attribute(0x20, ("10.0.0.1", 5000))], PASSWORD)
                peer.receive(BROWSER, reply, call.now)
    assert not peer.info()["relayed"] and peer.info()["state"] == 2, peer.info()


def test_relay_refusals(peer):
    now = 1_000_000
    peer.open()
    info = Turn(peer).allocate(now, "wrong")
    assert info["relay"] == 3 and "password" in info["refusal"], info
    for code, text in (486, "full"), (508, "full"), (442, "442"):
        turn = Turn(peer)
        turn.refuse = code
        info = turn.allocate(now)
        assert info["relay"] == 3 and text in info["refusal"], info
    # An address that the last program on this port did not give back.
    turn = Turn(peer)
    turn.held = True
    assert turn.allocate(now)["relay"] == 2 and not turn.held
    # The server loses the address, for example since it was started again.
    turn.until = 0
    while peer.info()["relay"] == 2:
        assert now < 700_000_000
        wake = turn.poll(now)[1]
        now = min(wake, now + 100_000_000)
    assert "437" in peer.info()["refusal"]
    # One that lost it is found out as soon as a viewer comes.
    call = RelayCall(peer)
    call.peer.until = 0
    for _ in range(2):
        call.now += 50_000
        call.peer.poll(call.now)
    assert "forgotten" in peer.info()["refusal"], peer.info()
    # Viewers with many addresses must not lock out the ones after them.
    turn = Turn(peer)
    now = 1_000_000
    turn.allocate(now)
    for viewer in range(30):
        peer.open(relay_only=True)
        peer.add_relay()
        peer.accept(OFFER % (PASSWORD, ":".join(["AB"] * 32)), now)
        for i in range(40):
            peer.call("c", b"candidate:1 1 udp 2113937151 10.0.%d.%d 5000 typ host" % (viewer, i), now)
        for _ in range(40):
            now += 50_000
            turn.poll(now)
        assert (f"10.0.{viewer}.38", 5000) in [who for who, _ in turn.channels.values()], viewer
    # A server that is not there, first and later.
    peer.open_relay(SERVER, "ann", "pa:ss", now)
    start, count = now, 0
    while peer.info()["relay"] == 1:
        packets, wake = peer.poll(now)
        count += len(packets)
        now = min(wake, now + 1_000_000)
    assert count == 7 and 10_000_000 < now - start < 40_000_000, (count, now - start)
    assert "answer" in peer.info()["refusal"]
    peer.open(relay_only=True)
    peer.add_relay()
    ok, why = peer.accept(OFFER % (PASSWORD, ":".join(["AB"] * 32)), now)
    assert not ok and "no relay" in why

    # Answers that the server did not sign, or that someone changed.
    turn = Turn(peer)
    peer.open_relay(SERVER, "ann", "pa:ss", now)
    peer.receive(SERVER, turn.answer(peer.poll(now)[0][0][1], now), now)
    [(_, request)], _ = peer.poll(now)
    good = turn.answer(request, now)
    unsigned = stun(0x103, request[8:20], [address_attribute(0x16, RELAYED), (0xD, struct.pack(">I", 600))], None)
    forged = stun(0x103, request[8:20], [address_attribute(0x16, RELAYED), (0xD, struct.pack(">I", 600))], b"guess")
    for bad in unsigned, forged:
        peer.receive(SERVER, bad, now)
        assert peer.info()["relay"] == 1
    peer.receive(("198.51.100.1", 3479), good, now)
    assert peer.info()["relay"] == 1
    peer.receive(SERVER, good, now)
    assert peer.info()["relay"] == 2


def test_hostile_relay(peer):
    """A server that sends nonsense, or asks for a new nonce for ever."""
    rng = random.Random(5)
    now = 1_000_000
    for _ in range(1500):
        turn = Turn(peer)
        peer.open_relay(SERVER, "ann", "pa:ss", now)
        for _ in range(6):
            for _, data in peer.poll(now)[0]:
                reply = turn.answer(data, now) if data[0] == 0 else None
                if isinstance(reply, bytes):
                    peer.receive(SERVER, mutate(rng, reply) if rng.random() < 0.5 else reply, now)
            now += 300_000
    call = RelayCall(peer)
    call.run()
    for _ in range(5000):
        inner = mutate(rng, call.request())
        peer.receive(SERVER, mutate(rng, call.peer.wrapped(rng.choice([BROWSER, ("192.0.2.9", 5)]), inner, call.now)), call.now)
        peer.receive(SERVER, struct.pack(">HH", 0x4000 + rng.randrange(300), rng.randrange(50)) + rng.randbytes(rng.randrange(50)), call.now)
        call.peer.poll(call.now)
    assert call.peer.info()["state"] == 2
    peer.open_relay(SERVER, "ann", "pa:ss", now)
    asked = 0
    while peer.info()["relay"] == 1:
        packets, wake = peer.poll(now)
        for _, data in packets:
            asked += 1
            asks = (9, b"\0\0\x04\x26"), (0x14, b"realm"), (0x15, os.urandom(8))
            peer.receive(SERVER, stun(0x113, data[8:20], asks, None), now)
        now += 1000
        assert asked < 10
    peer.close_relay(now)


def test_real_relay(peer):
    """The same against coturn."""
    server = relay.Relay()
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(("127.0.0.1", 0))
    client.settimeout(0.05)
    mismatches = []

    def exchange(until):
        for _ in range(100):
            for to, data in peer.poll()[0]:
                client.sendto(data, to)
            if until():
                return
            try:
                data, source = client.recvfrom(2000)
                if data[:2] == b"\x01\x13" and b"\0\0\x04\x25" in data:
                    mismatches.append(data)
                peer.receive(source, data)
            except TimeoutError:
                pass
        raise AssertionError(str(peer.info()) + server.log())

    try:
        peer.open()
        peer.open_relay(server.address, relay.NAME, "wrong")
        exchange(lambda: peer.info()["relay"] == 3)
        assert "password" in peer.info()["refusal"]
        # The second finds the address of the first still there.
        for _ in range(2):
            peer.open_relay(server.address, relay.NAME, relay.PASSWORD)
            exchange(lambda: peer.info()["relay"] == 2)
        for to, data in peer.close_relay():
            client.sendto(data, to)
        assert mismatches
        time.sleep(3)                               # that coturn takes to forget it
        mismatches.clear()
        peer.open_relay(server.address, relay.NAME, relay.PASSWORD)
        exchange(lambda: peer.info()["relay"] == 2)
        assert not mismatches, "closing did not give the address back"
        for to, data in peer.close_relay():
            client.sendto(data, to)
    finally:
        client.close()
        server.stop()


def main():
    with Peer() as peer:
        for name, test in list(globals().items()):
            if name.startswith("test_"):
                test(peer)
                print(name[5:], "ok", flush=True)


if __name__ == "__main__":
    main()
