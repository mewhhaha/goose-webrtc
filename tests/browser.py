"""Streams to Chromium over simulated connections and checks what it shows.

Needs Playwright for Node with a Chromium that has H.264. Name cases to run
only those.
"""
import asyncio
import json
import math
import os
import statistics
import struct
import sys

from link import Link
import relay
from peer import Peer, clock

PAGE = r"""<!doctype html><meta charset=utf-8><video id=v autoplay playsinline muted></video><script>
const name = location.pathname.slice(1);
const post = (path, body) => fetch(path + name, {method: 'POST', body});
const canvas = new OffscreenCanvas(24, 1), context = canvas.getContext('2d', {willReadFrequently: true});
const delays = [], relayed = name.includes('relayed');
let tone = null, presented = 0;
(async () => {
  const pc = window.pc = new RTCPeerConnection(CONFIG);
  const video = document.getElementById('v'), stream = new MediaStream();
  video.srcObject = stream;
  pc.ontrack = e => {
    stream.addTrack(e.track);
    if (e.track.kind != 'audio') return;
    const audio = new AudioContext({sampleRate: 48000}), analyser = audio.createAnalyser();
    analyser.fftSize = 16384;
    audio.createMediaStreamSource(new MediaStream([e.track])).connect(analyser);
    const bins = new Float32Array(analyser.frequencyBinCount);
    tone = () => {
      analyser.getFloatFrequencyData(bins);
      let best = 0;
      bins.forEach((v, i) => { if (v > bins[best]) best = i; });
      // How far the loudest frequency stands above all others together.
      let other = 0;
      bins.forEach((v, i) => { if (Math.abs(i - best) > 8) other += 10 ** (v / 10); });
      return {hertz: best * 48000 / 16384, level: bins[best], noise: 10 * Math.log10(other)};
    };
  };
  const onFrame = (now, about) => {
    presented = about.presentedFrames;
    // The bars along the top tell when the picture was drawn.
    const cell = Math.floor(video.videoWidth / 24);
    context.drawImage(video, 0, 0, cell * 24, Math.min(cell, video.videoHeight / 4), 0, 0, 24, 1);
    const data = context.getImageData(0, 0, 24, 1).data;
    let time = 0;
    for (let i = 0; i < 24; i++) time = time * 2 + (data[i * 4] > 127 ? 1 : 0);
    delays.push(((Date.now() % 2 ** 24) - time + 2 ** 24) % 2 ** 24);
    video.requestVideoFrameCallback(onFrame);
  };
  video.requestVideoFrameCallback(onFrame);
  if (!name.includes('silent')) pc.addTransceiver('video', {direction: 'recvonly'});
  pc.addTransceiver('audio', {direction: 'recvonly'});
  const talk = {echoes: [], opened: [], closed: []};
  if (name.includes('channel')) {
    const keys = pc.createDataChannel('keys'), pointer = pc.createDataChannel('pointer', {ordered: false, maxRetransmits: 0});
    const brief = pc.createDataChannel('brief');
    for (const c of [keys, pointer, brief]) {
      c.binaryType = 'arraybuffer';
      c.onopen = () => talk.opened.push(c.label);
      c.onclose = () => talk.closed.push(c.label);
    }
    keys.onmessage = e => talk.echoes.push(typeof e.data == 'string' ? e.data : new Uint8Array(e.data).reduce((a, b) => a + b, 0));
    brief.onmessage = e => brief.close();
    keys.onopen = async () => {
      talk.opened.push('keys');
      brief.readyState == 'open' ? brief.send('bye') : brief.addEventListener('open', () => brief.send('bye'));
      keys.send('');
      keys.send(new Uint8Array(16384).fill(3));
      for (let i = 0; i < 400; i++) {
        keys.send('key ' + i);
        if (pointer.readyState == 'open') pointer.send('move ' + i);
        await new Promise(r => setTimeout(r, 8));
      }
      try { keys.send('x'.repeat(16385)); talk.echoes.push('too long was sent'); } catch (e) {}
      keys.send(new Uint8Array(0));
    };
  }
  await pc.setLocalDescription();
  if (relayed)
    while (pc.iceGatheringState != 'complete') await new Promise(r => setTimeout(r, 10));
  const answer = await post('/offer/', pc.localDescription.sdp);
  await pc.setRemoteDescription({type: 'answer', sdp: await answer.text()});
  while (true) {
    await new Promise(r => setTimeout(r, 250));
    const out = {state: pc.connectionState, secure: pc.getReceivers()[0].transport?.state, delays: delays.splice(0), tone: tone && tone(), width: video.videoWidth, presented, talk};
    (await pc.getStats()).forEach(r => { if (r.type == 'inbound-rtp') out[r.kind] = r; });
    if (relayed) {
      const pair = pc.getReceivers()[0].transport?.iceTransport.getSelectedCandidatePair();
      out.route = pair && pair.local.type + ' to ' + pair.remote.type;
    }
    const reply = await post('/report/', JSON.stringify(out));
    if (await reply.text() == 'close') { pc.close(); return; }
  }
})().catch(e => post('/report/', JSON.stringify({error: String(e)})));
</script>"""
SCRIPT = """
const {chromium} = require('playwright');
(async () => {
  const browser = await chromium.launch({args: ['--autoplay-policy=no-user-gesture-required']});
  for (const url of process.argv.slice(1)) {
    const page = await (await browser.newContext()).newPage();
    page.on('console', m => console.error(m.text()));
    await page.goto(url, {waitUntil: 'commit', timeout: 10000});
  }
  process.stdin.resume();
  process.stdin.on('end', () => browser.close());
})().catch(e => { console.error(e); process.exit(1); });
"""
WARM_UP = 2.0


class Case:
    """One browser page and one peer. Subclasses say what to send and check."""
    seconds = 6.0
    link = {}
    size = 1280, 720
    kind = "m"
    fps = 30
    opus = False
    channels = False
    relay_only = False
    config = {}
    bitrate = 2_500_000
    most = 20_000_000

    def __init__(self):
        self.reports, self.infos, self.started, self.finished = [], [], None, asyncio.Event()

    async def answer(self, offer):
        self.peer = Peer()
        self.link = await Link(self.peer, **self.link).open()
        self.peer.open(self.bitrate, self.opus, self.most, self.channels, self.relay_only)
        await self.prepare()
        ok, text = self.peer.accept(offer)
        assert ok, text
        self.link.flush()
        self.task = asyncio.create_task(self.run())
        return text

    async def prepare(self):
        self.peer.add_address(self.link.address)

    async def run(self):
        loop = asyncio.get_running_loop()
        while self.peer.info()["state"] != 2:
            await asyncio.sleep(0.01)
            assert self.peer.info()["state"] != 3, self.peer.info()
        self.started = start = loop.time()
        frame, sound = 0, 0
        while loop.time() - start < self.seconds or (self.busy() and loop.time() - start < 30):
            passed = loop.time() - start
            if passed >= frame / self.fps:
                frame = int(passed * self.fps) + 1
                self.peer.frame(*self.size, self.kind)
                self.infos.append((passed, self.peer.info()))
            while passed >= (sound + 1) * 0.02:
                self.send_sound(sound)
                sound += 1
            self.step()
            self.link.flush()
            await asyncio.sleep(0.004)
        await self.end()
        self.finished.set()

    def send_sound(self, i):
        samples = [0.25 * math.sin(2 * math.pi * 440 * (i * 960 + k) / 48000) for k in range(960)]
        both = [v for s in samples for v in (s, s)]
        self.peer.sound(struct.pack(f"<{len(both)}f", *both), 2, 48000, clock() - 20000)

    def step(self):
        pass

    def busy(self):
        """Whether to go on after the usual time."""
        return False

    async def end(self):
        pass

    def stop(self):
        if hasattr(self, "task"):
            self.task.cancel()
            self.link.stop()
            self.peer.__exit__()

    def history(self):
        """What happened when, to tell a slow sender from a slow browser."""
        for t, r in self.reports:
            sent = sum(1 for at, _ in self.infos if at <= t)
            print(f"  {t:5.2f} s: {sent} drawn, {r.get('video', {}).get('framesDecoded', 0)} decoded, {r['presented']} shown, delays {r['delays']}")

    # What came of it, after the first seconds.
    def late(self):
        return [r for t, r in self.reports if t > WARM_UP]

    def delay(self):
        values = [d for r in self.late() for d in r["delays"]]
        return statistics.median(values), sorted(values)[int(len(values) * 0.95)], len(values)

    def summary(self):
        last = self.late()[-1]
        video, audio = last.get("video", {}), last["audio"]
        text = ""
        if video:
            median, high, _ = self.delay()
            text = (f"{video['framesDecoded']} pictures, delay {median:.0f} ms, 95% within {high:.0f} ms, "
                    f"{video['packetsLost']} lost, {video.get('retransmittedPacketsReceived', 0)} repeated, "
                    f"{video['pliCount']} key requests, {video['freezeCount']} freezes, "
                    f"estimate {self.infos[-1][1]['bitrate'] / 1e6:.1f} Mb/s, carried "
                    f"{self.link.bytes * 8 / self.seconds / 1e6:.1f} Mb/s, {self.link.overflowed} overflowed; ")
        return text + f"tone {last['tone']['hertz']:.0f} Hz"

    def check(self):
        last = self.late()[-1]
        assert last["state"] == "connected", last["state"]
        assert abs(last["tone"]["hertz"] - 440) < 6, last["tone"]
        if "video" in last:
            assert last["width"] == self.size[0]


class Clean(Case):
    def check(self):
        super().check()
        video = self.late()[-1]["video"]
        median, high, count = self.delay()
        assert video["packetsLost"] == 0 and video["pliCount"] == 0 and video["framesDropped"] < 5
        assert count > (self.seconds - WARM_UP) * self.fps * 0.8, count
        assert median < 100, median
        # Telephone sound is noisy, but not that noisy.
        tone = self.late()[-1]["tone"]
        assert tone["noise"] < tone["level"] - 20, tone


class FullHd(Clean):
    size = 1920, 1080


class Lossy(Case):
    link = dict(delay=0.02, loss=0.05)
    kind = "n"
    size = 320, 180
    most = 6_000_000

    def check(self):
        super().check()
        video = self.late()[-1]["video"]
        assert video["retransmittedPacketsReceived"] > 10, video
        assert video["pliCount"] <= 2, video["pliCount"]
        assert self.delay()[0] < 200, self.delay()


class Narrow(Case):
    """More to send than the connection carries: fill it, but no queue."""
    seconds = 14.0
    link = dict(rate=1.5e6, delay=0.02, queue=0.5)
    kind = "n"
    size = 640, 360
    bitrate = 4_000_000

    def check(self):
        super().check()
        rates = [i["bitrate"] for t, i in self.infos if t > 5]
        assert 0.5e6 < statistics.median(rates) < 1.6e6, statistics.median(rates)
        # What counts is the queue on the way. Most of the delay is the time that
        # such a picture takes to encode and to pass, about 0.3 s at this rate.
        waits = [i["waiting"] / 1000 for t, i in self.infos if t > WARM_UP]
        assert statistics.median(waits) < 40 and sorted(waits)[int(len(waits) * 0.95)] < 150, sorted(waits)[::20]
        assert self.delay()[0] < 700, self.delay()


class Endless(Narrow):
    """The same without any pause between the pictures."""
    size = 320, 180

    def check(self):
        super().check()
        waits = sorted(i["waiting"] / 1000 for t, i in self.infos if t > WARM_UP)
        assert waits[int(len(waits) * 0.95)] < 40, waits[::20]


class Slides(Case):
    """Quiet, but every two seconds the whole screen changes."""
    seconds = 10.0
    link = dict(rate=20e6, delay=0.01)
    kind = "s"

    def check(self):
        super().check()
        assert self.infos[-1][1]["bitrate"] > 6e6, self.infos[-1]


class Opus(Case):
    opus = True

    def __init__(self):
        super().__init__()
        import av
        self.encoder = av.CodecContext.create("libopus", "w")
        self.encoder.sample_rate, self.encoder.layout, self.encoder.format = 48000, "stereo", "flt"
        self.encoder.open()

    def send_sound(self, i):
        import av
        import numpy
        t = numpy.arange(i * 960, (i + 1) * 960) / 48000
        wave = numpy.sin(2 * numpy.pi * 440 * t).astype(numpy.float32) * 0.25
        frame = av.AudioFrame.from_ndarray(numpy.repeat(wave, 2)[None], format="flt", layout="stereo")
        frame.sample_rate, frame.pts = 48000, i * 960
        for packet in self.encoder.encode(frame):
            self.peer.opus(bytes(packet), clock() - 20000)


class Silent(Case):
    """Sound without video."""


class Channel(Case):
    """Messages both ways while a tenth of all packets gets lost."""
    seconds = 9.0
    link = dict(delay=0.02, loss=0.1, loss_back=0.1)
    channels = True

    def __init__(self):
        super().__init__()
        self.keys, self.moves, self.back = [], [], []

    def step(self):
        for channel, name, data in self.peer.messages():
            if name == "pointer":
                self.moves.append(data)
                continue
            if name == "keys":
                self.keys.append(data)
            self.back.append((channel, data))
        # What does not fit now has to wait.
        while self.back and self.peer.send(*self.back[0]):
            self.back.pop(0)

    def busy(self):
        # A channel only closes once a pause lets everything before it arrive.
        talk = self.reports[-1][1]["talk"] if self.reports else None
        return not talk or 0 not in talk["echoes"] or not talk["closed"]

    def check(self):
        super().check()
        keys = [f"key {i}" for i in range(400)]
        assert self.keys == ["", bytes([3]) * 16384, *keys, b""], [k for k in self.keys if len(k) < 100]
        talk = self.late()[-1]["talk"]
        assert talk["echoes"] == ["", 3 * 16384, *keys, 0], talk["echoes"]
        assert sorted(talk["opened"]) == ["brief", "keys", "pointer"] and talk["closed"] == ["brief"], talk
        # Nothing repeats a lost position of the pointer, but the rest arrives.
        assert len(set(self.moves)) == len(self.moves) and 300 < len(self.moves) < 400, len(self.moves)


class Leaves(Case):
    """The browser closes the page: the peer notices at once."""
    seconds = 3.0

    async def end(self):
        self.leave = True
        for _ in range(40):
            await asyncio.sleep(0.05)
            if self.peer.info()["state"] == 3:
                return
        raise AssertionError("the peer did not notice")


class Farewell(Case):
    """The peer closes: the browser notices at once."""
    seconds = 3.0

    async def end(self):
        for to, data in self.peer.close():
            self.link.transport.sendto(data, to)
        for _ in range(60):
            await asyncio.sleep(0.05)
            if self.reports[-1][1]["secure"] == "closed":
                return
        raise AssertionError(self.reports[-1][1]["secure"])

    def check(self):
        pass


class Public(Case):
    """Connects by an address that only a STUN server told the peer."""
    seconds = 3.0

    async def prepare(self):
        class Server(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, source):
                ip = bytes(a ^ b for a, b in zip(bytes(map(int, source[0].split("."))), b"\x21\x12\xa4\x42"))
                body = struct.pack(">HHBBH", 0x20, 8, 0, 1, source[1] ^ 0x2112) + ip
                self.transport.sendto(struct.pack(">HH", 0x101, len(body)) + data[4:20] + body, source)
        server, _ = await asyncio.get_running_loop().create_datagram_endpoint(Server, local_addr=("127.0.0.1", 0))
        self.peer.discover(server.get_extra_info("sockname"))
        while self.peer.info()["discovering"]:
            self.link.flush()
            await asyncio.sleep(0.01)
        server.close()


class Relayed(Clean):
    """Both sides may only use a TURN server."""
    seconds = 6.0
    relay_only = True
    policy = "relay"
    relayed = True
    routes = "relay to relay",
    options = ()

    def __init__(self):
        super().__init__()
        self.relay = relay.Relay(*self.options)
        address = "%s:%d" % self.relay.address
        self.config = {"iceTransportPolicy": self.policy,
                       "iceServers": [{"urls": "turn:" + address, "username": relay.NAME, "credential": relay.PASSWORD}]}

    async def prepare(self):
        # Does nothing if only the relay may be used.
        self.peer.add_address(self.link.address)
        self.peer.open_relay(self.relay.address, relay.NAME, relay.PASSWORD)
        while self.peer.info()["relay"] == 1:
            self.link.flush()
            await asyncio.sleep(0.01)
        assert self.peer.info()["relay"] == 2, self.peer.info()
        self.peer.add_relay()

    def check(self):
        super().check()
        assert self.late()[-1]["route"] in self.routes, self.late()[-1]["route"]
        assert self.infos[-1][1]["relayed"] == self.relayed

    def stop(self):
        super().stop()
        self.relay.stop()


class RelayedLossy(Relayed, Lossy):
    """The same with loss, and with a nonce that the server soon changes."""
    options = "--stale-nonce=3",
    check = Lossy.check


class RelayedChannel(Relayed, Channel):
    """What a viewer needs to use the computer: mouse and keyboard by the relay."""
    seconds = Channel.seconds
    check = Channel.check


class HalfRelayed(Relayed):
    """The page may use any address, but only finds ours at the relay."""
    policy = "all"
    routes = "host to relay", "srflx to relay", "prflx to relay"


class Unrelayed(HalfRelayed):
    """With a relay at hand, both sides find the direct way."""
    relay_only = False
    relayed = False
    routes = tuple(a + " to " + b for a in ("host", "srflx", "prflx") for b in ("host", "srflx", "prflx"))


CASES = {c.__name__.lower(): c for c in (Clean, FullHd, Lossy, Opus, Narrow, Endless, Slides, Silent, Public, Relayed, RelayedLossy, RelayedChannel, HalfRelayed, Unrelayed, Channel, Leaves, Farewell)}


async def group(names):
    cases = {name: CASES[name]() for name in names}
    loop = asyncio.get_running_loop()

    async def serve(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            size = [int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")]
            body = await reader.readexactly(size[0]) if size else b""
            path = head.split()[1].decode().strip("/").split("/")
            out = b""
            if path[0] == "offer":
                out = (await cases[path[1]].answer(body)).encode()
            elif path[0] == "report":
                case, report = cases[path[1]], json.loads(body)
                assert "error" not in report, report
                if case.started:
                    case.reports.append((loop.time() - case.started, report))
                out = b"close" if getattr(case, "leave", False) else b""
            elif path[0] in cases:
                out = PAGE.replace("CONFIG", json.dumps(cases[path[0]].config)).encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(out) + out)
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    node = await asyncio.create_subprocess_exec("node", "-e", SCRIPT, "--", *(f"http://localhost:{port}/{n}" for n in names),
                                                stdin=asyncio.subprocess.PIPE, env=os.environ)
    failed = 0
    try:
        for name, case in cases.items():
            try:
                waits = [asyncio.create_task(case.finished.wait())]
                for _ in range(400):
                    done, _ = await asyncio.wait(waits, timeout=0.1)
                    if done or (hasattr(case, "task") and case.task.done()):
                        break
                if hasattr(case, "task") and case.task.done():
                    case.task.result()
                assert case.finished.is_set(), "timed out"
                if case.late() and "tone" in case.late()[-1] and case.late()[-1]["tone"]:
                    print(f"{name}: {case.summary()}", flush=True)
                if os.environ.get("TRACE"):
                    for t, i in case.infos[::10]:
                        print(f"  {t:5.2f} s: estimate {i['bitrate'] / 1e6:5.2f} Mb/s, trip {i['trip'] / 1000:.0f} ms, waiting {i['waiting'] / 1000:.0f} ms, queued {i['queued']}, sent {i['packets']}, repeated {i['repeated']}")
                    case.history()
                case.check()
                print(f"{name} ok", flush=True)
            except AssertionError as e:
                failed += 1
                print(f"{name} FAILED: {e!r}", flush=True)
                case.history()
    finally:
        for case in cases.values():
            case.stop()
        node.stdin.close()
        await node.wait()
        server.close()
    return failed


async def main():
    names = sys.argv[1:] or list(CASES)
    if len(names) == 1:
        sys.exit(1 if await group(names) else 0)
    # Each case has its own process, since drawing and encoding hold up
    # everything else in it. Two at a time, so that they do not compete for the
    # processor. The largest pictures take most of it, so they go alone.
    places = asyncio.Semaphore(2)

    async def run(name):
        async with places:
            if name == "fullhd":
                await places.acquire()
            process = await asyncio.create_subprocess_exec(sys.executable, __file__, name, stdout=asyncio.subprocess.PIPE)
            text, _ = await process.communicate()
            if name == "fullhd":
                places.release()
            print(text.decode(), end="", flush=True)
            if process.returncode:
                print(f"{name} did not pass", flush=True)
            return process.returncode

    # First, since it waits for both places.
    names.sort(key=lambda name: name != "fullhd")
    sys.exit(1 if any(await asyncio.gather(*map(run, names))) else 0)


if __name__ == "__main__":
    asyncio.run(main())
