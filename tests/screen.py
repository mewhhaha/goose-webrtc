"""Shows a screen from a real PipeWire server in Chromium with build/screen.

Needs PipeWire with WirePlumber, and what tests/browser.py needs. The server
and the stand-in for the desktop's dialog come from goose-pipewire.
"""
import array
import json
import math
import os
import pathlib
import re
import socket
import statistics
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request
import wave

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "build/stage"))
from server import Server

SYSTEM_PYTHON = os.environ.get("SYSTEM_PYTHON", "/usr/bin/python3")     # which has python3-dbus

# Opens the page as often as asked, and prints what the first one
# showed: [when, delay by the picture's own clock, width] for each picture.
WATCH = r"""
const {chromium} = require('playwright');
const [url, seconds, viewers] = process.argv.slice(1);
const watch = async seconds => {
  const video = document.querySelector('video'), start = Date.now(), shown = [];
  const canvas = new OffscreenCanvas(24, 1), context = canvas.getContext('2d', {willReadFrequently: true});
  const read = () => {
    const cell = Math.floor(video.videoWidth / 24);
    context.drawImage(video, 0, 0, cell * 24, cell, 0, 0, 24, 1);
    const data = context.getImageData(0, 0, 24, 1).data;
    let time = 0;
    for (let i = 0; i < 24; i++) time = time * 2 + (data[i * 4] > 127 ? 1 : 0);
    return [Date.now() - start, ((Date.now() % 2 ** 24) - time + 2 ** 24) % 2 ** 24, video.videoWidth, time];
  };
  const onFrame = () => {
    shown.push(read());
    video.requestVideoFrameCallback(onFrame);
  };
  video.requestVideoFrameCallback(onFrame);
  const wait = ms => new Promise(r => setTimeout(r, ms));
  while (video.srcObject.getAudioTracks().length == 0) await wait(20);
  const audio = new AudioContext({sampleRate: 48000}), analyser = audio.createAnalyser();
  analyser.fftSize = 16384;
  analyser.smoothingTimeConstant = 0;
  audio.createMediaStreamSource(video.srcObject).connect(analyser);
  await wait(seconds * 1000);
  const bins = new Float32Array(analyser.frequencyBinCount);
  analyser.getFloatFrequencyData(bins);
  let best = 0;
  bins.forEach((v, i) => { if (v > bins[best]) best = i; });
  // How far the loudest frequency stands above all others together.
  let other = 0;
  bins.forEach((v, i) => { if (Math.abs(i - best) > 8) other += 10 ** (v / 10); });
  return {noise: 10 * Math.log10(other), shown, last: read(), hertz: best * 48000 / 16384, level: bins[best], status: document.getElementById('status').textContent};
};
(async () => {
  const browser = await chromium.launch({args: ['--autoplay-policy=no-user-gesture-required']});
  const pages = [];
  for (let i = 0; i < Number(viewers); i++) {
    const page = await (await browser.newContext()).newPage();
    await page.goto(url, {waitUntil: 'commit', timeout: 10000});
    await page.waitForSelector('#status', {state: 'attached'});
    pages.push(page.evaluate(watch, Number(seconds)));
  }
  console.log(JSON.stringify(await Promise.all(pages)));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
"""

# Without optimization, encoding fills a processor and the rate shows only how
# fast that is. What we send must then still flow: no waiting and no long gaps.
OPTIMIZED = os.environ.get("GOOSE_OPT") != "-O0"

# Moves the mouse over the page and types, and prints what the page showed.
USE = r"""
const {chromium} = require('playwright');
(async () => {
  const browser = await chromium.launch({args: ['--autoplay-policy=no-user-gesture-required']});
  const page = await (await browser.newContext({viewport: {width: 1000, height: 800}})).newPage();
  await page.goto(process.argv[1], {waitUntil: 'commit', timeout: 10000});
  await page.waitForFunction(() => document.querySelector('video')?.onpointerdown, null, {timeout: 10000});
  await page.waitForFunction(() => document.querySelector('video').videoWidth > 0);
  await page.mouse.move(100, 200);
  await page.mouse.move(500, 380);
  await page.mouse.down();
  await page.mouse.up();
  await page.mouse.wheel(0, 120);
  await page.keyboard.press('Shift+A');
  await page.evaluate(() => onkeydown({preventDefault() {}, type: 'keydown', code: 'two\nlines', key: 'x'}));
  await page.keyboard.press('Enter');
  await page.waitForTimeout(500);
  console.log(await page.evaluate(() => location.host + ' ' + document.getElementById('status').textContent));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
"""


def own_address():
    """An address of this computer that is not the loopback one, or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))     # sends nothing
            return s.getsockname()[0]
        except OSError:
            return None


class Screen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server()
        cls.server.__enter__()
        cls.addClassCleanup(cls.server.__exit__)

    def start(self, *command):
        child = self.server.start(*command)
        self.addCleanup(self.server.stop, child)
        return child

    def node(self, name):
        for o in json.loads(self.server.run("pw-dump").stdout):
            if o["type"].endswith(":Node") and o["info"]["props"].get("node.name") == name:
                return o["id"]

    def source(self, name, kind):
        self.start(ROOT / "build/source", name, kind)
        self.server.until(lambda: self.node(name), name)

    def screen(self, *arguments):
        """Starts the program and returns it with the address that it prints."""
        child = self.start(ROOT / "build/screen", *arguments)
        log = pathlib.Path(child.log)
        self.server.until(lambda: child.poll() is not None or "open " in log.read_text(), "the program")
        found = re.search(r"open (\S+)", log.read_text())
        return child, found and found[1], log

    def watch(self, url, seconds, viewers=1):
        result = subprocess.run(["node", "-e", WATCH, "--", url, str(seconds), str(viewers)], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def check_moving(self, view, seconds):
        late = [d for at, d, *_ in view["shown"] if at > 2000]
        times = [2000] + [at for at, *_ in view["shown"] if 2000 < at < seconds * 1000] + [seconds * 1000]
        gap = max(b - a for a, b in zip(times, times[1:]))
        print(f"{len(late)} pictures, delay {statistics.median(late):.0f} ms, 95% within {sorted(late)[int(len(late) * .95)]} ms, "
              f"longest gap {gap:.0f} ms, tone {view['hertz']:.0f} Hz at {view['level'] or -999:.0f} dB", flush=True)
        if OPTIMIZED:
            self.assertGreater(len(late), (seconds - 2) * 30 * 0.8)
        self.assertLess(gap, 500)
        self.assertLess(statistics.median(late), 150)
        self.assertEqual(view["status"], "connected")

    def play_tone(self):
        speaker = self.server.speaker("speaker")
        self.addCleanup(self.server.stop, speaker)
        body = array.array("h", (int(8192 * math.sin(2 * math.pi * 440 * (i // 2) / 48000)) for i in range(48000 * 2 * 20))).tobytes()
        file = str(self.server.dir / "tone.wav")
        with wave.open(file, "wb") as out:
            out.setparams((2, 2, 48000, 0, "NONE", ""))
            out.writeframes(body)
        self.start("pw-play", "--volume", "1.0", "--target", "speaker", file)

    def check_tone(self, view):
        self.assertLess(abs(view["hertz"] - 440), 6)
        self.assertGreater(view["level"], -30)
        self.assertLess(view["noise"], view["level"] - 20)

    def test_moving_with_sound(self):
        self.play_tone()
        self.source("moving", "moving")
        _, url, log = self.screen("8091", "moving")
        views = self.watch(url, 6, viewers=2)
        for view in views:
            self.check_moving(view, 6)
            self.check_tone(view)
        self.assertNotIn("screen:", log.read_text())

    def test_sound_beside_large_pictures(self):
        """Pictures that take long to encode do not interrupt the sound."""
        self.play_tone()
        self.source("large", "large")
        _, url, _ = self.screen("8100", "large")
        view, = self.watch(url, 6)
        print(f"{len(view['shown'])} large pictures, tone {view['hertz']:.0f} Hz at {view['level']:.0f} dB, the rest at {view['noise']:.0f} dB", flush=True)
        self.assertGreater(len(view["shown"]), 3)
        self.check_tone(view)

    def test_still(self):
        """Nothing changes any more, but a new viewer still sees the picture."""
        self.source("still", "still")
        _, url, _ = self.screen("8092", "still")
        time.sleep(1)
        # The page may have shown its last picture before the script looks.
        views = [self.watch(url, 2)[0]["last"] for _ in range(2)]
        for _, age, width, _ in views:
            self.assertEqual(width, 960)
            self.assertTrue(1000 < age < 15000, age)
        self.assertEqual(views[0][3], views[1][3])

    def test_resize(self):
        self.source("window", "resize")
        _, url, _ = self.screen("8093", "window")
        shown = self.watch(url, 7)[0]["shown"]
        self.assertEqual({row[2] for row in shown}, {960, 640})
        self.assertEqual(shown[-1][2], 640)
        self.assertLess(statistics.median(row[1] for row in shown[-30:]), 150)

    def portal(self, behaviour):
        self.source("shared", "moving")
        portal = self.start(SYSTEM_PYTHON, "-B", ROOT / "build/stage/portal.py", str(self.node("shared")), behaviour)
        self.server.until(lambda: "ready" in pathlib.Path(portal.log).read_text(), "the dialog")

    def test_dialog(self):
        self.portal("share")
        _, url, _ = self.screen("8094")
        self.check_moving(self.watch(url, 4)[0], 4)

    def test_declined(self):
        self.portal("decline")
        child, url, log = self.screen("8095")
        self.assertEqual((child.wait(5), url, log.read_text()), (1, None, "screen: sharing was declined\n"))

    def test_source_ends(self):
        with Server() as other:
            other.start(ROOT / "build/source", "gone", "moving")
            other.until(lambda: "gone" in other.run("pw-cli", "ls", "Node").stdout, "the source")
            child = other.start(ROOT / "build/screen", "8096", "gone")
            other.until(lambda: "open " in pathlib.Path(child.log).read_text(), "the program")
            other.stop(other.children[1])
            self.assertEqual(child.wait(5), 1)

    def test_strangers(self):
        """Only who knows the address sees the page, and only it may watch."""
        self.source("private", "moving")
        _, url, _ = self.screen("8097", "private")
        self.assertRegex(url, r"^http://localhost:8097/[0-9a-f]{32}/$")

        def ask(address, origin=None, body=None):
            request = urllib.request.Request(address, data=body, headers={"Origin": origin} if origin else {})
            try:
                return urllib.request.urlopen(request, timeout=5).status
            except urllib.error.HTTPError as e:
                return e.code
        self.assertEqual(ask(url), 200)
        self.assertEqual(ask("http://localhost:8097/"), 404)
        self.assertEqual(ask("http://localhost:8097/offer", "http://localhost:8097", b"v=0"), 404)
        self.assertEqual(ask(url + "offer", "http://example.com", b"v=0"), 403)
        self.assertEqual(ask(url + "offer", None, b"v=0"), 403)
        self.assertEqual(ask(url + "offer", "http://localhost:8097", b"v=0"), 400)

    def printed(self, log):
        """What the program said besides its address and troubles with sound."""
        return [line for line in log.read_text().splitlines() if not line.startswith(("open ", "screen: "))]

    def test_input(self):
        """Another address of this computer stands in for another computer."""
        address = own_address()
        self.assertIsNotNone(address, "this test needs a network")
        self.source("used", "moving")
        _, url, log = self.screen("--listen", address, "--input", "8098", "used")
        self.assertRegex(url, rf"^http://{re.escape(address)}:8098/[0-9a-f]{{32}}/$")
        used = subprocess.run(["node", "-e", USE, "--", url], capture_output=True, text=True, timeout=60)
        self.assertEqual((used.returncode, used.stdout), (0, f"{address}:8098 connected\n"), used.stderr)
        lines = self.printed(log)
        moves = [line for line in lines if line.startswith("move ")]
        self.assertTrue(moves)
        self.assertEqual([line for line in lines if line not in moves], [
            "down 0.50000 0.50000 0", "up 0.50000 0.50000 0", "wheel 0.50000 0.50000 0 120",
            "key down ShiftLeft Shift", "key down KeyA A", "key up KeyA A", "key up ShiftLeft Shift",
            "key down Enter Enter", "key up Enter Enter"])
        # The page is not on the loopback address then.
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", 8098), 1).close()

    def test_no_input_unless_asked(self):
        self.source("watched", "moving")
        _, url, log = self.screen("8099", "watched")
        used = subprocess.run(["node", "-e", USE, "--", url], capture_output=True, text=True, timeout=60)
        self.assertIn("Timeout", used.stderr)
        self.assertEqual(self.printed(log), [])

    def test_wrong_arguments(self):
        for arguments in ["--listen"], ["--listen", "0.0.0.0", "8100", "x"], ["--other"], ["0"], ["8100", "a", "b"]:
            child, url, _ = self.screen(*arguments)
            self.assertEqual((child.wait(5), url), (2, None), arguments)


if __name__ == "__main__":
    unittest.main()
