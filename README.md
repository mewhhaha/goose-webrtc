# goose-webrtc

Streams live video and sound from a Goose program to a browser over WebRTC,
written in Goose without any C. It is made for watching a screen: pictures
show up as soon as they arrive, lost packets are repeated, and the bitrate
follows what the connection can carry.

Messages go both ways over data channels, so the viewer's mouse and keyboard
can come back. Viewers that cannot reach your program directly connect through
a relay (TURN), and you can let them connect only that way.

This is a first version. It sends video and sound but receives none, and only
talks to browsers that make the offer. Its cryptography comes from
[goose-crypto](https://github.com/mewhhaha/goose-crypto), which **nobody has
independently reviewed yet, and neither has this library**.

## Try it

```sh
./build.sh src/live.goose     # Linux x86-64
./build/live                  # then open http://localhost:8080
```

This shows a moving test picture with a tone, to up to four viewers at once,
and a mark where they point.
[src/live.goose](src/live.goose) has the encoder and the loop that sends, and
[src/room.goose](src/room.goose) the web server that swaps the session
descriptions.

To show your real screen, with the sound that the computer plays:

```sh
./build.sh src/screen.goose
./build/screen                # asks what to share, then prints an address
./build/screen 8080 SOURCE    # or captures a PipeWire node without asking
```

[src/screen.goose](src/screen.goose) captures with
[goose-pipewire](https://github.com/mewhhaha/goose-pipewire). The page opens
only on the same computer, at an address that other users cannot guess. With
`--input` it prints what viewers do with mouse and keyboard, one line each, for
another program to carry out. [src/live.html](src/live.html) describes the
lines.

Both examples take `--listen ADDRESS`, with an IPv4 address of this computer,
to let other computers open the page. Whoever has the printed address can then
watch, and with `--input` send input. The page travels over plain HTTP: video,
sound and messages are encrypted, but someone on the network in between can read
the address or change the page. Use it on a network that you trust, or put HTTPS
in front in your own program.

The screen example was tested with a private PipeWire server and a stand-in for
the desktop's dialog, not yet on a real GNOME or KDE desktop.

## Use

Place [src/webrtc](src/webrtc) and goose-crypto's `src/crypto` next to your
program's main file. Pictures come from
[goose-h264](https://github.com/mewhhaha/goose-h264) or any other source of
H.264 in the Annex B format.

A `Peer` is one viewer. It does no input or output of its own: you pass it the
datagrams that arrive, and send the ones it returns.

```goose
var identity = webrtc::Identity {};             // one for the whole program
assert(webrtc::make_identity(identity));

var p = webrtc::Peer {};
webrtc::open(p, identity, webrtc::Settings {});
webrtc::add_address(p, address);                // where the UDP socket can be reached
if !webrtc::accept(p, now, offer, answer) { print(p.problem); }
// Give `answer` back to the browser. Then, over and over:

webrtc::receive(p, now, from, datagram);        // for each one that arrived
if webrtc::take_key_request(p, now) { h264::request_key(encoder); }
if webrtc::ready(p) {
    h264::set_bitrate(encoder, p.bitrate);
    picture.clear();
    h264::encode(encoder, pixels, stride, now, picture);
    webrtc::send_video(p, now, picture);
}
while webrtc::next_packet(p, now, to, datagram) { webrtc::udp_send(socket, to, datagram); }
// Sleep until something arrives, but no longer than webrtc::next_wake(p).
```

- Times are in microseconds, of any clock that only moves forward.
- `p.state` goes from `New` to `Connecting`, `Connected` and `Closed`. Then
  `p.problem` says why.
- `ready` is false while earlier pictures are still on their way out. Skip
  the picture then. Sending it would only add delay.
- `send_sound` takes samples and sends telephone quality, one channel up to
  3.6 kHz (G.711). For better sound, set `opus: true` in the settings and pass
  packets of an Opus encoder to `send_opus`.
- `close` returns the last datagrams, which tell the browser at once.
- With `channels: true` in the settings, the page can open data channels.
  `read_message` gives what it sent, until it returns false, and `send_message`
  answers. `channel_name` tells the channels apart. Text is not checked to be
  valid UTF-8.
- `belongs` finds the right peer when several share one socket.
- `discover` asks a STUN server for the public address of the socket, for
  viewers outside the local network. Call it before `accept`.
- `open_relay` and `add_relay` let viewers connect [through a relay](#through-a-relay).
- `add_candidate` takes addresses that the browser finds after its offer.

[src/webrtc/sys.goose](src/webrtc/sys.goose) has the sockets, and is the only
file that calls the operating system. It does so through the
[Linux host](https://github.com/mewhhaha/goose-to-wasm/tree/main/host/linux) of
goose-to-wasm, which `wtime-aot --host` links into the program. Copy the host's
`linux.goose` next to your main file too. [build.sh](build.sh) has the exact
commands. No C compiler is needed.

Such programs have one thread. PipeWire drops sound that nobody takes within
20 ms, so [src/screen.goose](src/screen.goose) takes it between the rows of a
picture that it encodes.

### Through a relay

A `Relay` holds an address at a TURN server, such as
[coturn](https://github.com/coturn/coturn). It stands between the socket and
the peers, and one serves all peers on that socket:

```goose
var relay = webrtc::Relay {};
webrtc::open_relay(relay, now, server, username, password);
// Exchange packets as below until relay.state is Ready. Then, for each viewer:

webrtc::open(p, identity, webrtc::Settings { relay_only: true, .. });
webrtc::add_relay(p, relay);
if !webrtc::accept(p, now, offer, answer) { print(p.problem); }

// For each datagram that arrived. This changes `from` if it came by the relay:
let data = webrtc::relay_receive(relay, now, from, datagram);
if data.len > 0 { webrtc::receive(p, now, from, data); }

// And to send:
while webrtc::next_packet(p, now, to, packet) {
    if webrtc::relay_wrap(relay, now, to, packet) { webrtc::udp_send(socket, to, packet); }
}
while webrtc::relay_next(relay, now, to, packet) { webrtc::udp_send(socket, to, packet); }
// Sleep no longer than webrtc::next_wake(p) and webrtc::relay_wake(relay).
```

- With `relay_only`, a peer names no address but the relay's and exchanges
  nothing with the browser directly. Without it, call `add_address` too. The
  relay is then only used where no direct way works.
- One relay takes 4096 addresses of viewers, and each stays taken for 16 minutes
  after its last use. A viewer can bring up to 40. If none is free, new viewers
  cannot connect and `relay.problem` says so.
- What `close` hands you goes through `relay_wrap` as well. `close_relay` gives
  the address back when the program ends.
- The relay renews itself. If `relay.state` becomes `Failed`, `relay.problem`
  says why, for example that a password with a time limit has run out. Open it
  again for the next viewers. Those that used it have to connect again.
- Give the page a TURN server too, in `iceServers`, and wait until
  `iceGatheringState` is `complete` before you send its offer. A relay only lets
  addresses through that the offer or `add_candidate` named. Set
  `iceTransportPolicy: 'relay'` to keep the page from trying anything else.
- The relay sees who talks to whom and how much. Video, sound and messages are
  encrypted between your program and the browser.

### In the browser

[src/live.html](src/live.html) has the whole page. The offer must ask to
receive (`recvonly`), and goes to your program as plain text over any channel
you trust: whoever can change it can watch.

## Limits

- Data channels are opened by the page only. At most 16 at once, with messages
  of up to 16 KB. What we send on them always arrives, also where the page asked
  for messages to be dropped instead of repeated.
- No receiving of video or sound, and no offers of our own.
- Our side reaches the TURN server over UDP only, not over TCP or TLS. The
  browser can use any of them. Tested with coturn 4.6 and Chromium, not yet with
  other servers.
- No Opus encoder.
- Nobody has tried a viewer over IPv6 yet.
- Lost packets are repeated only if the browser offers a stream for it (RTX), as
  Chromium does. Otherwise a loss costs a key picture.
- Only DTLS 1.2 with ECDSA certificates, which browsers make by default.
- Browsers name H.264 level 3.1 (720p) in their offers. Chromium plays 1080p
  all the same. Other browsers were not tried.

## Speed

From drawing a picture to Chromium showing it, on one shared 2.1 GHz Intel
Xeon that also ran the browser and a simulated connection:

| Connection | Picture | Median delay | 95% within |
|---|---|---:|---:|
| perfect | 1280x720, 30 per second | 19 ms | 31 ms |
| perfect | 1920x1080, 30 per second | 26 ms | 46 ms |
| 40 ms round trip, 5% of packets lost | 320x180 noise | 78 ms | 151 ms |
| 40 ms round trip, 1.5 Mb/s | 640x360 noise, far too much for it | 358 ms | 421 ms |

In the last case 1.4 Mb/s got through and the connection's queue stayed
below 40 ms. The delay is the time that one such picture takes at that rate. These
are single runs of [tests/browser.py](tests/browser.py).

Packing and encrypting takes about 17 µs a packet, or 1.5 ms for 100 KB
([tests/bench.goose](tests/bench.goose)). That was measured on another machine,
a 2.6 GHz Intel Xeon. The compilers used before (goosew v2026.6-26 and wtime
v0.18.53) took 23 µs there.

## Tests

```sh
python3 -m venv .venv && .venv/bin/python -m pip install -r tests/requirements.txt
./build.sh
.venv/bin/python tests/test.py       # vectors, libsrtp, OpenSSL and hostile input, needs coturn
.venv/bin/python tests/browser.py    # needs coturn, and Node with Playwright and its Chromium
./tests/build_source.sh              # needs PipeWire's headers
.venv/bin/python tests/screen.py     # needs PipeWire, WirePlumber and python3-dbus too
```

Only the tests need a C compiler, for a source of pictures that uses PipeWire's
own library. `test.py` connects to OpenSSL's DTLS, checks
the packets with libsrtp, and sends thousands of broken offers, handshakes and
reports. It also runs hours of a call through a strict stand-in for a TURN
server. `browser.py` streams to Chromium over simulated connections, some
through coturn, and reads the delay from the picture. `screen.py` runs `build/screen` against
a private PipeWire server and watches it in Chromium. Set `SYSTEM_PYTHON` if
`/usr/bin/python3` is not the one that has python3-dbus.

## Patents

H.264 is covered by patents. See the note in
[goose-h264](https://github.com/mewhhaha/goose-h264#patents).

## License

[MIT](LICENSE)
