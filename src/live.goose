// Shows a moving test picture with sound in every browser that opens
// http://localhost:8080. An example of everything a live view needs.
import std;
import os;
import h264.encoder;
import scene;
import webrtc.peer;
import webrtc.sys;

const PAGE: const u8[:] = embed_file("live.html");
const VIEWERS: i64 = 4;

struct Caller { fd: i32 = -1, since: i64 = 0, text: u8[..20000] = [] }

fn respond(fd: i32, status: const u8[:], kind: const u8[:], body: const u8[:]) {
    var out: u8[>..] = [];
    format(out, "HTTP/1.1 ", status, "\r\nContent-Type: ", kind, "\r\nContent-Length: ", body.len,
        "\r\nConnection: close\r\n\r\n", body);
    // The answer fits the socket's empty buffer.
    webrtc::tcp_send(fd, out);
}

// The value of a header, whose name is given in small letters.
fn header(head: const u8[:], name: const u8[:]) -> const u8[:] {
    for line in split(head, "\r\n") {
        let key, value, ok = split_once(line, ':');
        if !ok || key.len != name.len { continue; }
        var same = true;
        for c, i in key { if (c | 32) != name[i] { same = false; } }
        if same { return trim(value); }
    }
    return "";
}

// The parts of a complete request, or false while more has to come.
fn request_parts(text: const u8[:]) -> const u8[:], const u8[:], bool {
    let head, body, whole = split_once(text, "\r\n\r\n");
    if !whole { return "", "", false; }
    let size, ok = parse_int(header(head, "content-length"));
    return head, body, !ok || body.len >= size;
}

fn number_argument(i: i64, fallback: i64) -> i64 {
    if i >= arg_count() { return fallback; }
    var text: u8[>..] = [];
    arg(i, text);
    let v, ok = parse_int(text);
    if !ok || v < 1 || v > 65535 { write_stderr("usage: live [port] [width] [height] [fps]\n"); exit(2); }
    return v;
}

fn main() {
    let port = number_argument(1, 8080);
    let width = number_argument(2, 1280);
    let height = number_argument(3, 720);
    let fps = number_argument(4, 30);

    var identity = webrtc::Identity {};
    assert(webrtc::make_identity(identity));
    let here = webrtc::ipv4(127, 0, 0, 1, port as u16);
    let web, web_error = webrtc::tcp_listen(here);
    let udp, udp_error = webrtc::udp_open(0);
    if web_error < 0 || udp_error < 0 { print("cannot open a socket (errno ", -min(web_error, udp_error), ")"); return; }
    var addresses: webrtc::Address[..8] = [];
    webrtc::local_addresses(webrtc::local_port(udp), addresses);
    var ours: u8[>..] = [];
    format(ours, "http://localhost:", port);
    print("open ", ours);
    flush_stdout();

    var peers: webrtc::Peer[>..] = [];
    for i in VIEWERS { peers.push(webrtc::Peer {}); }
    var callers: Caller[4] = [Caller {}; 4];
    var encoder = h264::Encoder {};
    h264::start(encoder, h264::Settings { width: width, height: height, fps: fps, .. });
    var pixels: u8[>..] = [];
    var picture: u8[>..] = [];
    var samples: f32[>..] = [];
    var sound_at: i64 = 0;
    var picture_at: i64 = 0;
    var buffer: u8[2048] = [0; 2048];
    var packet: u8[>..] = [];

    loop {
        var now = clock_ns() / 1000;
        // New viewers: each posts an offer and gets the answer back.
        let fresh = webrtc::tcp_accept(web);
        if fresh >= 0 {
            var place: i64 = -1;
            for &c, i in callers { if c.fd < 0 || now - c.since > 5000000 { place = i; } }
            if place < 0 { webrtc::sys_close(fresh as i32); }
            else {
                webrtc::sys_close(callers[place].fd);
                callers[place] = Caller { fd: fresh as i32, since: now, .. };
            }
        }
        for &c in callers {
            if c.fd < 0 { continue; }
            let n = webrtc::tcp_receive(c.fd, buffer);
            if n > 0 && c.text.len + n <= c.text.cap { c.text.append(buffer[..n]); }
            else if n != -11 { webrtc::sys_close(c.fd); c = Caller {}; continue; }
            let head, body, whole = request_parts(c.text);
            if !whole { continue; }
            if starts_with(head, "POST /offer ") && !(header(head, "origin") == ours) {
                // Another website is trying to look at the screen.
                respond(c.fd, "403 Forbidden", "text/plain", "wrong origin");
            } else if starts_with(head, "POST /offer ") {
                var place: i64 = -1;
                for &p, i in peers { if p.state == webrtc::State.New || p.state == webrtc::State.Closed { place = i; } }
                if place < 0 { respond(c.fd, "503 Busy", "text/plain", "all places are taken"); }
                else {
                    let p .= peers[place];
                    var answer: u8[>..] = [];
                    webrtc::open(p, identity, webrtc::Settings { level: encoder.level, timeout_ms: 5000, .. });
                    for a in addresses { webrtc::add_address(p, a); }
                    if webrtc::accept(p, now, body, answer) { respond(c.fd, "200 OK", "application/sdp", answer); }
                    else { respond(c.fd, "400 Bad Request", "text/plain", p.problem); }
                }
            } else if starts_with(head, "GET / ") { respond(c.fd, "200 OK", "text/html", PAGE); }
            else { respond(c.fd, "404 Not Found", "text/plain", "not found"); }
            webrtc::sys_close(c.fd);
            c = Caller {};
        }

        var from = webrtc::Address {};
        loop {
            let n = webrtc::udp_receive(udp, buffer, from);
            if n < 0 { break; }
            for &p in peers {
                if webrtc::belongs(p, from, buffer[..n]) { webrtc::receive(p, now, from, buffer[..n]); break; }
            }
        }

        // One encoder serves everyone, at the pace of the slowest connection.
        var watching = false;
        var clear = true;
        var bitrate: i64 = 1 << 40;
        for &p in peers {
            if p.state != webrtc::State.Connected { continue; }
            watching = true;
            bitrate = min(bitrate, p.bitrate);
            if !webrtc::ready(p) { clear = false; }
            if webrtc::take_key_request(p, now) { h264::request_key(encoder); }
        }
        if watching && now >= picture_at {
            if clear {
                draw_scene(pixels, width, height, now / 1000);
                h264::set_bitrate(encoder, bitrate);
                picture.clear();
                h264::encode(encoder, pixels, width * 4, now, picture);
                for &p in peers { webrtc::send_video(p, now, picture); }
            }
            picture_at = max(picture_at + 1000000 / fps, now);
            if sound_at == 0 { sound_at = now * 48 / 1000; }
        }
        if watching {
            // The sound of the last 10 ms, as a sound card would give it.
            while (sound_at + 480) * 1000 / 48 <= now {
                tone(samples, sound_at, 480);
                for &p in peers { webrtc::send_sound(p, sound_at * 1000 / 48, samples, 1, 48000); }
                sound_at += 480;
            }
        } else { sound_at = 0; }

        now = clock_ns() / 1000;
        var wake = now + 200000;
        if watching { wake = min(picture_at, (sound_at + 480) * 1000 / 48); }
        for &p in peers {
            var to = webrtc::Address {};
            while webrtc::next_packet(p, now, to, packet) { webrtc::udp_send(udp, to, packet); }
            wake = min(wake, webrtc::next_wake(p));
        }
        let waits: i32[6] = [web.fd, udp.fd, callers[0].fd, callers[1].fd, callers[2].fd, callers[3].fd];
        webrtc::sys_wait(waits, wake - now);
    }
}
