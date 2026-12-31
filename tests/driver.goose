// Lets the Python tests run a peer: commands come in on stdin and results go
// out on stdout. Each is a little-endian size and then the content, of which
// the first byte of a command says what to do.
import std;
import os;
import binary;
import h264.encoder;
import scene;
import webrtc.peer;

fn take(buffer: u8[>..]&, count: i64) -> bool {
    while buffer.len < count { if !read_stdin(buffer, count - buffer.len) { return false; } }
    return true;
}

fn respond(body: const u8[:]) {
    var out: u8[>..] = [];
    binary::write_u32le(out, body.len as u32);
    out.append(body);
    write_stdout(out);
    flush_stdout();
}

fn read_address(r: binary::Reader&) -> webrtc::Address {
    var a = webrtc::Address {};
    let ip, _a = binary::read_bytes(r, 16);
    for i in 16 { a.ip[i] = ip[i]; }
    let port, _b = binary::read_u16le(r);
    a.port = port;
    return a;
}

fn write_packet(out: u8[>..]&, to: const webrtc::Address&, data: const u8[:]) {
    out.append(to.ip);
    binary::write_u16le(out, to.port);
    binary::write_u16le(out, data.len as u16);
    out.append(data);
}

// Pictures that are hard to compress: `seed` picks one.
fn draw_noise(pixels: u8[>..]&, width: i64, height: i64, seed: i64, coarse: i64) {
    if pixels.len != width * height * 4 { pixels.clear(); pixels.resize(width * height * 4, 0); }
    var r = rng { s: seed as! u64 };
    var row: u8[>..] = [];
    for y in height {
        if y % coarse == 0 {
            row.clear();
            for x in width / coarse + 1 {
                let v = rand_u64(r);
                for i in coarse { for c in 3 { row.push((96 + ((v >> (c * 8)) & 63)) as! u8); } row.push(0); }
            }
        }
        copy_from(pixels[y * width * 4..(y + 1) * width * 4], row[..width * 4]);
    }
}

// Whether the peer still has its copy of the certificate's private key.
fn holds_key(p: const webrtc::Peer&) -> bool {
    for b in p.identity.secret { if b != 0 { return true; } }
    return false;
}

fn main() {
    var identity = webrtc::Identity {};
    assert(webrtc::make_identity(identity));
    var relay = webrtc::Relay {};
    var p = webrtc::Peer {};
    var encoder = h264::Encoder {};
    var started = false;
    var pixels: u8[>..] = [];
    var picture: u8[>..] = [];
    var packet: u8[>..] = [];
    var command: u8[>..] = [];
    var out: u8[>..] = [];
    var width: i64 = 0;
    loop {
        command.clear();
        if !take(command, 4) { return; }
        let size: i64 = binary::u32le(command, 0);
        command.clear();
        if !take(command, size) { return; }
        out.clear();
        var r = binary::reader(command);
        let op, _a = binary::read_u8(r);
        let now, _b = binary::read_i64le(r);
        if op == 'o' {
            // The bitrate to start with, the highest, and bits for Opus, data channels and relay_only.
            let bitrate, _c = binary::read_i64le(r);
            let most, _e = binary::read_i64le(r);
            let opus, _d = binary::read_u8(r);
            assert(webrtc::open(p, identity, webrtc::Settings { bitrate: bitrate, max_bitrate: most, opus: opus & 1 != 0, channels: opus & 2 != 0, relay_only: opus & 4 != 0, timeout_ms: 5000, .. }));
        } else if op == 'l' { webrtc::add_address(p, read_address(r)); }
        else if op == 'd' { webrtc::discover(p, now, read_address(r)); }
        else if op == 'y' {
            // A TURN server: the size of the name, then the name and the password.
            let server = read_address(r);
            let count, _c = binary::read_u8(r);
            let name, _d = binary::read_bytes(r, count);
            webrtc::open_relay(relay, now, server, name, command[r.pos..]);
        } else if op == 'w' { webrtc::add_relay(p, relay); }
        else if op == 'z' {
            var to = webrtc::Address {};
            if webrtc::close_relay(relay, now, to, packet) { write_packet(out, to, packet); }
        }
        else if op == 'a' {
            let ok = webrtc::accept(p, now, command[r.pos..], packet);
            if !ok { packet.clear(); packet.append(p.problem); }
            out.push(if ok { 1 } else { 0 });
            out.append(packet);
            packet.clear();
        } else if op == 'c' { out.push(if webrtc::add_candidate(p, now, command[r.pos..]) { 1 } else { 0 }); }
        else if op == 'r' {
            var from = read_address(r);
            let data = webrtc::relay_receive(relay, now, from, command[r.pos..]);
            out.push(if webrtc::belongs(p, from, data) { 1 } else { 0 });
            webrtc::receive(p, now, from, data);
        } else if op == 'f' {
            // One picture: size, how it changes and its time in the bars.
            let w, _c = binary::read_i64le(r);
            let h, _d = binary::read_i64le(r);
            let kind, _e = binary::read_u8(r);
            if !started || w != width {
                h264::start(encoder, h264::Settings { width: w, height: h, .. });
                started = true;
                width = w;
            }
            if webrtc::take_key_request(p, now) { h264::request_key(encoder); }
            if webrtc::ready(p) {
                if kind == 'm' { draw_scene(pixels, w, h, now / 1000); }
                else {
                    draw_noise(pixels, w, h, if kind == 'n' { now } else { now / 2000000 }, if kind == 'n' { 4 } else { 8 });
                    draw_time(pixels, w, h, now / 1000);
                }
                h264::set_bitrate(encoder, p.bitrate);
                picture.clear();
                h264::encode(encoder, pixels, w * 4, now, picture);
                webrtc::send_video(p, now, picture);
                binary::write_u32le(out, picture.len as u32);
            }
        } else if op == 's' {
            let rate, _c = binary::read_i64le(r);
            let channels, _d = binary::read_u8(r);
            var samples: f32[>..] = [];
            while r.pos + 4 <= command.len { let v, _e = binary::read_f32le(r); samples.push(v); }
            webrtc::send_sound(p, now, samples, channels, rate);
        } else if op == 'p' { webrtc::send_opus(p, now, command[r.pos..], 960); }
        else if op == 'm' {
            // All messages: channel, text or not, the sizes of its name and the message, both.
            var m = webrtc::Message {};
            while webrtc::read_message(p, m) {
                let name = webrtc::channel_name(p, m.channel);
                binary::write_u16le(out, m.channel as u16);
                out.push(if m.text { 1 } else { 0 });
                out.push(name.len as u8);
                binary::write_u32le(out, m.data.len as u32);
                out.append(name);
                out.append(m.data);
            }
        } else if op == 'g' {
            let channel, _c = binary::read_u16le(r);
            let text, _d = binary::read_u8(r);
            out.push(if webrtc::send_message(p, channel, text != 0, command[r.pos..]) { 1 } else { 0 });
        }
        else if op == 'x' {
            webrtc::close(p) { to, data => if webrtc::relay_wrap(relay, now, to, data) { write_packet(out, to, data); } };
        } else if op == 'n' {
            binary::write_i64le(out, 0);
            var to = webrtc::Address {};
            while webrtc::next_packet(p, now, to, packet) {
                if webrtc::relay_wrap(relay, now, to, packet) { write_packet(out, to, packet); }
            }
            while webrtc::relay_next(relay, now, to, packet) { write_packet(out, to, packet); }
            let wake = min(webrtc::next_wake(p), webrtc::relay_wake(relay));
            for i in 8 { out[i] = (wake >> (8 * i)) as! u8; }
        } else if op == 'i' {
            format(out, "{\"state\":", (if p.state == webrtc::State.New { 0 } else if p.state == webrtc::State.Connecting { 1 }
                else if p.state == webrtc::State.Connected { 2 } else { 3 }), ",\"problem\":\"", p.problem, "\",\"bitrate\":", p.bitrate,
                ",\"waiting\":", p.speed.waiting, ",\"arriving\":", webrtc::arriving_rate(p.speed), ",\"queued\":", p.queue.waiting, ",\"repeated\":", p.repeated, ",\"packets\":", p.video.packets, ",\"trip\":", p.round_trip,
                ",\"discovering\":", p.discovering, ",\"relay\":", (if relay.state == webrtc::RelayState.Off { 0 } else if relay.state == webrtc::RelayState.Asking { 1 }
                else if relay.state == webrtc::RelayState.Ready { 2 } else { 3 }), ",\"refusal\":\"", relay.problem, "\",\"relayed\":", p.path >= 0 && p.paths[p.path].address.relayed,
                ",\"profile\":", p.dtls.profile, ",\"group\":", p.dtls.group, ",\"key\":", holds_key(p), "}");
        } else if op == 'u' {
            // SRTP by itself: profile, control or not, index, key and salt.
            let profile, _c = binary::read_u8(r);
            let mode, _d = binary::read_u8(r);
            let key, _e = binary::read_bytes(r, 16);
            let salt, _f = binary::read_bytes(r, webrtc::srtp_salt_size(profile));
            out.append(command[r.pos..]);
            let keys = webrtc::srtp_keyed(profile, key, salt, mode != 'r');
            if mode == 'r' { webrtc::protect_rtp(keys, out, 12, now); }
            else if mode == 'c' { webrtc::protect_rtcp(keys, out, now); }
            else {
                var seen: webrtc::Replay[2] = [webrtc::Replay {}; 2];
                var twice: u8[>..] = [];
                twice.append(out);
                let ok = webrtc::open_rtcp(keys, seen, out);
                if !ok { out.clear(); }
                assert(!webrtc::open_rtcp(keys, seen, twice));
            }
        } else if op == 't' {
            // A STUN message: the size of the password, then both.
            let count, _c = binary::read_u8(r);
            let password, _d = binary::read_bytes(r, count);
            let data = command[r.pos..];
            let s, ok = webrtc::parse_stun(data);
            var ip: u8[>..] = [];
            webrtc::write_ip(ip, s.mapped);
            format(out, ok, " ", ok && webrtc::stun_authentic(data, s, password), " ", s.kind, " ", ip, " ", s.mapped.port as i64,
                " ", s.priority as i64);
        }
        respond(out);
    }
}

