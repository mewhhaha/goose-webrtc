// What the examples share: a small web server that shows the page and swaps
// the session descriptions, and the socket for the media. Only browsers on this
// computer can open the page, unless `--listen` names another address.
import std;
import os;
import webrtc.address;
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

struct Word { text: u8[..256] = [] }

// The command line without its options.
struct Arguments {
    listen: u8[..64] = [],          // an IPv4 address of this computer, or empty
    input: bool = false,
    words: Word[..4] = [],
}

// False if something is wrong with it.
fn read_arguments(a: Arguments&) -> bool {
    let argv = args();
    var i: i64 = 1;
    while i < argv.len {
        let text = argv[i];
        i += 1;
        if text == "--input" { a.input = true; }
        else if text == "--listen" {
            if i == argv.len || argv[i].len > a.listen.cap { return false; }
            a.listen = argv[i];
            i += 1;
            // One address and not all of them, since the page's origin has to be
            // known to keep other websites out.
            let address, ok = webrtc::parse_address(a.listen, 1);
            if !ok || !webrtc::is_ipv4(address) || address.ip[12] == 0 { return false; }
        } else {
            if starts_with(text, "--") || text.len > 256 || a.words.len == a.words.cap { return false; }
            a.words.push(Word { text: text });
        }
    }
    return true;
}

// The word at a place as a number from 1 to `most`, or `fallback` if there is
// none. 0 if it is something else.
fn number_word(a: const Arguments&, i: i64, fallback: i64, most: i64) -> i64 {
    if i >= a.words.len { return fallback; }
    let v, ok = parse_int(a.words[i].text);
    return if !ok || v < 1 || v > most { 0 } else { v };
}

root struct Room {
    identity: webrtc::Identity = webrtc::Identity {},
    web: webrtc::Socket = webrtc::Socket {},
    udp: webrtc::Socket = webrtc::Socket {},
    addresses: webrtc::Address[..8] = [],
    origin: u8[..100] = [],          // of our own page
    path: u8[..40] = [],            // where that page is
    peers: webrtc::Peer[>..] = [],
    channels: bool = false,         // viewers may send messages
    callers: Caller[4] = [Caller {}; 4],
    packet: u8[>..] = [],
}

// What the connected viewers need from the next picture.
struct Audience {
    watching: bool = false,
    ready: bool = true,             // all of them can take a picture
    want_key: bool = false,
    bitrate: i64 = 1 << 40,         // of the slowest connection
}

// Opens the sockets and prints where to look. With `secret`, or for other
// computers, the address has a part that nobody can guess.
fn open_room(r: Room&, port: i64, listen: const u8[:], secret: bool) {
    var here = webrtc::ipv4(127, 0, 0, 1, port as! u16);
    if listen.len > 0 {
        let address, ok = webrtc::parse_address(listen, port as! u16);
        assert(ok);
        here = address;
    }
    assert(webrtc::make_identity(r.identity));
    let web, web_error = webrtc::tcp_listen(here);
    let udp, udp_error = webrtc::udp_open(0);
    if web_error < 0 || udp_error < 0 { print("cannot open a socket (errno ", -min(web_error, udp_error), ")"); exit(1); }
    r.web = web;
    r.udp = udp;
    webrtc::local_addresses(webrtc::local_port(udp), r.addresses);
    format(r.origin, "http://", if listen.len > 0 { listen } else { "localhost" });
    // Browsers leave out the usual port.
    if port != 80 { format(r.origin, ":", port); }
    r.path.push('/');
    if secret || listen.len > 0 {
        var raw: u8[16] = [0; 16];
        assert(random_bytes(raw));
        for b in raw { format_int(r.path, b as i64, 16, 2, '0'); }
        r.path.push('/');
    }
    for i in VIEWERS { r.peers.push(webrtc::Peer {}); }
    print("open ", r.origin, r.path);
    flush_stdout();
}

// Takes in new viewers and everything that has arrived. `level` is the H.264
// level of the pictures.
fn receive_all(r: Room&, now: i64, level: i64) {
    let fresh = webrtc::tcp_accept(r.web);
    if fresh >= 0 {
        var place: i64 = -1;
        for &c, i in r.callers { if c.fd < 0 || now - c.since > 5000000 { place = i; } }
        if place < 0 { webrtc::sys_close(fresh as i32); }
        else {
            webrtc::sys_close(r.callers[place].fd);
            r.callers[place] = Caller { fd: fresh as i32, since: now, .. };
        }
    }
    var buffer: u8[2048] = [0; 2048];
    for i in r.callers.len {
        let c .= r.callers[i];
        if c.fd < 0 { continue; }
        let n = webrtc::tcp_receive(c.fd, buffer);
        if n > 0 && c.text.len + n <= c.text.cap { c.text.append(buffer[..n]); }
        else if n != -11 { webrtc::sys_close(c.fd); c = Caller {}; continue; }
        let head, body, whole = request_parts(c.text);
        if !whole { continue; }
        answer_request(r, now, level, c.fd, head, body);
        webrtc::sys_close(c.fd);
        c = Caller {};
    }
    var from = webrtc::Address {};
    loop {
        let n = webrtc::udp_receive(r.udp, buffer, from);
        if n < 0 { break; }
        for &p in r.peers {
            if webrtc::belongs(p, from, buffer[..n]) { webrtc::receive(p, now, from, buffer[..n]); break; }
        }
    }
}

fn answer_request(r: Room&, now: i64, level: i64, fd: i32, head: const u8[:], body: const u8[:]) {
    var show: u8[>..] = [];
    format(show, "GET ", r.path, " ");
    var offer: u8[>..] = [];
    format(offer, "POST ", r.path, "offer ");
    if starts_with(head, show) { respond(fd, "200 OK", "text/html", PAGE); return; }
    if !starts_with(head, offer) { respond(fd, "404 Not Found", "text/plain", "not found"); return; }
    if !(header(head, "origin") == r.origin) {
        // Another website is trying to look at the screen.
        respond(fd, "403 Forbidden", "text/plain", "wrong origin");
        return;
    }
    for &p in r.peers {
        if p.state != webrtc::State.New && p.state != webrtc::State.Closed { continue; }
        var answer: u8[>..] = [];
        webrtc::open(p, r.identity, webrtc::Settings { level: level, channels: r.channels, timeout_ms: 5000, .. });
        for a in r.addresses { webrtc::add_address(p, a); }
        if webrtc::accept(p, now, body, answer) { respond(fd, "200 OK", "application/sdp", answer); }
        else { respond(fd, "400 Bad Request", "text/plain", p.problem); }
        return;
    }
    respond(fd, "503 Busy", "text/plain", "all places are taken");
}

fn audience(r: Room&, now: i64) -> Audience {
    var a = Audience {};
    for &p in r.peers {
        if p.state != webrtc::State.Connected { continue; }
        a.watching = true;
        a.bitrate = min(a.bitrate, p.bitrate);
        if !webrtc::ready(p) { a.ready = false; }
        if webrtc::take_key_request(p, now) { a.want_key = true; }
    }
    return a;
}

fn show_picture(r: Room&, now: i64, picture: const u8[:]) { for &p in r.peers { webrtc::send_video(p, now, picture); } }
fn play_sound(r: Room&, time: i64, samples: const f32[:], channels: i64, rate: i64) {
    for &p in r.peers { webrtc::send_sound(p, time, samples, channels, rate); }
}

// Hands each message from a viewer to `F`. src/live.html has their form.
fn each_message<F>(r: Room&) {
    var m = webrtc::Message {};
    for i in r.peers.len {
        while webrtc::read_message(r.peers[i], m) { if m.text { F(m.data[..]); } }
    }
}

// Sends what is due. Returns when to do so again.
fn send_all(r: Room&, now: i64) -> i64 {
    var wake = now + 200000;
    for &p in r.peers {
        var to = webrtc::Address {};
        while webrtc::next_packet(p, now, to, r.packet) { webrtc::udp_send(r.udp, to, r.packet); }
        wake = min(wake, webrtc::next_wake(p));
    }
    return wake;
}

// Sleeps until something arrives here or at `more`, or `us` microseconds pass.
fn wait_room(r: const Room&, more: const i32[:], us: i64) {
    var fds: i32[..32] = [r.web.fd, r.udp.fd];
    for &c in r.callers { fds.push(c.fd); }
    fds.append(more);
    webrtc::sys_wait(fds, us);
}
