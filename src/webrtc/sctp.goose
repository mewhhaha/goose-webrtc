// Data channels: SCTP (RFC 9260) inside DTLS as WebRTC uses it (RFC 8831 and
// 8832), with skipped messages (RFC 3758) and closed streams (RFC 6525).
//
// The browser sets everything up: it starts the association and opens the
// channels. Everything here came through DTLS, so it is from the browser and
// not from a stranger, but a hostile page may still write any of it.
namespace webrtc;

import std;
import os;
import binary;

const MAX_DATA: i64 = 16384;        // the longest message, which the answer tells the browser
// Pieces, not bytes: a mouse sends many tiny messages, and while one is missing
// all later ones wait here.
const IN_SLOTS: i64 = 1024;
const OUT_SLOTS: i64 = 512;
const MAX_WINDOW: i64 = 70400;
const MAX_BLOCKS: i64 = 200;        // runs of arrived pieces in one report
const MAX_REQUEST: i64 = 52;        // bytes that ask to close streams
const PIECE: i64 = 1100;            // bytes of a message in one packet
const SCTP_PACKET: i64 = 1150;
const MAX_CHANNELS: i64 = 16;
const STREAMS: i64 = 1024;

const DATA: u8 = 0;
const INIT: u8 = 1;
const INIT_ACK: u8 = 2;
const SACK: u8 = 3;
const HEARTBEAT: u8 = 4;
const HEARTBEAT_ACK: u8 = 5;
const ABORT: u8 = 6;
const SHUTDOWN: u8 = 7;
const SHUTDOWN_ACK: u8 = 8;
const COOKIE_ECHO: u8 = 10;
const COOKIE_ACK: u8 = 11;
const RECONFIGURE: u8 = 130;
const SKIP: u8 = 192;               // FORWARD-TSN

const LAST: u8 = 1;                 // flags of a piece
const FIRST: u8 = 2;
const UNORDERED: u8 = 4;

const CONTROL: i64 = 50;            // what a message holds
const TEXT: i64 = 51;
const BINARY: i64 = 53;
const NO_TEXT: i64 = 56;            // empty messages carry one byte
const NO_BINARY: i64 = 57;

// Numbers of packets and pieces are kept unwrapped, as i64.
struct InPiece {
    number: i64 = -1,
    held: bool = false,             // or else already handed on
    stream: i64 = 0,
    order: i64 = 0,
    kind: i64 = 0,
    flags: u8 = 0,
    data: u8[..1200] = [],
}

struct OutPiece {
    stream: i64 = 0,
    order: i64 = 0,
    kind: i64 = 0,
    flags: u8 = 0,
    sent_at: i64 = 0,
    tries: i64 = 0,
    arrived: bool = false,
    missed: i64 = 0,                // reports that showed later ones only
    again: bool = false,
    data: u8[..1100] = [],
}

struct Channel {
    stream: i64 = 0,
    name: u8[..64] = [],
    ordered: bool = true,
    next_in: i64 = 0,
    next_out: i64 = 0,
}

struct Sctp {
    up: bool = false,
    ended: bool = false,
    our_port: i64 = 5000,
    port: i64 = 5000,
    our_tag: u32 = 0,
    tag: u32 = 0,
    cookie: u8[16] = [0; 16],
    control: u8[..600] = [],        // whole chunks to send once
    channels: Channel[..16] = [],

    in_first: u32 = 0,              // the browser's number for our 0
    in_done: i64 = -1,              // everything up to here has arrived
    pieces: InPiece[1024] = [InPiece {}; 1024],
    held: i64 = 0,
    report: bool = false,

    out_first: u32 = 0,
    out_done: i64 = -1,             // everything up to here has reached the browser
    out_sent: i64 = 0,
    out_made: i64 = 0,
    out: OutPiece[512] = [OutPiece {}; 512],
    flying: i64 = 0,                // bytes
    room: i64 = 0,                  // that the browser has left
    window: i64 = 4400,             // that the connection takes
    slow_until: i64 = -1,           // one loss counts once
    round_trip: i64 = 0,
    patience: i64 = 1000000,        // until something counts as lost
    fire_at: i64 = -1,

    // Closing streams: the browser's requests and ours.
    asked: i64 = -1,                // the last one that was carried out
    asked_first: u32 = 0,
    closing: i64[..16] = [],
    request: i64 = 0,
    request_streams: i64[..16] = [],
    request_at: i64 = -1,
}

// A message from the browser.
struct Message { channel: i64 = 0, text: bool = false, data: u8[..16384] = [] }

fn crc32c_table() -> u32[256] {
    var t: u32[256] = [0; 256];
    for i in 256 {
        var c = i as u32;
        for _ in 8 { c = if c & 1 != 0 { (c >> 1) ^ 0x82f63b78 } else { c >> 1 }; }
        t[i] = c;
    }
    return t;
}
const CRC32C: u32[256] = crc32c_table();

// Of a packet whose own checksum counts as zero.
fn sctp_checksum(data: const u8[:]) -> u32 {
    var c: u32 = 0xffffffff;
    for b, i in data { c = (c >> 8) ^ CRC32C[((c ^ (if i >= 8 && i < 12 { 0 } else { b }) as u32) & 255) as i64]; }
    return c ^ 0xffffffff;
}

// The unwrapped number that is closest to `near`.
fn unwrap(n: u32, first: u32, near: i64) -> i64 {
    let low = (n as i64 - first - near) & 0xffffffff;
    return near + (if low >= 0x80000000 { low - 0x100000000 } else { low });
}
fn wrapped(n: i64, first: u32) -> u32 { return ((n + first) & 0xffffffff) as u32; }

fn sctp_open(s: Sctp&, port: i64) -> bool {
    s = Sctp { port: port, .. };
    let tag, a = random_u32();
    let first, b = random_u32();
    s.our_tag = tag | 1;
    s.out_first = first;
    return a && b && random_bytes(s.cookie);
}

fn fill_up(out: u8[>..]&) { while out.len % 4 != 0 { out.push(0); } }

// Queues a chunk that is sent once. The browser asks again if it gets lost.
fn add_control(s: Sctp&, kind: u8, body: const u8[:]) {
    let size = 4 + body.len;
    if s.control.len + size + 3 > s.control.cap { return; }
    s.control.push(kind);
    s.control.push(0);
    s.control.push((size >> 8) as! u8);
    s.control.push(size as! u8);
    s.control.append(body);
    while s.control.len % 4 != 0 { s.control.push(0); }
}

fn find_channel(s: const Sctp&, stream: i64) -> i64 {
    for &c, i in s.channels { if c.stream == stream { return i; } }
    return -1;
}

// --- Receiving ---------------------------------------------------------------

fn sctp_receive(s: Sctp&, now: i64, data: const u8[:]) {
    if data.len < 16 || s.ended || binary::u32le(data, 8) != sctp_checksum(data) { return; }
    if binary::u16be(data, 0) as i64 != s.port || binary::u16be(data, 2) as i64 != s.our_port { return; }
    let begins = data[12] == INIT;
    if binary::u32be(data, 4) != (if begins { 0 } else { s.our_tag }) { return; }
    var at: i64 = 12;
    while at + 4 <= data.len && !s.ended {
        let kind = data[at];
        let size: i64 = binary::u16be(data, at + 2);
        if size < 4 || at + size > data.len { return; }
        let body = data[at + 4..at + size];
        if kind == INIT { take_init(s, body); return; }
        if kind == COOKIE_ECHO { take_cookie(s, body); }
        else if kind == HEARTBEAT { add_control(s, HEARTBEAT_ACK, body); }
        else if kind == ABORT { s.ended = true; }
        else if kind == SHUTDOWN { add_control(s, SHUTDOWN_ACK, ""); }
        else if s.up {
            if kind == DATA { take_piece(s, data[at + 1], body); }
            else if kind == SACK { take_report(s, now, body); }
            else if kind == SKIP { take_skip(s, body); }
            else if kind == RECONFIGURE { take_reconfigure(s, now, body); }
            else if kind < 128 && kind > COOKIE_ACK { return; }     // unknown, and says to stop here
        }
        at += (size + 3) / 4 * 4;
    }
    take_openings(s);
}

fn take_init(s: Sctp&, body: const u8[:]) {
    // Ours to answer until it is up. After that it can only be a late copy.
    if s.up || body.len < 16 || binary::u32be(body, 0) == 0 { return; }
    s.tag = binary::u32be(body, 0);
    s.room = binary::u32be(body, 4);
    s.in_first = binary::u32be(body, 12);
    s.asked_first = s.in_first;
    var b: u8[>..] = [];
    binary::write_u32be(b, s.our_tag);
    binary::write_u32be(b, (IN_SLOTS * PIECE) as u32);
    binary::write_u16be(b, STREAMS as u16);
    binary::write_u16be(b, STREAMS as u16);
    binary::write_u32be(b, s.out_first);
    b.append("\x00\x07\x00\x14");               // the cookie that has to come back
    b.append(s.cookie);
    b.append("\xc0\x00\x00\x04");               // messages may be skipped
    b.append("\x80\x08\x00\x06\x82\xc0");       // and streams closed
    s.control.clear();
    add_control(s, INIT_ACK, b);
}

fn take_cookie(s: Sctp&, body: const u8[:]) {
    if s.tag == 0 || !(body == s.cookie[..]) { return; }
    s.up = true;
    add_control(s, COOKIE_ACK, "");
}

fn take_piece(s: Sctp&, flags: u8, body: const u8[:]) {
    s.report = true;
    if body.len < 13 { return; }
    let n = unwrap(binary::u32be(body, 0), s.in_first, s.in_done);
    if n <= s.in_done || n > s.in_done + IN_SLOTS || body.len - 12 > 1200 { return; }
    let x .= s.pieces[n % IN_SLOTS];
    // No room: it comes again.
    if x.held || x.number == n { return; }
    x.number = n;
    x.held = true;
    x.flags = flags;
    x.stream = binary::u16be(body, 4);
    x.order = binary::u16be(body, 6);
    x.kind = binary::u32be(body, 8);
    x.data = body[12..];
    s.held += 1;
    while s.pieces[(s.in_done + 1) % IN_SLOTS].number == s.in_done + 1 { s.in_done += 1; }
}

fn drop_piece(s: Sctp&, i: i64) {
    let x .= s.pieces[i];
    if x.held { x.held = false; s.held -= 1; }
}

// How many pieces the message has that starts in a slot, or 0 while some are
// missing.
fn whole(s: const Sctp&, i: i64) -> i64 {
    let n = s.pieces[i].number;
    if s.pieces[i].flags & FIRST == 0 { return 0; }
    for k in IN_SLOTS {
        let x .= s.pieces[(n + k) % IN_SLOTS];
        if !x.held || x.number != n + k || x.stream != s.pieces[i].stream || (k > 0 && x.flags & FIRST != 0) { return 0; }
        if x.flags & LAST != 0 { return k + 1; }
    }
    return 0;
}

// The browser gave up on everything up to a number.
fn take_skip(s: Sctp&, body: const u8[:]) {
    s.report = true;
    if body.len < 4 { return; }
    let to = unwrap(binary::u32be(body, 0), s.in_first, s.in_done);
    if to <= s.in_done { return; }
    s.in_done = to;
    while s.pieces[(s.in_done + 1) % IN_SLOTS].number == s.in_done + 1 { s.in_done += 1; }
    // Keep only messages that are complete.
    var keep: bool[1024] = [false; 1024];
    for i in IN_SLOTS { if s.pieces[i].held { for k in whole(s, i) { keep[(i + k) % IN_SLOTS] = true; } } }
    for i in IN_SLOTS { if !keep[i] && s.pieces[i].number <= to { drop_piece(s, i); } }
    var at: i64 = 4;
    while at + 4 <= body.len {
        let c = find_channel(s, binary::u16be(body, at));
        if c >= 0 {
            let next = (binary::u16be(body, at + 2) as i64 + 1) & 0xffff;
            if is_later(next, s.channels[c].next_in) { s.channels[c].next_in = next; }
        }
        at += 4;
    }
}

// Whether a comes after b, for 16-bit numbers that wrap.
fn is_later(a: i64, b: i64) -> bool {
    let d = (a - b) & 0xffff;
    return d != 0 && d < 0x8000;
}

// The slot where the next message starts that can be handed on, or -1.
fn next_whole(s: const Sctp&, control: bool) -> i64 {
    var best: i64 = -1;
    if s.held == 0 { return -1; }
    for i in IN_SLOTS {
        let x .= s.pieces[i];
        if !x.held || (x.kind == CONTROL) != control || (best >= 0 && x.number > s.pieces[best].number) { continue; }
        let c = find_channel(s, x.stream);
        // Unordered messages can overtake the one that opens their channel.
        if c < 0 && !control { continue; }
        if c >= 0 && x.flags & UNORDERED == 0 && is_later(x.order, s.channels[c].next_in) { continue; }
        if whole(s, i) > 0 { best = i; }
    }
    return best;
}

fn take_whole(s: Sctp&, i: i64, out: u8[..16384]&) -> bool {
    let stream = s.pieces[i].stream;
    let order = s.pieces[i].order;
    let ordered = s.pieces[i].flags & UNORDERED == 0;
    let count = whole(s, i);
    var fits = true;
    out.clear();
    for k in count {
        let slot = (i + k) % IN_SLOTS;
        let x .= s.pieces[slot];
        if out.len + x.data.len <= MAX_DATA { out.append(x.data); } else { fits = false; }
        drop_piece(s, slot);
    }
    let c = find_channel(s, stream);
    if c >= 0 && ordered {
        let next = (order + 1) & 0xffff;
        if is_later(next, s.channels[c].next_in) { s.channels[c].next_in = next; }
    }
    // Taking a message out makes room, which the browser may be waiting for.
    if s.held >= IN_SLOTS / 2 { s.report = true; }
    return fits;
}

// Handles the messages that open channels.
fn take_openings(s: Sctp&) {
    loop {
        let i = next_whole(s, true);
        if i < 0 { break; }
        let stream = s.pieces[i].stream;
        var m: u8[..16384] = [];
        let fits = take_whole(s, i, m);
        if !fits || m.len < 12 || m[0] != 3 { continue; }
        let size: i64 = binary::u16be(m, 8);
        if 12 + size > m.len || find_channel(s, stream) >= 0 { continue; }
        if stream >= STREAMS || s.channels.len == MAX_CHANNELS {
            if s.closing.len < s.closing.cap { s.closing.push(stream); }
            continue;
        }
        let name = m[12..12 + min(size, 64)];
        s.channels.push(Channel { stream: stream, name: name, ordered: m[1] & 0x80 == 0, next_in: 1, .. });
        queue_message(s, stream, CONTROL, "\x02");
    }
    drop_strays(s);
}

// Drops what came on streams without a channel, which nobody would ever take.
// The message that opens a channel has a lower number than all that follow on
// it. So once everything up to a piece has arrived, that message is not missing.
fn drop_strays(s: Sctp&) {
    if s.held == 0 { return; }
    for i in IN_SLOTS {
        let x .= s.pieces[i];
        if x.held && x.number <= s.in_done && x.kind != CONTROL && find_channel(s, x.stream) < 0 { drop_piece(s, i); }
    }
}

fn next_message(s: Sctp&, m: Message&) -> bool {
    loop {
        let i = next_whole(s, false);
        if i < 0 { return false; }
        let kind = s.pieces[i].kind;
        m.channel = s.pieces[i].stream;
        m.text = kind == TEXT || kind == NO_TEXT;
        let fits = take_whole(s, i, m.data);
        if kind == NO_TEXT || kind == NO_BINARY { m.data.clear(); }
        if fits && (m.text || kind == BINARY || kind == NO_BINARY) { return true; }
    }
}

// --- Closing channels ----------------------------------------------------------

fn take_reconfigure(s: Sctp&, now: i64, body: const u8[:]) {
    var at: i64 = 0;
    while at + 4 <= body.len {
        let kind = binary::u16be(body, at);
        let size: i64 = binary::u16be(body, at + 2);
        if size < 4 || at + size > body.len { return; }
        let value = body[at + 4..at + size];
        at += (size + 3) / 4 * 4;
        if kind == 13 && value.len >= 12 { take_reset(s, value); }
        else if kind == 16 && value.len >= 8 && s.request_at >= 0 {
            if binary::u32be(value, 0) != wrapped(s.request, s.out_first) { continue; }
            if binary::u32be(value, 4) == 6 { s.request_at = now + 200000; continue; }   // not yet
            s.request += 1;
            s.request_at = -1;
        }
    }
}

// The browser will send nothing more on some streams.
fn take_reset(s: Sctp&, value: const u8[:]) {
    let n = unwrap(binary::u32be(value, 0), s.asked_first, s.asked);
    var result: u32 = 1;
    if n == s.asked + 1 {
        if unwrap(binary::u32be(value, 8), s.in_first, s.in_done) > s.in_done { result = 6; }   // its last pieces are missing
        else {
            s.asked = n;
            // No list means all of them.
            if value.len < 14 { while s.channels.len > 0 { close_stream(s, s.channels[0].stream); } }
            var i: i64 = 12;
            while i + 2 <= value.len {
                close_stream(s, binary::u16be(value, i));
                i += 2;
            }
        }
    } else if n != s.asked { result = 5; }
    var b: u8[>..] = [];
    b.append("\x00\x10\x00\x0c");
    b.append(value[..4]);
    binary::write_u32be(b, result);
    add_control(s, RECONFIGURE, b);
}

fn close_stream(s: Sctp&, stream: i64) {
    let c = find_channel(s, stream);
    if c < 0 { return; }
    remove_at(s.channels, c);
    for i in IN_SLOTS { if s.pieces[i].held && s.pieces[i].stream == stream { drop_piece(s, i); } }
    // A channel is closed once both directions are.
    if s.closing.len < s.closing.cap { s.closing.push(stream); }
}

// --- Sending -----------------------------------------------------------------

// Queues a message. False if there is no room for all of it now.
fn queue_message(s: Sctp&, stream: i64, kind: i64, data: const u8[:]) -> bool {
    let c = find_channel(s, stream);
    let count = (data.len + PIECE - 1) / PIECE;
    if c < 0 || !s.up || s.ended || data.len == 0 || data.len > MAX_DATA || s.out_made + count - s.out_done - 1 > OUT_SLOTS { return false; }
    let channel .= s.channels[c];
    let loose = !channel.ordered && kind != CONTROL;
    for k in count {
        var flags: u8 = if loose { UNORDERED } else { 0 };
        if k == 0 { flags |= FIRST; }
        if k == count - 1 { flags |= LAST; }
        let piece = data[k * PIECE..min((k + 1) * PIECE, data.len)];
        s.out[s.out_made % OUT_SLOTS] = OutPiece { stream: stream, order: channel.next_out, kind: kind, flags: flags, data: piece, .. };
        s.out_made += 1;
    }
    if !loose { channel.next_out = (channel.next_out + 1) & 0xffff; }
    return true;
}

// The browser tells what has arrived.
fn take_report(s: Sctp&, now: i64, body: const u8[:]) {
    if body.len < 12 { return; }
    let done = unwrap(binary::u32be(body, 0), s.out_first, s.out_done);
    if done < s.out_done || done >= s.out_sent { return; }
    let blocks: i64 = binary::u16be(body, 8);
    if 12 + blocks * 4 > body.len { return; }
    let news = done > s.out_done;
    var n = s.out_done + 1;
    while n <= done { note_arrived(s, now, n); n += 1; }
    s.out_done = done;
    var highest = done;
    for i in blocks {
        let from = done + binary::u16be(body, 12 + 4 * i);
        let to = done + binary::u16be(body, 14 + 4 * i);
        if from < done + 2 || from > to || to >= s.out_sent { return; }
        var k = from;
        while k <= to { note_arrived(s, now, k); k += 1; }
        highest = max(highest, to);
    }
    n = done + 1;
    while n < highest {
        let x .= s.out[n % OUT_SLOTS];
        if !x.arrived && !x.again {
            x.missed += 1;
            if x.missed == 3 { give_up(s, n); shrink(s, n); }
        }
        n += 1;
    }
    s.room = max(binary::u32be(body, 4) as i64 - s.flying, 0);
    if news { s.fire_at = if s.flying > 0 { now + s.patience } else { -1 }; }
}

fn note_arrived(s: Sctp&, now: i64, n: i64) {
    let x .= s.out[n % OUT_SLOTS];
    if x.arrived { return; }
    x.arrived = true;
    if !x.again { s.flying -= x.data.len; }
    x.again = false;
    if x.tries == 1 {
        let trip = now - x.sent_at;
        s.round_trip = if s.round_trip == 0 { trip } else { (s.round_trip * 7 + trip) / 8 };
        s.patience = clamp(s.round_trip * 3, 300000, 10000000);
    }
    s.window = min(s.window + (if s.window < 40000 { x.data.len } else { PIECE * x.data.len / s.window }), MAX_WINDOW);
}

fn give_up(s: Sctp&, n: i64) {
    let x .= s.out[n % OUT_SLOTS];
    if x.arrived || x.again { return; }
    x.again = true;
    x.missed = 0;
    s.flying -= x.data.len;
}

fn shrink(s: Sctp&, n: i64) {
    if n <= s.slow_until { return; }
    s.window = max(s.window / 2, 4 * PIECE);
    s.slow_until = s.out_sent;
}

fn sctp_timeout(s: Sctp&, now: i64) {
    if s.fire_at < 0 || now < s.fire_at { return; }
    var n = s.out_done + 1;
    while n < s.out_sent {
        if s.out[n % OUT_SLOTS].tries > 12 { s.ended = true; return; }
        give_up(s, n);
        n += 1;
    }
    s.window = 2 * PIECE;
    s.patience = min(s.patience * 2, 10000000);
    s.fire_at = -1;
}

// The piece to send next, or -1.
fn next_piece(s: const Sctp&) -> i64 {
    var n = s.out_done + 1;
    while n < s.out_sent { if s.out[n % OUT_SLOTS].again { break; } n += 1; }
    if n >= s.out_made { return -1; }
    let size = s.out[n % OUT_SLOTS].data.len;
    // With nothing on its way, one piece finds out whether there is room.
    if s.flying > 0 && (s.flying + size > s.window || (n == s.out_sent && size > s.room)) { return -1; }
    return n;
}

// Writes a packet if there is something to say.
fn sctp_next(s: Sctp&, now: i64, out: u8[>..]&) -> bool {
    if s.ended || s.tag == 0 { return false; }
    sctp_timeout(s, now);
    out.clear();
    binary::write_u16be(out, s.our_port as! u16);
    binary::write_u16be(out, s.port as! u16);
    binary::write_u32be(out, s.tag);
    binary::write_u32be(out, 0);
    out.append(s.control);
    s.control.clear();
    if s.up {
        if s.report { write_arrived(s, out); s.report = false; }
        write_request(s, now, out);
        loop {
            let n = next_piece(s);
            if n < 0 || out.len + 16 + s.out[n % OUT_SLOTS].data.len > SCTP_PACKET { break; }
            write_piece(s, now, n, out);
        }
    }
    if out.len == 12 { return false; }
    let sum = sctp_checksum(out);
    for i in 4 { out[8 + i] = (sum >> (8 * i)) as! u8; }
    return true;
}

fn write_piece(s: Sctp&, now: i64, n: i64, out: u8[>..]&) {
    let x .= s.out[n % OUT_SLOTS];
    out.push(DATA);
    out.push(x.flags);
    binary::write_u16be(out, (16 + x.data.len) as! u16);
    binary::write_u32be(out, wrapped(n, s.out_first));
    binary::write_u16be(out, x.stream as! u16);
    binary::write_u16be(out, x.order as! u16);
    binary::write_u32be(out, x.kind as! u32);
    out.append(x.data);
    fill_up(out);
    x.again = false;
    x.tries += 1;
    x.sent_at = now;
    s.flying += x.data.len;
    if n == s.out_sent { s.out_sent += 1; s.room = max(s.room - x.data.len, 0); }
    if s.fire_at < 0 { s.fire_at = now + s.patience; }
}

fn write_arrived(s: const Sctp&, out: u8[>..]&) {
    let at = out.len;
    out.append("\x03\x00\x00\x00");
    binary::write_u32be(out, wrapped(s.in_done, s.in_first));
    binary::write_u32be(out, ((IN_SLOTS - s.held) * PIECE) as u32);
    binary::write_u32be(out, 0);
    // The runs beyond the first gap, as far as they fit.
    let most = min(MAX_BLOCKS, (SCTP_PACKET - MAX_REQUEST - out.len) / 4);
    var blocks: i64 = 0;
    var k: i64 = 2;
    while k <= IN_SLOTS && blocks < most {
        if s.pieces[(s.in_done + k) % IN_SLOTS].number != s.in_done + k { k += 1; continue; }
        let from = k;
        while k < IN_SLOTS && s.pieces[(s.in_done + k + 1) % IN_SLOTS].number == s.in_done + k + 1 { k += 1; }
        binary::write_u16be(out, from as! u16);
        binary::write_u16be(out, k as! u16);
        blocks += 1;
        k += 1;
    }
    out[at + 2] = ((16 + 4 * blocks) >> 8) as! u8;
    out[at + 3] = ((16 + 4 * blocks) & 255) as! u8;
    out[at + 13] = blocks as! u8;
}

// Asks to close our side of streams, until the browser confirms it.
fn write_request(s: Sctp&, now: i64, out: u8[>..]&) {
    if s.request_at < 0 {
        // What was sent on them has to arrive first.
        if s.closing.len == 0 || s.out_done + 1 < s.out_made { return; }
        s.request_streams = s.closing[..];
        s.closing.clear();
        s.request_at = now;
    }
    if now < s.request_at { return; }
    s.request_at = now + max(s.patience, 300000);
    let size = 16 + 2 * s.request_streams.len;
    out.append("\x82\x00");
    binary::write_u16be(out, (size + 4) as! u16);
    out.append("\x00\x0d");
    binary::write_u16be(out, size as! u16);
    binary::write_u32be(out, wrapped(s.request, s.out_first));
    binary::write_u32be(out, wrapped(s.asked, s.asked_first));
    binary::write_u32be(out, wrapped(s.out_made - 1, s.out_first));
    for x in s.request_streams { binary::write_u16be(out, x as! u16); }
    fill_up(out);
}

fn sctp_wake(s: const Sctp&) -> i64 {
    const never: i64 = 0x7fffffffffffffff;
    if s.ended || s.tag == 0 { return never; }
    if s.control.len > 0 || (s.up && (s.report || next_piece(s) >= 0)) { return 0; }
    var at = never;
    if s.fire_at >= 0 { at = s.fire_at; }
    if s.request_at >= 0 { at = min(at, s.request_at); }
    else if s.closing.len > 0 && s.out_done + 1 == s.out_made { return 0; }
    return at;
}
