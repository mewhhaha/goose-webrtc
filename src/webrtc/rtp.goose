// RTP packets (RFC 3550) and how H.264 is cut to fit them (RFC 6184).
namespace webrtc;

import std;
import binary;
import crypto.support;

const PACKET: i64 = 1200;       // the largest datagram we send
const SLOTS: i64 = 1024;

// One outgoing stream.
struct Track {
    ssrc: u32 = 0,
    codec: u8 = 0,
    head: u8[..80] = [],        // the header that every packet starts with
    count_at: i64 = 0,          // where the number across all streams goes, or 0
    first: i64 = 0,             // sequence number of the first packet
    base: u32 = 0,              // timestamp at time zero
    packets: i64 = 0,           // sent, for reports
    octets: i64 = 0,
}

fn extension(out: u8[>..]&, id: i64, value: const u8[:]) {
    if id == 0 || value.len == 0 { return; }
    out.push(((id << 4) | (value.len - 1)) as! u8);
    out.append(value);
}

// Prepares the header. Extension numbers of 0 leave that extension out.
fn track_head(t: Track&, mid: const u8[:], mid_id: i64, count_id: i64, delay_id: i64) {
    var h: u8[>..] = [];
    h.push(0x80);
    h.push(t.codec);
    h.resize(8, 0);
    binary::write_u32be(h, t.ssrc);
    t.count_at = 0;
    var e: u8[>..] = [];
    if count_id > 0 { t.count_at = 12 + 4 + 1; }
    extension(e, count_id, "\0\0");
    // Show each picture at once instead of smoothing over network jitter.
    extension(e, delay_id, "\0\0\0");
    if mid.len <= 16 { extension(e, mid_id, mid); }
    if e.len > 0 {
        while e.len % 4 != 0 { e.push(0); }
        h[0] |= 0x10;
        h.append("\xbe\xde");
        binary::write_u16be(h, (e.len / 4) as! u16);
        h.append(e);
    }
    t.head = h[..];
}

// Packets of the video, both those waiting and those kept for repetition. The
// packet with number n is in slot n % SLOTS, unencrypted.
struct Queue {
    data: u8[1228800] = [0; 1228800],
    sizes: u16[1024] = [0; 1024],
    repeated: i64[1024] = [0; 1024],    // when each was last sent
    made: i64 = 0,
    sent: i64 = 0,
    waiting: i64 = 0,                   // bytes not yet sent
    useful: i64 = 0,                    // the first number still worth sending
}

fn queued(q: Queue&, n: i64) -> u8[:] {
    let at = (n % SLOTS) * PACKET;
    return q.data[at..at + q.sizes[n % SLOTS]];
}

fn put_packet(q: Queue&, t: const Track&, timestamp: u32, a: const u8[:], b: const u8[:]) {
    let slot = q.made % SLOTS;
    let size = t.head.len + a.len + b.len;
    let out = q.data[slot * PACKET..slot * PACKET + size];
    copy_from(out[..t.head.len], t.head[..]);
    let seq = t.first + q.made;
    out[2] = (seq >> 8) as! u8;
    out[3] = seq as! u8;
    crypto::put_u32be(out, 4, timestamp);
    copy_from(out[t.head.len..t.head.len + a.len], a);
    copy_from(out[t.head.len + a.len..], b);
    q.sizes[slot] = size as! u16;
    q.repeated[slot] = 0;
    q.made += 1;
    q.waiting += size;
}

// Calls F with each NAL unit of an Annex B stream.
fn each_nal<F>(data: const u8[:]) {
    var from: i64 = -1;
    var i: i64 = 0;
    while i + 2 < data.len {
        if data[i + 2] > 1 { i += 3; continue; }
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            if from >= 0 {
                var end = i;
                while end > from && data[end - 1] == 0 { end -= 1; }
                if end > from { F(data[from..end]); }
            }
            from = i + 3;
            i += 3;
        } else { i += 1; }
    }
    if from >= 0 && from < data.len { F(data[from..]); }
}

// Whether a picture can be decoded without the ones before it.
fn is_key_picture(data: const u8[:]) -> bool {
    for i in data.len - 3 {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let kind = data[i + 3] & 31;
            if kind == 5 { return true; }
            if kind == 1 { return false; }
        }
    }
    return false;
}

fn flush_small(q: Queue&, t: const Track&, timestamp: u32, small: u8[>..]&, count: i64&) {
    // `small` is an aggregation packet. One unit alone goes without its frame.
    if count == 1 { put_packet(q, t, timestamp, small[3..], ""); }
    else if count > 1 { put_packet(q, t, timestamp, small, ""); }
    small.clear();
    count = 0;
}

// Forgets every packet so far, when a key picture is about to replace them.
fn forget(q: Queue&) {
    q.sent = q.made;
    q.useful = q.made;
    q.waiting = 0;
}

// Queues one picture. False, with nothing queued, if there is no room.
fn queue_picture(q: Queue&, t: const Track&, timestamp: u32, data: const u8[:]) -> bool {
    // Room for the tag, and for the number that a repeated packet adds.
    let room = PACKET - t.head.len - 18;
    if q.made - q.sent + data.len / (room - 2) + 16 > SLOTS { return false; }
    var small: u8[>..] = [];
    var count: i64 = 0;
    let before = q.made;
    each_nal(data) { nal =>
        if nal.len + 2 + max(small.len, 1) <= room {
            if small.len == 0 { small.push(24); }
            // The importance of the whole is that of its most important part.
            small[0] = max(small[0] & 0x60, nal[0] & 0x60) | 24;
            binary::write_u16be(small, nal.len as! u16);
            small.append(nal);
            count += 1;
        } else {
            flush_small(q, t, timestamp, small, count);
            if nal.len <= room { put_packet(q, t, timestamp, nal, ""); }
            else {
                var at: i64 = 1;
                while at < nal.len {
                    let end = min(at + room - 2, nal.len);
                    var head: u8[2] = [(nal[0] & 0xe0) | 28, nal[0] & 31];
                    if at == 1 { head[1] |= 0x80; }
                    if end == nal.len { head[1] |= 0x40; }
                    put_packet(q, t, timestamp, head, nal[at..end]);
                    at = end;
                }
            }
        }
    };
    flush_small(q, t, timestamp, small, count);
    if q.made > before { queued(q, q.made - 1)[1] |= 0x80; }    // the last of the picture
    return true;
}

// Builds the packet that repeats number n on its own stream (RFC 4588).
fn repeat_packet(q: Queue&, t: const Track&, r: Track&, n: i64, out: u8[>..]&) {
    let old = queued(q, n);
    out.append(old[..t.head.len]);
    out[1] = (old[1] & 0x80) | r.codec;
    let seq = r.first + r.packets;
    out[2] = (seq >> 8) as! u8;
    out[3] = seq as! u8;
    crypto::put_u32be(out, 8, r.ssrc);
    out.append(old[2..4]);
    out.append(old[t.head.len..]);
}
