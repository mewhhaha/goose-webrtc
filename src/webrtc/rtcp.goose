// RTCP: the reports we send, and what browsers report back (RFC 3550, 4585
// and 5104).
namespace webrtc;

import std;
import binary;

// Middle 32 bits of the NTP time that stands for `now`.
fn short_ntp(now: i64) -> u32 { (now / 1000000 * 65536 + now % 1000000 * 65536 / 1000000) as! u32 }

fn write_sender_report(out: u8[>..]&, ssrc: u32, now: i64, timestamp: u32, packets: i64, octets: i64) {
    out.append("\x80\xc8\x00\x06");
    binary::write_u32be(out, ssrc);
    binary::write_u32be(out, (now / 1000000) as! u32);
    binary::write_u32be(out, ((now % 1000000 << 32) / 1000000) as! u32);
    binary::write_u32be(out, timestamp);
    binary::write_u32be(out, packets as! u32);
    binary::write_u32be(out, octets as! u32);
}

// The shared name tells the browser to keep the streams in step.
fn write_names(out: u8[>..]&, ssrcs: const u32[:]) {
    out.push((0x80 | ssrcs.len) as! u8);
    out.push(202);
    binary::write_u16be(out, (ssrcs.len * 3) as! u16);
    for s in ssrcs {
        binary::write_u32be(out, s);
        out.append("\x01\x05goose\0");
    }
}

fn write_goodbye(out: u8[>..]&, ssrcs: const u32[:]) {
    out.push((0x80 | ssrcs.len) as! u8);
    out.push(203);
    binary::write_u16be(out, ssrcs.len as! u16);
    for s in ssrcs { binary::write_u32be(out, s); }
}

struct Feedback {
    key: bool = false,              // the browser needs a key picture
    arrivals_from: i64 = 0,         // where a report about arrivals is, or 0
    arrivals_to: i64 = 0,
    loss: i64 = -1,                 // packets lost out of 256
    round_trip: i64 = -1,           // microseconds
    missing: u16[..256] = [],       // sequence numbers to send again
}

fn parse_rtcp(data: const u8[:], video: u32, now: i64) -> Feedback {
    var f = Feedback {};
    var at: i64 = 0;
    while at + 4 <= data.len {
        let count: i64 = data[at] & 31;
        let kind = data[at + 1];
        let end = at + 4 + binary::u16be(data, at + 2) as i64 * 4;
        if (data[at] >> 6) != 2 || end > data.len { return f; }
        if kind == 201 || kind == 200 {
            var b = at + (if kind == 200 { 28 } else { 8 });
            for i in count {
                if b + 24 > end { break; }
                if binary::u32be(data, b) == video {
                    f.loss = data[b + 4];
                    let last = binary::u32be(data, b + 16);
                    let delay = binary::u32be(data, b + 20);
                    let trip = short_ntp(now) - last - delay;
                    if last != 0 && trip < 0x100000 { f.round_trip = trip as i64 * 1000000 / 65536; }
                }
                b += 24;
            }
        } else if kind == 205 && count == 1 && end - at >= 16 && binary::u32be(data, at + 8) == video {
            var b = at + 12;
            while b + 4 <= end {
                let first = binary::u16be(data, b);
                let mask = binary::u16be(data, b + 2);
                if f.missing.len < f.missing.cap { f.missing.push(first); }
                for i in 16 {
                    if (mask >> i) & 1 != 0 && f.missing.len < f.missing.cap { f.missing.push(first + (i + 1) as! u16); }
                }
                b += 4;
            }
        } else if kind == 206 && count == 1 && end - at >= 12 {
            if binary::u32be(data, at + 8) == video { f.key = true; }
        } else if kind == 206 && count == 4 {
            var b = at + 12;
            while b + 8 <= end {
                if binary::u32be(data, b) == video { f.key = true; }
                b += 8;
            }
        } else if kind == 205 && count == 15 && end - at >= 20 {
            f.arrivals_from = at + 12;
            f.arrivals_to = end;
        }
        at = end;
    }
    return f;
}
