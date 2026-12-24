// Network addresses. IPv4 is kept as ::ffff:a.b.c.d, as a dual-stack socket
// reports it. A relayed address is only reached through a TURN server.
namespace webrtc;

import std;

struct Address { ip: u8[16] = [0; 16], port: u16 = 0, relayed: bool = false }

fn same_address(a: const Address&, b: const Address&) -> bool { a.port == b.port && a.relayed == b.relayed && a.ip == b.ip }

fn is_ipv4(a: const Address&) -> bool {
    for i in 10 { if a.ip[i] != 0 { return false; } }
    return a.ip[10] == 255 && a.ip[11] == 255;
}

fn ipv4(a: u8, b: u8, c: u8, d: u8, port: u16) -> Address {
    return Address { ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, a, b, c, d], port: port, .. };
}

fn read_ipv4(text: const u8[:], out: u8[:]) -> bool {
    assert(out.len == 4);
    var part: i64 = 0;
    var value: i64 = 0;
    var digits: i64 = 0;
    for c in text {
        if c == '.' {
            if digits == 0 || part == 3 { return false; }
            out[part] = value as! u8;
            part += 1;
            value = 0;
            digits = 0;
        } else {
            if !ascii::is_digit(c) || digits == 3 { return false; }
            value = value * 10 + (c - '0');
            digits += 1;
            if value > 255 { return false; }
        }
    }
    if part != 3 || digits == 0 { return false; }
    out[3] = value as! u8;
    return true;
}

// Reads a numeric IPv4 or IPv6 address. Names, such as the .local ones that
// browsers use to hide addresses, are refused.
fn parse_address(text: const u8[:], port: u16) -> Address, bool {
    var a = ipv4(0, 0, 0, 0, port);
    if read_ipv4(text, a.ip[12..16]) { return a, true; }
    var groups: u8[16] = [0; 16];
    var filled: i64 = 0;
    var gap: i64 = -1;
    var at: i64 = 0;
    if text.len < 2 || (text[0] == ':' && text[1] != ':') { return a, false; }
    while at < text.len {
        if text[at] == ':' {
            // Either the separator before a group or half of "::".
            if at + 1 < text.len && text[at + 1] == ':' {
                if gap >= 0 { return a, false; }
                gap = filled;
                at += 2;
                if at == text.len { break; }
                if text[at] == ':' { return a, false; }
            } else {
                at += 1;
                if at == text.len { return a, false; }
            }
        } else if at != 0 { return a, false; }
        var end = at;
        while end < text.len && text[end] != ':' { end += 1; }
        let part = text[at..end];
        if contains(part, '.') {
            if end != text.len || filled > 12 || !read_ipv4(part, groups[filled..filled + 4]) { return a, false; }
            filled += 4;
        } else {
            if part.len == 0 || part.len > 4 || filled > 14 { return a, false; }
            var value: i64 = 0;
            for c in part {
                let digit = ascii::hex_value(c);
                if digit < 0 { return a, false; }
                value = value * 16 + digit;
            }
            groups[filled] = (value >> 8) as! u8;
            groups[filled + 1] = value as! u8;
            filled += 2;
        }
        at = end;
    }
    if (gap < 0 && filled != 16) || (gap >= 0 && filled > 14) { return a, false; }
    a.ip = [0; 16];
    let front = if gap < 0 { 16 } else { gap };
    for i in front { a.ip[i] = groups[i]; }
    for i in filled - front { a.ip[16 - (filled - front) + i] = groups[front + i]; }
    return a, true;
}

fn write_ip(out: u8[>..]&, a: const Address&) {
    if is_ipv4(a) {
        format(out, a.ip[12] as i64, ".", a.ip[13] as i64, ".", a.ip[14] as i64, ".", a.ip[15] as i64);
        return;
    }
    for i in 8 {
        if i > 0 { out.push(':'); }
        format_uint(out, ((a.ip[2 * i] as u64) << 8) | a.ip[2 * i + 1], 16);
    }
}
