// STUN messages (RFC 8489) with the attributes that ICE (RFC 8445) and TURN
// (RFC 8656) add.
namespace webrtc;

import std;
import binary;
import crypto.crc32;
import crypto.hmac;
import crypto.sha1;
import crypto.support;
import webrtc.address;

const BINDING_REQUEST: i64 = 0x0001;
const BINDING_SUCCESS: i64 = 0x0101;
const BINDING_ERROR: i64 = 0x0111;
const STUN_COOKIE: u32 = 0x2112a442;

struct Stun {
    kind: i64 = 0,
    id: u8[12] = [0; 12],
    username: i64 = 0,          // where it starts, or 0
    username_len: i64 = 0,
    integrity: i64 = 0,         // where the attribute starts, or 0
    priority: u32 = 0,
    nominated: bool = false,
    controlled: bool = false,   // the sender thinks it is not the one in charge
    mapped: Address = Address {},
    has_mapped: bool = false,
    error: i64 = 0,
    // For relays. Places are where the value starts, or 0.
    realm: i64 = 0,
    realm_len: i64 = 0,
    nonce: i64 = 0,
    nonce_len: i64 = 0,
    content: i64 = 0,           // a datagram that the relay passes on
    content_len: i64 = 0,
    lifetime: i64 = 0,          // seconds
    peer: Address = Address {}, // whom the datagram is from
    has_peer: bool = false,
    relayed: Address = Address {},
    has_relayed: bool = false,
}

// Whether a datagram is STUN, as opposed to DTLS or SRTP on the same port.
fn is_stun(data: const u8[:]) -> bool {
    return data.len >= 20 && data[0] < 4 && binary::u32be(data, 4) == STUN_COOKIE;
}

fn parse_stun(data: const u8[:]) -> Stun, bool {
    var s = Stun {};
    if !is_stun(data) || binary::u16be(data, 2) as i64 + 20 != data.len || data.len % 4 != 0 { return s, false; }
    s.kind = binary::u16be(data, 0);
    for i in 12 { s.id[i] = data[8 + i]; }
    var at: i64 = 20;
    while at + 4 <= data.len {
        let kind: i64 = binary::u16be(data, at);
        let size: i64 = binary::u16be(data, at + 2);
        let from = at + 4;
        if from + size > data.len { return s, false; }
        if kind == 0x8028 {     // FINGERPRINT, always the last
            if size != 4 || from + 4 != data.len { return s, false; }
            return s, binary::u32be(data, from) == crypto::crc32(data[..at]) ^ 0x5354554e;
        }
        // What follows the integrity is not covered by it, so ignore it.
        if s.integrity == 0 {
            if kind == 0x0006 {
                s.username = from;
                s.username_len = size;
            } else if kind == 0x0008 {
                if size != 20 { return s, false; }
                s.integrity = at;
            } else if kind == 0x0024 && size == 4 {
                s.priority = binary::u32be(data, from);
            } else if kind == 0x0025 {
                s.nominated = true;
            } else if kind == 0x8029 {
                s.controlled = true;
            } else if kind == 0x0009 && size >= 4 {
                s.error = (data[from + 2] & 7) as i64 * 100 + data[from + 3];
            } else if kind == 0x0020 || kind == 0x0012 || kind == 0x0016 {
                let a, fine = read_stun_address(data, from, size);
                if !fine { return s, false; }
                if kind == 0x0020 { s.mapped = a; s.has_mapped = true; }
                else if kind == 0x0012 { s.peer = a; s.has_peer = true; }
                else { s.relayed = a; s.has_relayed = true; }
            } else if kind == 0x0013 {
                s.content = from;
                s.content_len = size;
            } else if kind == 0x0014 {
                s.realm = from;
                s.realm_len = size;
            } else if kind == 0x0015 {
                s.nonce = from;
                s.nonce_len = size;
            } else if kind == 0x000d && size == 4 {
                s.lifetime = binary::u32be(data, from);
            }
        }
        at = from + ((size + 3) & ~3);
    }
    return s, true;
}

fn read_stun_address(data: const u8[:], from: i64, size: i64) -> Address, bool {
    var a = ipv4(0, 0, 0, 0, 0);
    if size != 8 && size != 20 { return a, false; }
    let long = data[from + 1] == 2;
    if long != (size == 20) { return a, false; }
    a.port = binary::u16be(data, from + 2) ^ 0x2112;
    // The mask is the cookie and then the identifier.
    if long { for i in 16 { a.ip[i] = data[from + 4 + i] ^ data[4 + i]; } }
    else { for i in 4 { a.ip[12 + i] = data[from + 4 + i] ^ data[4 + i]; } }
    return a, true;
}

// Whether whoever wrote the message knows the password.
fn stun_authentic(data: const u8[:], s: const Stun&, password: const u8[:]) -> bool {
    if s.integrity == 0 { return false; }
    var mac = crypto::hmac_keyed(crypto::Sha1 {}, password);
    var head: u8[4] = [data[0], data[1], 0, 0];
    let covered = s.integrity + 24 - 20;
    head[2] = (covered >> 8) as! u8;
    head[3] = covered as! u8;
    crypto::update(mac, head);
    crypto::update(mac, data[4..s.integrity]);
    var tag: u8[20] = [0; 20];
    crypto::finish(mac, tag);
    return crypto::equal(tag, data[s.integrity + 4..s.integrity + 24]);
}

// --- Writing. `out` must be empty at the start of a message -----------------

fn begin_stun(out: u8[>..]&, kind: i64, id: const u8[:]) {
    assert(out.len == 0 && id.len == 12);
    binary::write_u16be(out, kind as! u16);
    binary::write_u16be(out, 0);
    binary::write_u32be(out, STUN_COOKIE);
    out.append(id);
}

fn stun_attribute(out: u8[>..]&, kind: i64, value: const u8[:]) {
    binary::write_u16be(out, kind as! u16);
    binary::write_u16be(out, value.len as! u16);
    out.append(value);
    while out.len % 4 != 0 { out.push(0); }
}

fn stun_address(out: u8[>..]&, kind: i64, a: const Address&) {
    var value: u8[20] = [0; 20];
    let port = a.port ^ 0x2112;
    value[2] = (port >> 8) as! u8;
    value[3] = port as! u8;
    if is_ipv4(a) {
        value[1] = 1;
        for i in 4 { value[4 + i] = a.ip[12 + i] ^ out[4 + i]; }
        stun_attribute(out, kind, value[..8]);
    } else {
        value[1] = 2;
        for i in 16 { value[4 + i] = a.ip[i] ^ out[4 + i]; }
        stun_attribute(out, kind, value);
    }
}

fn stun_length(out: u8[>..]&, size: i64) {
    out[2] = (size >> 8) as! u8;
    out[3] = size as! u8;
}

// Seals the message. An empty password leaves out the integrity, for servers
// that only tell the address they see.
fn finish_stun(out: u8[>..]&, password: const u8[:]) {
    if password.len > 0 {
        stun_length(out, out.len + 24 - 20);
        let tag = crypto::hmac_sha1(password, out);
        stun_attribute(out, 0x0008, tag);
    }
    stun_length(out, out.len + 8 - 20);
    let check = crypto::crc32(out) ^ 0x5354554e;
    binary::write_u32be(out, 0x80280004);
    binary::write_u32be(out, check);
}
