// SRTP (RFC 3711) with AES-CM and HMAC-SHA1, or AES-GCM (RFC 7714).
namespace webrtc;

import std;
import binary;
import crypto.aes;
import crypto.aes_gcm;
import crypto.hmac;
import crypto.sha1;
import crypto.support;
import crypto.wipe;

// The names that DTLS gives the two protection profiles.
const PROFILE_CM: i64 = 1;      // SRTP_AES128_CM_SHA1_80
const PROFILE_GCM: i64 = 7;     // SRTP_AEAD_AES_128_GCM

fn srtp_salt_size(profile: i64) -> i64 { if profile == PROFILE_GCM { 12 } else { 14 } }

// The keys of one direction, for either media or control packets.
struct SrtpKeys {
    profile: i64 = 0,
    salt: u8[14] = [0; 14],
    cipher: crypto::AesGcm = crypto::AesGcm {},
    mac: crypto::Hmac<crypto::Sha1> = crypto::Hmac<crypto::Sha1> { inner: crypto::Sha1 {}, outer: crypto::Sha1 {} },
}

fn derive(master: const crypto::Aes&, salt: const u8[:], label: u8, out: u8[:]) {
    var first: u8[16] = [0; 16];
    for b, i in salt { first[i] = b; }
    first[7] ^= label;
    crypto::clear_bytes(out);
    crypto::aes_ctr32_xor(master, first, out);
}

fn srtp_keyed(profile: i64, key: const u8[:], salt: const u8[:], control: bool) -> SrtpKeys {
    assert(key.len == 16 && salt.len == srtp_salt_size(profile));
    let label: u8 = if control { 3 } else { 0 };
    var master = crypto::Aes {};
    crypto::aes_set_key(master, key);
    var k = SrtpKeys { profile: profile, .. };
    var session: u8[16] = [0; 16];
    derive(master, salt, label, session);
    derive(master, salt, label + 2, k.salt[..salt.len]);
    if profile == PROFILE_GCM {
        crypto::aes_gcm_set_key(k.cipher, session);
    } else {
        crypto::aes_set_key(k.cipher.aes, session);
        var tag_key: u8[20] = [0; 20];
        derive(master, salt, label + 1, tag_key);
        crypto::hmac_set_key(k.mac, crypto::Sha1 {}, tag_key);
        crypto::wipe(tag_key);
    }
    crypto::wipe(session);
    crypto::wipe_state(master);
    return k;
}

fn forget_keys(k: SrtpKeys&) {
    crypto::wipe_state(k.cipher);
    crypto::wipe_state(k.mac);
}

// The start of the keystream for a source and a 48-bit packet index.
fn srtp_counter(k: const SrtpKeys&, ssrc: u32, index: i64) -> u8[16] {
    var c: u8[16] = [0; 16];
    crypto::put_u32be(c, 4, ssrc);
    crypto::put_u64be(c, 6, (index as u64) | ((ssrc as u64) << 48));
    for i in 14 { c[i] ^= k.salt[i]; }
    return c;
}
fn srtp_nonce(k: const SrtpKeys&, ssrc: u32, index: i64) -> u8[12] {
    var n: u8[12] = [0; 12];
    crypto::put_u32be(n, 2, ssrc);
    crypto::put_u32be(n, 6, (index >> 16) as! u32);
    n[10] = (index >> 8) as! u8;
    n[11] = index as! u8;
    for i in 12 { n[i] ^= k.salt[i]; }
    return n;
}

fn short_tag(k: const SrtpKeys&, data: const u8[:], extra: u32, has_extra: bool) -> u8[20] {
    var mac = k.mac;
    crypto::update(mac, data);
    if has_extra {
        var word: u8[4] = [0; 4];
        crypto::put_u32be(word, 0, extra);
        crypto::update(mac, word);
    }
    var tag: u8[20] = [0; 20];
    crypto::finish(mac, tag);
    return tag;
}

// Protects the RTP packet in `packet` in place and adds its tag. `head` is the
// size of its header with extensions. `index` counts packets of this source,
// with the sequence number as its low 16 bits.
fn protect_rtp(k: const SrtpKeys&, packet: u8[>..]&, head: i64, index: i64) {
    let ssrc = binary::u32be(packet, 8);
    if k.profile == PROFILE_GCM {
        var tag: u8[16] = [0; 16];
        crypto::aes_gcm_seal(k.cipher, srtp_nonce(k, ssrc, index), packet[..head], packet[head..], tag);
        packet.append(tag);
    } else {
        crypto::aes_ctr32_xor(k.cipher.aes, srtp_counter(k, ssrc, index), packet[head..]);
        let tag = short_tag(k, packet, (index >> 16) as! u32, true);
        packet.append(tag[..10]);
    }
}

const ENCRYPTED: u32 = 0x80000000;

// The same for a compound RTCP packet. `index` must grow with every packet.
fn protect_rtcp(k: const SrtpKeys&, packet: u8[>..]&, index: i64) {
    let ssrc = binary::u32be(packet, 4);
    let mark = ENCRYPTED | (index as u32);
    if k.profile == PROFILE_GCM {
        var tag: u8[16] = [0; 16];
        var covered: u8[12] = [0; 12];
        for i in 8 { covered[i] = packet[i]; }
        crypto::put_u32be(covered, 8, mark);
        crypto::aes_gcm_seal(k.cipher, srtp_nonce(k, ssrc, index), covered, packet[8..], tag);
        packet.append(tag);
        binary::write_u32be(packet, mark);
    } else {
        crypto::aes_ctr32_xor(k.cipher.aes, srtp_counter(k, ssrc, index), packet[8..]);
        binary::write_u32be(packet, mark);
        let tag = short_tag(k, packet, 0, false);
        packet.append(tag[..10]);
    }
}

// Remembers which packets of a few senders came in, to refuse copies.
struct Replay { ssrc: u32 = 0, top: i64 = -1, seen: u64 = 0 }

fn is_new(top: i64&, seen: u64&, index: i64) -> bool {
    if index > top {
        let step = index - top;
        seen = if step > 63 { 1 } else { (seen << step) | 1 };
        top = index;
        return true;
    }
    let age = top - index;
    if age > 63 || (seen >> age) & 1 != 0 { return false; }
    seen |= (1 as u64) << age;
    return true;
}

// Checks and opens an RTCP packet. On success `packet` holds the plain one.
fn open_rtcp(k: const SrtpKeys&, replays: Replay[:], packet: u8[>..]&) -> bool {
    let gcm = k.profile == PROFILE_GCM;
    let extra = if gcm { 20 } else { 14 };
    if packet.len < 8 + extra { return false; }
    let ssrc = binary::u32be(packet, 4);
    let body = packet.len - extra;
    let mark = binary::u32be(packet, if gcm { packet.len - 4 } else { body });
    let index: i64 = mark & ~ENCRYPTED;
    if mark & ENCRYPTED == 0 { return false; }
    if gcm {
        var covered: u8[12] = [0; 12];
        for i in 8 { covered[i] = packet[i]; }
        crypto::put_u32be(covered, 8, mark);
        var tag: u8[16] = [0; 16];
        crypto::copy_bytes(tag, packet[body..body + 16]);
        if !crypto::aes_gcm_open(k.cipher, srtp_nonce(k, ssrc, index), covered, packet[8..body], tag) { return false; }
    } else {
        let tag = short_tag(k, packet[..body + 4], 0, false);
        if !crypto::equal(tag[..10], packet[body + 4..]) { return false; }
        crypto::aes_ctr32_xor(k.cipher.aes, srtp_counter(k, ssrc, index), packet[8..body]);
    }
    // Only a genuine packet may touch the memory of what was seen.
    var free: i64 = -1;
    var fresh = false;
    var known = false;
    for &r, i in replays {
        if r.top < 0 { if free < 0 { free = i; } }
        else if r.ssrc == ssrc {
            known = true;
            fresh = is_new(r.top, r.seen, index);
        }
    }
    if !known {
        if free < 0 { return false; }
        replays[free] = Replay { ssrc: ssrc, top: index, seen: 1 };
        fresh = true;
    }
    packet.resize(body, 0);
    return fresh;
}
