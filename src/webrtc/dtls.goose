// The client side of a DTLS 1.2 handshake (RFC 6347) as WebRTC uses it (RFC
// 8827, RFC 5764): both sides show certificates that are checked against the
// fingerprints in the session descriptions, and the result is keys for SRTP.
//
// Only ECDHE with ECDSA certificates and AES-128-GCM is offered. All browsers
// have it.
namespace webrtc;

import std;
import os;
import binary;
import crypto.aes_gcm;
import crypto.p256;
import crypto.sha256;
import crypto.support;
import crypto.tls12;
import crypto.wipe;
import crypto.x25519;
import webrtc.certificate;
import webrtc.srtp;

enum Step { Idle, Hello, Secure, Finished, Done, Failed }

const CHANGE_CIPHER: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const CONTENT: u8 = 23;

const HELLO_VERIFY: i64 = 3;
const SERVER_HELLO: i64 = 2;
const CERTIFICATE: i64 = 11;
const KEY_EXCHANGE: i64 = 12;
const CERTIFICATE_REQUEST: i64 = 13;
const HELLO_DONE: i64 = 14;
const FINISHED: i64 = 20;

const MAX_MESSAGE: i64 = 4096;
const AHEAD: i64 = 6;           // messages kept that came before their turn

struct Incoming {
    kind: i64 = 0,
    size: i64 = 0,
    have: i64 = -1,             // bytes from the start, or -1 if the slot is free
    body: u8[4096] = [0; 4096],
}

struct Dtls {
    step: Step = Step.Idle,
    problem: u8[..80] = [],
    fingerprint: u8[32] = [0; 32],
    expected: i64 = 0,          // the next message kind
    // What we last sent, as records before encryption: type, epoch, two bytes
    // of size and the content. Lost ones are sent again.
    flight: u8[..1500] = [],
    due: bool = false,
    send_at: i64 = 0,
    wait: i64 = 0,              // microseconds until the next repetition
    tries: i64 = 0,
    out_message: i64 = 0,
    out_record: i64[2] = [0; 2],
    in_message: i64 = 0,
    slots: Incoming[6] = [Incoming {}; 6],
    top: i64 = -1,              // replay protection for encrypted records
    seen: u64 = 0,
    client_random: u8[32] = [0; 32],
    server_random: u8[32] = [0; 32],
    cookie: u8[..255] = [],
    transcript: crypto::Sha256 = crypto::Sha256 {},
    server_key: u8[65] = [0; 65],
    group: i64 = 0,
    peer_share: u8[..65] = [],
    asked: bool = false,        // for our certificate
    master: u8[48] = [0; 48],
    out_cipher: crypto::AesGcm = crypto::AesGcm {},
    in_cipher: crypto::AesGcm = crypto::AesGcm {},
    out_salt: u8[4] = [0; 4],
    in_salt: u8[4] = [0; 4],
    ready: bool = false,        // to read encrypted records
    profile: i64 = 0,
}

fn dtls_fail(d: Dtls&, why: const u8[:]) {
    if d.step == Step.Failed { return; }
    d.step = Step.Failed;
    d.problem = why[..min(why.len, 80)];
}

fn write_u24(out: u8[>..]&, n: i64) {
    out.push((n >> 16) as! u8);
    out.push((n >> 8) as! u8);
    out.push(n as! u8);
}
fn u24(data: const u8[:], at: i64) -> i64 {
    return data[at] as i64 * 65536 + data[at + 1] as i64 * 256 + data[at + 2];
}

fn add_record(d: Dtls&, kind: u8, epoch: u8, content: const u8[:]) {
    assert(d.flight.len + content.len + 4 <= d.flight.cap);
    d.flight.push(kind);
    d.flight.push(epoch);
    d.flight.push((content.len >> 8) as! u8);
    d.flight.push(content.len as! u8);
    d.flight.append(content);
}

fn add_message(d: Dtls&, kind: i64, epoch: u8, body: const u8[:]) {
    var m: u8[>..] = [];
    m.push(kind as! u8);
    write_u24(m, body.len);
    binary::write_u16be(m, d.out_message as! u16);
    write_u24(m, 0);
    write_u24(m, body.len);
    m.append(body);
    d.out_message += 1;
    crypto::update(d.transcript, m);
    add_record(d, HANDSHAKE, epoch, m);
}

fn launch(d: Dtls&, now: i64) {
    d.due = true;
    d.send_at = now;
    d.wait = 200000;
    d.tries = 0;
}

fn client_hello(d: Dtls&) {
    var b: u8[>..] = [];
    b.append("\xfe\xfd");
    b.append(d.client_random);
    b.push(0);                          // no session to resume
    b.push(d.cookie.len as! u8);
    b.append(d.cookie);
    b.append("\x00\x02\xc0\x2b");       // ECDHE-ECDSA-AES128-GCM-SHA256
    b.append("\x01\x00");               // no compression
    var e: u8[>..] = [];
    e.append("\xff\x01\x00\x01\x00");                       // renegotiation_info
    e.append("\x00\x17\x00\x00");                           // extended_master_secret
    e.append("\x00\x0a\x00\x06\x00\x04\x00\x1d\x00\x17");   // X25519, P-256
    e.append("\x00\x0b\x00\x02\x01\x00");                   // uncompressed points
    e.append("\x00\x0d\x00\x04\x00\x02\x04\x03");           // ECDSA with P-256 and SHA-256
    e.append("\x00\x0e\x00\x07\x00\x04\x00\x01\x00\x07\x00");   // SRTP profiles
    binary::write_u16be(b, e.len as! u16);
    b.append(e);
    d.transcript = crypto::Sha256 {};
    d.flight.clear();
    add_message(d, 1, 0, b);
}

// Starts the handshake with whoever has the certificate of this fingerprint.
fn dtls_start(d: Dtls&, now: i64, fingerprint: const u8[:]) {
    d = Dtls {};
    crypto::copy_bytes(d.fingerprint, fingerprint);
    if !random_bytes(d.client_random) { dtls_fail(d, "no random numbers"); return; }
    client_hello(d);
    d.step = Step.Hello;
    d.expected = SERVER_HELLO;
    launch(d, now);
}

// --- Records -----------------------------------------------------------------

fn write_record(d: Dtls&, out: u8[>..]&, kind: u8, epoch: i64, content: const u8[:]) {
    let number = d.out_record[epoch];
    d.out_record[epoch] += 1;
    var head: u8[13] = [0; 13];         // as the additional data orders it
    crypto::put_u64be(head, 0, ((epoch as u64) << 48) | (number as u64));
    head[8] = kind;
    head[9] = 0xfe;
    head[10] = 0xfd;
    head[11] = (content.len >> 8) as! u8;
    head[12] = content.len as! u8;
    let size = content.len + (if epoch == 0 { 0 } else { 24 });
    out.append(head[8..11]);
    out.append(head[..8]);
    binary::write_u16be(out, size as! u16);
    if epoch == 0 { out.append(content); return; }
    var nonce: u8[12] = [0; 12];
    for i in 4 { nonce[i] = d.out_salt[i]; }
    for i in 8 { nonce[4 + i] = head[i]; }
    out.append(head[..8]);
    let from = out.len;
    out.append(content);
    var tag: u8[16] = [0; 16];
    crypto::aes_gcm_seal(d.out_cipher, nonce, head, out[from..], tag);
    out.append(tag);
}

// Writes a datagram if one is due.
fn dtls_next(d: Dtls&, now: i64, out: u8[>..]&) -> bool {
    if !d.due || now < d.send_at || d.step == Step.Failed { return false; }
    if d.tries > 12 { dtls_fail(d, "the browser does not answer the DTLS handshake"); return false; }
    var at: i64 = 0;
    while at < d.flight.len {
        let size = d.flight[at + 2] as i64 * 256 + d.flight[at + 3];
        var content: u8[>..] = [];
        content.append(d.flight[at + 4..at + 4 + size]);
        write_record(d, out, d.flight[at], d.flight[at + 1], content);
        at += 4 + size;
    }
    d.tries += 1;
    d.send_at = now + d.wait;
    d.wait = min(d.wait * 2, 3000000);
    // The last flight is only repeated when the server asks by repeating its own.
    if d.step == Step.Done { d.due = false; }
    return true;
}

// A farewell, so that the browser notices at once.
fn dtls_goodbye(d: Dtls&, out: u8[>..]&) {
    if d.step == Step.Done || d.step == Step.Finished { write_record(d, out, ALERT, 1, "\x01\x00"); }
}

fn dtls_send(d: Dtls&, content: const u8[:], out: u8[>..]&) {
    assert(d.step == Step.Done);
    write_record(d, out, CONTENT, 1, content);
}

fn open_record(d: Dtls&, data: const u8[:], kind: u8, content: u8[>..]&) -> bool {
    let size = data.len - 13;
    if !d.ready || size < 24 { return false; }
    let number = (binary::u64be(data, 3) & 0xffffffffffff) as i64;
    var head: u8[13] = [0; 13];
    for i in 8 { head[i] = data[3 + i]; }
    for i in 3 { head[8 + i] = data[i]; }
    head[11] = ((size - 24) >> 8) as! u8;
    head[12] = (size - 24) as! u8;
    var nonce: u8[12] = [0; 12];
    for i in 4 { nonce[i] = d.in_salt[i]; }
    for i in 8 { nonce[4 + i] = data[13 + i]; }
    content.append(data[21..data.len - 16]);
    if !crypto::aes_gcm_open(d.in_cipher, nonce, head, content, data[data.len - 16..]) { return false; }
    return is_new(d.top, d.seen, number);
}

// Takes in a datagram. Anything broken or unexpected is dropped, as the
// network may have made it, unless it proves that the handshake cannot work.
// What the browser sent through the finished connection goes to `F`.
fn dtls_receive<F>(d: Dtls&, id: const Identity&, now: i64, data: const u8[:]) {
    var at: i64 = 0;
    while at + 13 <= data.len && d.step != Step.Failed && d.step != Step.Idle {
        let size: i64 = binary::u16be(data, at + 11);
        let kind = data[at];
        let epoch = binary::u16be(data, at + 3);
        if data[at + 1] != 0xfe || at + 13 + size > data.len { return; }
        let record = data[at..at + 13 + size];
        at += 13 + size;
        var content: u8[>..] = [];
        if epoch == 0 { content.append(record[13..]); }
        else if epoch != 1 || !open_record(d, record, kind, content) { continue; }
        if kind == HANDSHAKE { take_fragments(d, id, now, content, epoch); }
        else if kind == CONTENT { if epoch == 1 && d.step == Step.Done { F(content[..]); } }
        else if kind == ALERT && content.len == 2 && !(epoch == 0 && d.step == Step.Done) {
            if content[1] == 0 { dtls_fail(d, "the browser closed the connection"); }
            else if content[0] == 2 {
                var why: u8[>..] = [];
                format(why, "the browser refused the DTLS handshake, alert ", content[1] as i64);
                dtls_fail(d, why);
            }
        }
    }
}

fn take_fragments(d: Dtls&, id: const Identity&, now: i64, data: const u8[:], epoch: i64) {
    var at: i64 = 0;
    while at + 12 <= data.len {
        let kind: i64 = data[at];
        let size = u24(data, at + 1);
        let number: i64 = binary::u16be(data, at + 4);
        let from = u24(data, at + 6);
        let count = u24(data, at + 9);
        if at + 12 + count > data.len || from + count > size || size > MAX_MESSAGE { return; }
        let part = data[at + 12..at + 12 + count];
        at += 12 + count;
        // Finished is the only message that comes encrypted, and always does.
        if (kind == FINISHED) != (epoch == 1) { continue; }
        if number < d.in_message {
            // The server repeats itself, so it missed our last flight.
            if from == 0 && d.flight.len > 0 && (kind == HELLO_DONE || kind == FINISHED) && now >= d.send_at - d.wait / 2 {
                d.due = true;
                d.send_at = now;
            }
            continue;
        }
        if number >= d.in_message + AHEAD { continue; }
        let slot .= d.slots[number % AHEAD];
        if slot.have < 0 {
            slot.have = 0;
            slot.kind = kind;
            slot.size = size;
        }
        if slot.kind != kind || slot.size != size || from > slot.have { continue; }
        if from + count > slot.have {
            for b, i in part { slot.body[from + i] = b; }
            slot.have = from + count;
        }
    }
    while d.step != Step.Failed && d.step != Step.Done {
        let slot .= d.slots[d.in_message % AHEAD];
        if slot.have != slot.size { return; }
        var body: u8[>..] = [];
        body.append(slot.body[..slot.size]);
        let kind = slot.kind;
        slot.have = -1;
        slot.size = 0;
        take_message(d, id, now, kind, body);
        d.in_message += 1;
    }
}

// --- Messages ----------------------------------------------------------------

fn transcript_hash(d: const Dtls&) -> u8[32] {
    var copy = d.transcript;
    var out: u8[32] = [0; 32];
    crypto::finish(copy, out);
    return out;
}

fn take_message(d: Dtls&, id: const Identity&, now: i64, kind: i64, body: const u8[:]) {
    if kind == HELLO_VERIFY && d.expected == SERVER_HELLO && d.cookie.len == 0 {
        if body.len < 3 || body.len != 3 + body[2] as i64 || body[2] == 0 { dtls_fail(d, "broken HelloVerifyRequest"); return; }
        d.cookie = body[3..];
        client_hello(d);
        launch(d, now);
        return;
    }
    if kind == CERTIFICATE_REQUEST && d.expected == HELLO_DONE && !d.asked { d.asked = true; }
    else if kind != d.expected { dtls_fail(d, "DTLS messages came in a wrong order"); return; }

    var expected_end: u8[12] = [0; 12];
    if kind == FINISHED { crypto::tls12_prf(crypto::Sha256 {}, d.master, "server finished", transcript_hash(d), expected_end); }
    var head: u8[>..] = [];
    head.push(kind as! u8);
    write_u24(head, body.len);
    binary::write_u16be(head, d.in_message as! u16);
    write_u24(head, 0);
    write_u24(head, body.len);
    crypto::update(d.transcript, head);
    crypto::update(d.transcript, body);

    if kind == SERVER_HELLO {
        if !take_server_hello(d, body) { dtls_fail(d, "the browser chose DTLS settings that were not offered"); return; }
        d.expected = CERTIFICATE;
    } else if kind == CERTIFICATE {
        if !take_certificate(d, body) { dtls_fail(d, "the browser's certificate does not match its offer"); return; }
        d.expected = KEY_EXCHANGE;
    } else if kind == KEY_EXCHANGE {
        if !take_key_exchange(d, body) { dtls_fail(d, "the browser's key exchange has a wrong signature"); return; }
        d.expected = HELLO_DONE;
    } else if kind == HELLO_DONE {
        if !answer(d, id) { dtls_fail(d, "the DTLS key exchange failed"); return; }
        d.expected = FINISHED;
        d.step = Step.Finished;
        launch(d, now);
    } else if kind == FINISHED {
        if !crypto::equal(body, expected_end) { dtls_fail(d, "the DTLS handshake was tampered with"); return; }
        d.step = Step.Done;
        d.due = false;
    }
}

fn take_server_hello(d: Dtls&, body: const u8[:]) -> bool {
    var r = binary::reader(body);
    let version, ok1 = binary::read_u16be(r);
    let random, ok2 = binary::read_bytes(r, 32);
    let session_size, ok3 = binary::read_u8(r);
    let session, ok4 = binary::read_bytes(r, session_size);
    let suite, ok5 = binary::read_u16be(r);
    let compression, ok6 = binary::read_u8(r);
    let total, ok7 = binary::read_u16be(r);
    if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) { return false; }
    if version != 0xfefd || suite != 0xc02b || compression != 0 || total != body.len - r.pos { return false; }
    crypto::copy_bytes(d.server_random, random);
    var extended = false;
    while r.pos < body.len {
        let kind, ok8 = binary::read_u16be(r);
        let size, ok9 = binary::read_u16be(r);
        let value, ok10 = binary::read_bytes(r, size);
        if !(ok8 && ok9 && ok10) { return false; }
        if kind == 23 { extended = value.len == 0; }
        if kind == 14 {
            if value.len != 5 || value[0] != 0 || value[1] != 2 || value[2] != 0 || value[4] != 0 { return false; }
            d.profile = value[3];
        }
    }
    return extended && (d.profile == PROFILE_CM || d.profile == PROFILE_GCM);
}

fn take_certificate(d: Dtls&, body: const u8[:]) -> bool {
    if body.len < 6 || u24(body, 0) != body.len - 3 { return false; }
    let size = u24(body, 3);
    if size > body.len - 6 { return false; }
    let certificate = body[6..6 + size];
    if !crypto::equal(crypto::sha256(certificate), d.fingerprint) { return false; }
    return certificate_key(certificate, d.server_key);
}

fn take_key_exchange(d: Dtls&, body: const u8[:]) -> bool {
    if body.len < 4 || body[0] != 3 { return false; }
    d.group = binary::u16be(body, 1);
    let size: i64 = body[3];
    if !(d.group == 29 && size == 32) && !(d.group == 23 && size == 65) { return false; }
    let signed = 4 + size;
    if body.len < signed + 4 || binary::u16be(body, signed) != 0x0403 { return false; }
    if binary::u16be(body, signed + 2) as i64 != body.len - signed - 4 { return false; }
    d.peer_share = body[4..signed];
    var hash = crypto::Sha256 {};
    crypto::update(hash, d.client_random);
    crypto::update(hash, d.server_random);
    crypto::update(hash, body[..signed]);
    var digest: u8[32] = [0; 32];
    crypto::finish(hash, digest);
    var signature: u8[64] = [0; 64];
    return crypto::ecdsa_der_read(body[signed + 4..], signature)
        && crypto::ecdsa_p256_verify(d.server_key, digest, signature);
}

// Sends our certificate and key, and switches to encryption.
fn answer(d: Dtls&, id: const Identity&) -> bool {
    var secret: u8[32] = [0; 32];
    var shared: u8[32] = [0; 32];
    let ok = answer_with(d, id, secret, shared);
    crypto::wipe(secret);
    crypto::wipe(shared);
    return ok;
}

// `secret` and `shared` are room for the key exchange. The caller erases them.
fn answer_with(d: Dtls&, id: const Identity&, secret: u8[:], shared: u8[:]) -> bool {
    var share: u8[>..] = [];
    if d.group == 29 {
        if !random_bytes(secret) || !crypto::x25519(secret, d.peer_share, shared) { return false; }
        share.push(32);
        share.append(crypto::x25519_public(secret));
    } else {
        var public: u8[65] = [0; 65];
        loop {
            if !random_bytes(secret) { return false; }
            if crypto::p256_public(secret, public) { break; }
        }
        if !crypto::p256_shared(secret, d.peer_share, shared) { return false; }
        share.push(65);
        share.append(public);
    }
    d.flight.clear();
    var body: u8[>..] = [];
    if d.asked {
        write_u24(body, id.certificate.len + 3);
        write_u24(body, id.certificate.len);
        body.append(id.certificate);
        add_message(d, 11, 0, body);
    }
    add_message(d, 16, 0, share);
    crypto::tls12_prf(crypto::Sha256 {}, shared, "extended master secret", transcript_hash(d), d.master);
    if d.asked {
        var signature: u8[64] = [0; 64];
        if !crypto::ecdsa_p256_sign(id.secret, transcript_hash(d), signature) { return false; }
        var der_signature: u8[>..] = [];
        crypto::ecdsa_der_write(signature, der_signature);
        body.clear();
        binary::write_u16be(body, 0x0403);
        binary::write_u16be(body, der_signature.len as! u16);
        body.append(der_signature);
        add_message(d, 15, 0, body);
    }

    var seed: u8[64] = [0; 64];
    for i in 32 { seed[i] = d.server_random[i]; seed[32 + i] = d.client_random[i]; }
    var keys: u8[40] = [0; 40];
    crypto::tls12_prf(crypto::Sha256 {}, d.master, "key expansion", seed, keys);
    crypto::aes_gcm_set_key(d.out_cipher, keys[..16]);
    crypto::aes_gcm_set_key(d.in_cipher, keys[16..32]);
    for i in 4 { d.out_salt[i] = keys[32 + i]; d.in_salt[i] = keys[36 + i]; }
    crypto::wipe(keys);
    d.ready = true;

    add_record(d, CHANGE_CIPHER, 0, "\x01");
    var end: u8[12] = [0; 12];
    crypto::tls12_prf(crypto::Sha256 {}, d.master, "client finished", transcript_hash(d), end);
    add_message(d, FINISHED, 1, end);
    return true;
}

// The four SRTP key sets, once the step is Done (RFC 5764): what we send with
// and what the browser sends with.
struct SrtpPair { rtp: SrtpKeys, rtcp: SrtpKeys, browser_rtcp: SrtpKeys }

fn srtp_pair(d: const Dtls&) -> SrtpPair {
    var seed: u8[64] = [0; 64];
    for i in 32 { seed[i] = d.client_random[i]; seed[32 + i] = d.server_random[i]; }
    let n = srtp_salt_size(d.profile);
    var all: u8[60] = [0; 60];
    let used = all[..32 + 2 * n];
    crypto::tls12_prf(crypto::Sha256 {}, d.master, "EXTRACTOR-dtls_srtp", seed, used);
    let pair = SrtpPair {
        rtp: srtp_keyed(d.profile, used[..16], used[32..32 + n], false),
        rtcp: srtp_keyed(d.profile, used[..16], used[32..32 + n], true),
        browser_rtcp: srtp_keyed(d.profile, used[16..32], used[32 + n..], true),
    };
    crypto::wipe(all);
    return pair;
}
