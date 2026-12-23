// The self-signed certificate that DTLS wants. Nobody checks who issued it.
// What counts is its fingerprint, which travels with the session description.
namespace webrtc;

import std;
import os;
import crypto.p256;
import crypto.sha256;
import crypto.support;

struct Identity {
    secret: u8[32] = [0; 32],
    public: u8[65] = [0; 65],
    certificate: u8[..400] = [],
}

const EC_KEY: const u8[:] = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
const ECDSA_SHA256: const u8[:] = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
const NAME: const u8[:] = "\x30\x11\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06WebRTC";
// Valid from 2020 to 2049. Browsers do not look at it.
const VALIDITY: const u8[:] = "\x30\x1e\x17\x0d200101000000Z\x17\x0d491231235959Z";

fn der(out: u8[>..]&, tag: u8, body: const u8[:]) {
    out.push(tag);
    if body.len >= 256 {
        out.push(0x82);
        out.push((body.len >> 8) as! u8);
    } else if body.len >= 128 { out.push(0x81); }
    out.push(body.len as! u8);
    out.append(body);
}

// Draws a new key and signs a certificate for it. One identity can serve any
// number of connections. False if the system has no random numbers.
fn make_identity(id: Identity&) -> bool {
    loop {
        if !random_bytes(id.secret) { return false; }
        if crypto::p256_public(id.secret, id.public) { break; }
    }
    var serial: u8[8] = [0; 8];
    if !random_bytes(serial) { return false; }
    serial[0] = (serial[0] & 0x7f) | 0x40;
    var key: u8[>..] = [];
    key.append(EC_KEY);
    var bits: u8[>..] = [];
    bits.push(0);
    bits.append(id.public);
    der(key, 0x03, bits);

    var fields: u8[>..] = [];
    fields.append("\xa0\x03\x02\x01\x02");   // version 3
    der(fields, 0x02, serial);
    fields.append(ECDSA_SHA256);
    fields.append(NAME);
    fields.append(VALIDITY);
    fields.append(NAME);
    der(fields, 0x30, key);
    var body: u8[>..] = [];
    der(body, 0x30, fields);

    var signature: u8[64] = [0; 64];
    if !crypto::ecdsa_p256_sign(id.secret, crypto::sha256(body), signature) { return false; }
    body.append(ECDSA_SHA256);
    bits.clear();
    bits.push(0);
    crypto::ecdsa_der_write(signature, bits);
    der(body, 0x03, bits);
    var whole: u8[>..] = [];
    der(whole, 0x30, body);
    id.certificate = whole[..];
    return true;
}

// Reads the header of one DER element. Returns where its body starts and ends.
fn der_open(data: const u8[:], at: i64, tag: u8) -> i64, i64, bool {
    if at < 0 || at + 2 > data.len || data[at] != tag { return 0, 0, false; }
    var size: i64 = data[at + 1];
    var from = at + 2;
    if size >= 0x80 {
        let count = size - 0x80;
        if count < 1 || count > 2 || from + count > data.len { return 0, 0, false; }
        size = 0;
        for i in count { size = size * 256 + data[from + i]; }
        from += count;
    }
    if from + size > data.len { return 0, 0, false; }
    return from, from + size, true;
}

// Finds the P-256 key in the other side's certificate.
fn certificate_key(data: const u8[:], out: u8[65]&) -> bool {
    let outer, outer_end, ok = der_open(data, 0, 0x30);
    if !ok { return false; }
    let from, end, ok2 = der_open(data[..outer_end], outer, 0x30);
    if !ok2 { return false; }
    let body = data[..end];
    var at = from;
    let v, v_end, versioned = der_open(body, at, 0xa0);
    if versioned { at = v_end; }
    // Serial number, algorithm, issuer, validity and subject.
    for i in 5 {
        let a, b, fine = der_open(body, at, if i == 0 { 0x02 } else { 0x30 });
        if !fine { return false; }
        at = b;
    }
    let key, key_end, ok3 = der_open(body, at, 0x30);
    if !ok3 || key_end - key != EC_KEY.len + 68 { return false; }
    if body[key..key + EC_KEY.len] != EC_KEY { return false; }
    let bits, bits_end, ok4 = der_open(body, key + EC_KEY.len, 0x03);
    if !ok4 || bits_end - bits != 66 || body[bits] != 0 { return false; }
    crypto::copy_bytes(out, body[bits + 1..bits_end]);
    return true;
}
