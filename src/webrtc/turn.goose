// A relay: a TURN server (RFC 8656) that passes datagrams on for us, for when
// a browser cannot reach this machine. Like a Peer, it does no input or output
// of its own. One relay serves every peer that shares its socket.
//
// The relay sits between the socket and the peers. It marks the addresses that
// are reached through the server as `relayed`, and wraps and unwraps what goes
// to and comes from them.
namespace webrtc;

import std;
import os;
import binary;
import crypto.md5;
import crypto.wipe;
import webrtc.address;
import webrtc.stun;

const ALLOCATE: i64 = 0x0003;
const REFRESH: i64 = 0x0004;
const BIND_CHANNEL: i64 = 0x0009;
const SEND_INDICATION: i64 = 0x0016;
const DATA_INDICATION: i64 = 0x0017;
const SUCCESS: i64 = 0x0100;
const ERROR: i64 = 0x0110;
const FIRST_CHANNEL: i64 = 0x4000;
const MAX_REMOTES: i64 = 4096;          // as many channels as TURN has

const SECOND: i64 = 1000000;
const RENEW: i64 = 240 * SECOND;        // permissions last 5 minutes, channels 10
const NEVER: i64 = 0x7fffffffffffffff;
const EXPIRED: i64 = 960 * SECOND;      // when a channel can get another address

enum RelayState { Off, Asking, Ready, Failed }

// A request that is repeated until its answer comes.
struct Ask {
    waiting: bool = false,
    id: u8[12] = [0; 12],
    tries: i64 = 0,
    renewed: i64 = 0,               // times that the server wanted a new nonce
    at: i64 = 0,                    // when to send it again
}

// An address behind the server. Its place in the list is its channel.
struct Remote {
    address: Address = Address {},
    used_at: i64 = 0,               // when we last sent something there
    bound_at: i64 = -EXPIRED,       // when the server last confirmed the channel
    ask_at: i64 = 0,                // when to ask for it again
    ask: Ask = Ask {},
}

struct Relay {
    state: RelayState = RelayState.Off,
    problem: u8[..120] = [],        // why it failed, or cannot take more viewers
    server: Address = Address {},
    address: Address = Address {},  // where the server receives for us
    mapped: Address = Address {},   // our own address as the server sees it
    username: u8[..512] = [],
    password: u8[..512] = [],
    realm: u8[..256] = [],
    nonce: u8[..256] = [],
    key: u8[16] = [0; 16],
    known: bool = false,            // the server has told its realm
    kind: i64 = ALLOCATE,           // of the request below
    freeing: bool = false,          // it gives up an allocation
    taken: i64 = 0,                 // times that the socket already had an address
    ask: Ask = Ask {},
    renew_at: i64 = 0,
    recent: i64[64] = [0; 64],      // where addresses were found, by their port
    due: i64 = 0,                   // no channel needs anything before this
    remotes: Remote[>..] = [],
}

fn forget_secrets(r: Relay&) {
    crypto::wipe(r.password[..]);
    crypto::wipe(r.key);
    r.password.clear();
}

fn relay_failed(r: Relay&, why: const u8[:]) {
    r.state = RelayState.Failed;
    r.problem = why[..min(why.len, 120)];
    forget_secrets(r);
}

fn start_ask(r: Relay&, a: Ask&, now: i64) {
    a.waiting = true;
    a.tries = 0;
    a.at = now;
    if !random_bytes(a.id) { relay_failed(r, "no random numbers"); }
}

fn ask_server(r: Relay&, now: i64, kind: i64, freeing: bool) {
    r.kind = kind;
    r.freeing = freeing;
    r.ask.renewed = 0;
    start_ask(r, r.ask, now);
}

// Asks the TURN server at `server` for an address, over the socket that the
// peers use. Exchange packets until `state` is Ready or Failed, and pass the
// relay to `add_relay` before accepting an offer. It is renewed for as long as
// you exchange packets. If it fails later, open it again for the next viewers.
fn open_relay(r: Relay&, now: i64, server: Address, username: const u8[:], password: const u8[:]) {
    r = Relay {};
    r.server = server;
    r.state = RelayState.Asking;
    if username.len > r.username.cap || password.len > r.password.cap { relay_failed(r, "the name or password is too long"); return; }
    r.username = username;
    r.password = password;
    ask_server(r, now, ALLOCATE, false);
}

// --- Receiving ---------------------------------------------------------------

// Takes every datagram from the socket. Returns what is in it for the peers,
// or nothing, and changes `from` to where that really came from.
fn relay_receive(r: Relay&, now: i64, from: Address&, data: const u8[:]) -> const u8[:] {
    if r.state == RelayState.Off || r.state == RelayState.Failed || !same_address(from, r.server) { return data; }
    if data.len >= 4 && (data[0] >> 6) == 1 {
        let i = binary::u16be(data, 0) as i64 - FIRST_CHANNEL;
        let size: i64 = binary::u16be(data, 2);
        if i >= r.remotes.len || size > data.len - 4 { return ""; }
        from = r.remotes[i].address;
        return data[4..4 + size];
    }
    // The same server may also answer `discover`, which is not for us.
    if !is_stun(data) { return data; }
    let s, ok = parse_stun(data);
    if !ok { return ""; }
    if s.kind == DATA_INDICATION {
        // From an address that has no channel yet.
        if !s.has_peer || s.content == 0 { return ""; }
        from = s.peer;
        from.relayed = true;
        return data[s.content..s.content + s.content_len];
    }
    if r.ask.waiting && s.id == r.ask.id { take_answer(r, now, data, s); return ""; }
    for &x in r.remotes {
        if x.ask.waiting && s.id == x.ask.id { take_channel(r, x, now, data, s); return ""; }
    }
    return data;
}

// Whether the server wants the request again with the realm or nonce that it
// sent. Those are the only answers that nobody signs.
fn wants_again(r: Relay&, a: Ask&, now: i64, data: const u8[:], s: const Stun&) -> bool {
    if (s.error != 401 && s.error != 438) || s.nonce == 0 || a.renewed == 3 { return false; }
    let nonce = data[s.nonce..s.nonce + s.nonce_len];
    if s.nonce_len > r.nonce.cap || (s.error == 401 && r.known && nonce == r.nonce) { return false; }
    if s.error == 401 && !r.known {
        if s.realm == 0 || s.realm_len > r.realm.cap { return false; }
        r.realm = data[s.realm..s.realm + s.realm_len];
        var secret: u8[>..] = [];
        format(secret, r.username, ":", r.realm, ":", r.password);
        r.key = crypto::md5(secret);
        crypto::wipe(secret[..]);
        r.known = true;
    }
    r.nonce = nonce;
    a.renewed += 1;
    start_ask(r, a, now);
    return true;
}

fn take_answer(r: Relay&, now: i64, data: const u8[:], s: const Stun&) {
    if s.kind == (r.kind | ERROR) {
        if wants_again(r, r.ask, now, data, s) { return; }
        if s.error == 437 && r.kind == ALLOCATE && r.taken < 6 {
            // Left over from an earlier relay on this socket. Give that up, and
            // then wait, since servers can take seconds to forget it.
            r.taken += 1;
            if r.taken == 1 { ask_server(r, now, REFRESH, true); }
            else {
                ask_server(r, now, ALLOCATE, false);
                r.ask.at = now + SECOND;
            }
            return;
        }
        if r.freeing { ask_server(r, now, ALLOCATE, false); return; }
        var why: u8[>..] = [];
        if s.error == 401 || s.error == 441 { why.append("the relay refused the name or password"); }
        else if s.error == 486 || s.error == 508 { why.append("the relay is full"); }
        else { format(why, "the relay refused with error ", s.error); }
        relay_failed(r, why);
        return;
    }
    if s.kind != (r.kind | SUCCESS) || !r.known || !stun_authentic(data, s, r.key) { return; }
    if r.freeing { ask_server(r, now, ALLOCATE, false); return; }
    if r.kind == ALLOCATE {
        if !s.has_relayed || s.lifetime == 0 { return; }
        r.address = s.relayed;
        r.mapped = s.mapped;
        r.state = RelayState.Ready;
    }
    r.ask.waiting = false;
    // Early enough to repeat the request for as long as `relay_next` does.
    let life = clamp(s.lifetime, 10, 3600) * SECOND;
    r.renew_at = now + max(life / 2, life - 60 * SECOND);
}

fn take_channel(r: Relay&, x: Remote&, now: i64, data: const u8[:], s: const Stun&) {
    r.due = min(r.due, now);
    if s.kind == (BIND_CHANNEL | ERROR) {
        if wants_again(r, x.ask, now, data, s) { return; }
        if s.error == 437 { relay_failed(r, "the relay has forgotten us"); return; }
        // The server does not talk to this address, or not now.
        x.ask.waiting = false;
        x.ask_at = now + 30 * SECOND;
    } else if s.kind == (BIND_CHANNEL | SUCCESS) && stun_authentic(data, s, r.key) {
        x.ask.waiting = false;
        x.bound_at = now;
        x.ask_at = now + RENEW;
    }
}

// --- Sending -----------------------------------------------------------------

// Wraps a datagram of a peer if it has to go through the server, and changes
// `to` accordingly. False if it cannot be sent.
fn relay_wrap(r: Relay&, now: i64, to: Address&, packet: u8[>..]&) -> bool {
    if !to.relayed { return true; }
    if r.state != RelayState.Ready { return false; }
    let guess: i64 = to.port & 63;
    var i = r.recent[guess];
    if i >= r.remotes.len || !same_address(r.remotes[i].address, to) {
        i = 0;
        while i < r.remotes.len && !same_address(r.remotes[i].address, to) { i += 1; }
        if i == r.remotes.len {
            i = place_remote(r, now);
            if i < 0 { r.problem = "no channel is free for more addresses"; return false; }
            r.problem.clear();
            r.remotes[i] = Remote { address: to, .. };
        }
        r.recent[guess] = i;
    }
    let x .= r.remotes[i];
    x.used_at = now;
    if !x.ask.waiting { r.due = min(r.due, x.ask_at); }
    let size = packet.len;
    if now - x.bound_at < 2 * RENEW {
        packet.resize(size + 4, 0);
        for n in size { packet[size + 3 - n] = packet[size - 1 - n]; }
        let channel = FIRST_CHANNEL + i;
        packet[0] = (channel >> 8) as! u8;
        packet[1] = channel as! u8;
        packet[2] = (size >> 8) as! u8;
        packet[3] = size as! u8;
    } else {
        // This only arrives if the server has let another port of the same
        // computer through before. Checks are repeated, so no harm otherwise.
        var id: u8[12] = [0; 12];
        if !random_bytes(id) { return false; }
        var out: u8[>..] = [];
        begin_stun(out, SEND_INDICATION, id);
        stun_address(out, 0x0012, to);
        stun_attribute(out, 0x0013, packet);
        finish_stun(out, "");
        packet.clear();
        packet.append(out);
    }
    to = r.server;
    return true;
}

// Finds a channel for a new address. The server only takes a used one for
// another address long after it was last renewed.
fn place_remote(r: Relay&, now: i64) -> i64 {
    if r.remotes.len < MAX_REMOTES { r.remotes.push(Remote {}); return r.remotes.len - 1; }
    for x, i in r.remotes { if now - max(x.used_at, x.bound_at) > EXPIRED { return i; } }
    return -1;
}

fn wants_channel(x: const Remote&) -> bool { return !x.ask.waiting && x.ask_at - x.used_at < RENEW; }

// Gives the next request to the server. Call it until it returns false, after
// the peers have given their packets, and at `relay_wake`.
fn relay_next(r: Relay&, now: i64, to: Address&, out: u8[>..]&) -> bool {
    out.clear();
    if r.state == RelayState.Off || r.state == RelayState.Failed { return false; }
    to = r.server;
    if !r.ask.waiting && now >= r.renew_at { ask_server(r, now, REFRESH, false); }
    if r.ask.waiting && now >= r.ask.at {
        if r.ask.tries == 7 { relay_failed(r, "the relay does not answer"); return false; }
        write_ask(r, r.ask, now, r.kind, -1, out);
        return true;
    }
    if r.state != RelayState.Ready || now < r.due { return false; }
    r.due = NEVER;
    for &x, i in r.remotes {
        if wants_channel(x) && now >= x.ask_at { x.ask.renewed = 0; start_ask(r, x.ask, now); }
        if !x.ask.waiting {
            if wants_channel(x) { r.due = min(r.due, x.ask_at); }
            continue;
        }
        if now < x.ask.at { r.due = min(r.due, x.ask.at); continue; }
        if x.ask.tries == 7 { relay_failed(r, "the relay does not answer"); return false; }
        write_ask(r, x.ask, now, BIND_CHANNEL, i, out);
        r.due = now;            // the others have not been looked at
        return true;
    }
    return false;
}

fn write_ask(r: Relay&, a: Ask&, now: i64, kind: i64, channel: i64, out: u8[>..]&) {
    a.tries += 1;
    a.at = now + min(125000 << a.tries, 8 * SECOND);
    begin_stun(out, kind, a.id);
    if kind == ALLOCATE { stun_attribute(out, 0x0019, "\x11\0\0\0"); }      // UDP
    if kind == REFRESH && r.freeing { stun_attribute(out, 0x000d, "\0\0\0\0"); }
    if kind == BIND_CHANNEL {
        let number = FIRST_CHANNEL + channel;
        var value: u8[4] = [(number >> 8) as! u8, number as! u8, 0, 0];
        stun_attribute(out, 0x000c, value);
        stun_address(out, 0x0012, r.remotes[channel].address);
    }
    if !r.known { finish_stun(out, ""); return; }
    stun_attribute(out, 0x0006, r.username);
    stun_attribute(out, 0x0014, r.realm);
    stun_attribute(out, 0x0015, r.nonce);
    finish_stun(out, r.key);
}

// When to call `relay_next` again if nothing arrives.
fn relay_wake(r: const Relay&) -> i64 {
    if r.state == RelayState.Off || r.state == RelayState.Failed { return NEVER; }
    let at = if r.ask.waiting { r.ask.at } else { r.renew_at };
    return if r.state == RelayState.Ready { min(at, r.due) } else { at };
}

// Gives up the address. True if a last datagram has to go to the server, which
// otherwise keeps the address for ten minutes.
fn close_relay(r: Relay&, now: i64, to: Address&, out: u8[>..]&) -> bool {
    out.clear();
    let open = r.state == RelayState.Ready;
    if open {
        ask_server(r, now, REFRESH, true);
        write_ask(r, r.ask, now, REFRESH, -1, out);
        to = r.server;
    }
    forget_secrets(r);
    r.state = RelayState.Off;
    return open;
}
