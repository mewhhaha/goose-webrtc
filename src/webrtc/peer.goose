// One viewer: a connection that sends live video and sound to a browser, and
// carries messages both ways.
//
// A Peer does no input or output of its own. Its owner hands it datagrams with
// `receive` and sends the ones that `next_packet` returns, from one UDP socket
// that stays open as long as the peer. Times are microseconds of any clock
// that only moves forward.
namespace webrtc;

import std;
import os;
import binary;
import crypto.support;
import crypto.wipe;
import webrtc.address;
import webrtc.certificate;
import webrtc.dtls;
import webrtc.rtcp;
import webrtc.rtp;
import webrtc.sctp;
import webrtc.sdp;
import webrtc.speed;
import webrtc.srtp;
import webrtc.stun;
import webrtc.telephone;
import webrtc.turn;

enum State { New, Connecting, Connected, Closed }

struct Settings {
    bitrate: i64 = 2500000,         // bits per second to start with
    min_bitrate: i64 = 300000,
    max_bitrate: i64 = 20000000,
    level: i64 = 40,                // of the H.264 stream: 40 is 1080p30
    opus: bool = false,             // sound comes as Opus packets, not samples
    channels: bool = false,         // let the page open data channels
    relay_only: bool = false,       // never contact the browser directly
    timeout_ms: i64 = 15000,        // silence after which the viewer is gone
}

// One way to reach the browser.
struct Path {
    address: Address = Address {},
    rank: u64 = 0,                  // the higher, the better
    id: u8[12] = [0; 12],           // of our checks, whose last byte counts them
    sent_at: i64 = 0,
    next_at: i64 = 0,
    tries: i64 = 0,
    valid: bool = false,            // the browser answered on it
    nominated: bool = false,        // the browser wants to use it
    asked_at: i64 = 0,              // when it last did
    heard_at: i64 = 0,              // when it last answered
}

struct Reply { to: Address = Address {}, data: u8[..120] = [] }
struct Sound { data: u8[..1200] = [] }

struct Peer {
    state: State = State.New,
    problem: u8[..120] = [],        // why it closed
    set: Settings = Settings {},
    identity: Identity = Identity {},
    ufrag: u8[8] = [0; 8],
    password: u8[24] = [0; 24],
    remote_ufrag: u8[..256] = [],
    remote_password: u8[..256] = [],
    local: Candidate[..8] = [],
    paths: Path[..40] = [],
    path: i64 = -1,                 // the one in use
    relayed: bool = false,          // the browser can reach us through a relay
    relay_ipv4: bool = false,       // which reaches either these or IPv6
    replies: Reply[..8] = [],
    started_at: i64 = 0,
    // Looking up our public address.
    server: Address = Address {},
    server_id: u8[12] = [0; 12],
    server_tries: i64 = 0,
    server_at: i64 = 0,
    discovering: bool = false,

    dtls: Dtls = Dtls {},
    has_video: bool = false,
    has_audio: bool = false,
    has_data: bool = false,
    data: Sctp = Sctp {},
    opus: bool = false,
    video: Track = Track {},
    again: Track = Track {},        // repeats lost video packets
    audio: Track = Track {},
    rtp: SrtpKeys = SrtpKeys {},
    rtcp: SrtpKeys = SrtpKeys {},
    browser_rtcp: SrtpKeys = SrtpKeys {},
    replays: Replay[8] = [Replay {}; 8],
    reports: i64 = 0,
    report_at: i64 = 0,

    queue: Queue = Queue {},
    lost: i64[..512] = [],          // packets to repeat
    video_at: i64 = 0,              // when the next packet may go
    spent: i64 = 0,                 // bytes sent ahead of the steady rate
    paced_at: i64 = 0,
    flowing: bool = false,          // a key picture has gone out
    sounds: Sound[..16] = [],
    telephone: Telephone = Telephone {},
    sound_clock: i64 = 0,           // samples sent
    sound_start: i64 = 0,           // the time of sample zero
    sound_rate: i64 = 8000,

    bitrate: i64 = 0,               // what the connection can take now
    speed: Speed = Speed {},
    round_trip: i64 = 100000,       // a guess until the first report
    measured: bool = false,
    want_key: bool = false,
    key_at: i64 = -1000000000,
    repeated: i64 = 0,              // packets sent again, for statistics
}

fn close_with(p: Peer&, why: const u8[:]) {
    if p.state == State.Closed { return; }
    p.state = State.Closed;
    p.problem = why[..min(why.len, 120)];
    forget_keys(p.rtp);
    forget_keys(p.rtcp);
    forget_keys(p.browser_rtcp);
    crypto::wipe_state(p.dtls.out_cipher);
    crypto::wipe_state(p.dtls.in_cipher);
    crypto::wipe(p.dtls.master);
    crypto::wipe(p.identity.secret);
}

const LETTERS: const u8[:] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn random_text(out: u8[:]) -> bool {
    if !random_bytes(out) { return false; }
    for i in out.len { out[i] = LETTERS[(out[i] & 63) as i64]; }
    return true;
}
fn random_u32() -> u32, bool {
    var b: u8[4] = [0; 4];
    let ok = random_bytes(b);
    return binary::u32le(b, 0), ok;
}

// Prepares a peer for one viewer. The identity can serve any number of them.
fn open(p: Peer&, id: const Identity&, settings: Settings) -> bool {
    assert(settings.min_bitrate > 0 && settings.min_bitrate <= settings.bitrate && settings.bitrate <= settings.max_bitrate);
    assert(id.certificate.len > 0);
    p = Peer {};
    p.set = settings;
    p.identity = id;
    p.bitrate = settings.bitrate;
    p.speed.estimate = settings.bitrate;
    p.speed.lowest = settings.min_bitrate;
    p.speed.highest = settings.max_bitrate;
    var ok = random_text(p.ufrag) && random_text(p.password) && random_bytes(p.server_id);
    let a, ok_a = random_u32();
    let b, ok_b = random_u32();
    let c, ok_c = random_u32();
    p.video.ssrc = a;
    p.again.ssrc = b;
    p.audio.ssrc = c;
    let first, ok_first = random_u32();
    let second, ok_second = random_u32();
    // Starting in the lower half leaves no doubt about the first wrap.
    p.video.first = first & 0x7fff;
    p.again.first = (first >> 16) & 0x7fff;
    p.audio.first = second & 0x7fff;
    p.video.base = second;
    p.audio.base = first;
    ok = ok && ok_a && ok_b && ok_c && ok_first && ok_second && a != b && b != c && a != c;
    if !ok { close_with(p, "no random numbers"); }
    return ok;
}

// Offers the browser an address of ours to connect to: one of this machine
// with the port of the socket.
fn add_address(p: Peer&, a: Address) { if !p.set.relay_only { add_local(p, a, HOST); } }

// Offers the browser the address at the relay, which has to be Ready.
fn add_relay(p: Peer&, r: const Relay&) {
    if r.state != RelayState.Ready || p.relayed { return; }
    p.relayed = true;
    p.relay_ipv4 = is_ipv4(r.address);
    // The server has also told what `discover` would.
    if !p.set.relay_only { add_local(p, r.mapped, REFLEXIVE); }
    add_local(p, r.address, RELAYED);
}

fn add_local(p: Peer&, a: const Address&, kind: i64) {
    if p.local.len == p.local.cap { return; }
    for c in p.local { if same_address(c.address, a) { return; } }
    p.local.push(Candidate { address: a, priority: ((kind << 24) | ((65535 - p.local.len) << 8) | 255) as u32 });
}

// Asks a STUN server which public address the socket has, so that viewers
// outside this network can connect. Exchange packets while `discovering`, and
// accept the offer afterwards.
fn discover(p: Peer&, now: i64, server: Address) {
    p.server = server;
    p.discovering = true;
    p.server_tries = 0;
    p.server_at = now;
}

// Takes a browser's offer and appends our answer to it. On failure the
// peer is closed and `problem` says why.
fn accept(p: Peer&, now: i64, offer_text: const u8[:], answer_out: u8[>..]&) -> bool {
    assert(p.state == State.New);
    var o = Offer {};
    let problem = parse_offer(offer_text, o);
    if problem.len > 0 { close_with(p, problem); return false; }
    if o.ufrag.len < 4 || o.password.len < 22 { close_with(p, "the offer has no ICE credentials"); return false; }
    if !o.has_fingerprint { close_with(p, "the offer has no SHA-256 fingerprint"); return false; }
    if !o.passive { close_with(p, "the offer does not let us start the handshake"); return false; }
    if p.set.relay_only && !p.relayed { close_with(p, "there is no relay"); return false; }
    if o.lite { close_with(p, "ICE lite offers are not supported"); return false; }
    var taken = false;
    for &m in o.media {
        if m.data && m.port > 0 && m.mid.len > 0 && !p.has_data && p.set.channels && (!taken || o.bundled) {
            if !sctp_open(p.data, m.port) { close_with(p, "no random numbers"); return false; }
            m.accepted = true;
            p.has_data = true;
            taken = true;
            continue;
        }
        if !m.receives || !m.muxed || m.mid.len == 0 || (taken && !o.bundled) { continue; }
        if m.video && m.codec != NO_CODEC && !p.has_video {
            m.accepted = true;
            p.has_video = true;
            p.video.codec = m.codec as u8;
            track_head(p.video, m.mid, m.mid_extension, m.count_extension, m.delay_extension);
            if m.resend != NO_CODEC { p.again.codec = m.resend as u8; }
        } else if m.audio && !p.has_audio {
            m.opus = p.set.opus;
            m.codec = if m.opus { m.opus_codec } else { m.pcmu_codec };
            if m.codec == NO_CODEC { continue; }
            m.accepted = true;
            p.has_audio = true;
            p.opus = m.opus;
            p.sound_rate = if m.opus { 48000 } else { 8000 };
            p.audio.codec = m.codec as u8;
            track_head(p.audio, m.mid, m.mid_extension, m.count_extension, 0);
        }
        taken = taken || m.accepted;
    }
    if !taken { close_with(p, "the offer has nothing to receive H.264 video or our sound with"); return false; }
    p.remote_ufrag = o.ufrag[..];
    p.remote_password = o.password[..];
    for c in o.candidates { try_address(p, now, c); }
    let print_of = crypto::sha256(p.identity.certificate);
    let ours = AnswerSettings {
        ufrag: p.ufrag, password: p.password, fingerprint: print_of,
        session: (p.video.ssrc as u64) & 0x7fffffff, video_ssrc: p.video.ssrc, resend_ssrc: p.again.ssrc,
        audio_ssrc: p.audio.ssrc, level: p.set.level, longest: MAX_DATA,
    };
    write_answer(answer_out, o, ours, p.local[..]);
    crypto::copy_bytes(p.dtls.fingerprint, o.fingerprint);
    p.started_at = now;
    p.state = State.Connecting;
    return true;
}

// Adds an address that the browser found after making the offer: the text
// of a candidate, as RTCIceCandidate.candidate has it.
fn add_candidate(p: Peer&, now: i64, text: const u8[:]) -> bool {
    let line, ok = after(text, "candidate:");
    if !ok || p.state == State.New || p.state == State.Closed { return false; }
    let c, fine = parse_candidate(line);
    return fine && try_address(p, now, c);
}

// Tries an address of the browser directly, through the relay, or both.
fn try_address(p: Peer&, now: i64, c: const Candidate&) -> bool {
    var added = !p.set.relay_only && add_path(p, now, c.address, c.priority) >= 0;
    if p.relayed && is_ipv4(c.address) == p.relay_ipv4 {
        var a = c.address;
        a.relayed = true;
        if add_path(p, now, a, c.priority) >= 0 { added = true; }
    }
    return added;
}

fn add_path(p: Peer&, now: i64, a: const Address&, priority: u32) -> i64 {
    for &x, i in p.paths { if same_address(x.address, a) { return i; } }
    let ours: u64 = if a.relayed { 0xffffff } else { 0x7effffff };
    var fresh = Path { address: a, rank: (min(ours, priority as u64) << 32) + max(ours, priority as u64), next_at: now + p.paths.len * 20000, .. };
    if p.paths.len == p.paths.cap || !random_bytes(fresh.id) { return -1; }
    fresh.id[11] = 0;
    p.paths.push(fresh);
    return p.paths.len - 1;
}

// Whether a datagram is for this peer, when several share a socket.
fn belongs(p: const Peer&, from: const Address&, data: const u8[:]) -> bool {
    if p.state == State.Closed || (p.set.relay_only && !from.relayed) { return false; }
    if is_stun(data) {
        let s, ok = parse_stun(data);
        if ok && s.kind == BINDING_REQUEST { return names_us(p, data, s); }
        return ok && (s.id == p.server_id || path_of(p, s) >= 0);
    }
    for x in p.paths { if x.valid && same_address(x.address, from) { return true; } }
    return false;
}

fn names_us(p: const Peer&, data: const u8[:], s: const Stun&) -> bool {
    let name = data[s.username..s.username + s.username_len];
    return name.len == 9 + p.remote_ufrag.len && name[..8] == p.ufrag && name[8] == ':' && name[9..] == p.remote_ufrag;
}

fn path_of(p: const Peer&, s: const Stun&) -> i64 {
    for x, i in p.paths { if x.id[..11] == s.id[..11] { return i; } }
    return -1;
}

// --- Receiving ---------------------------------------------------------------

fn receive(p: Peer&, now: i64, from: const Address&, data: const u8[:]) {
    if p.state == State.Closed || data.len == 0 || (p.set.relay_only && !from.relayed) { return; }
    if is_stun(data) { take_stun(p, now, from, data); return; }
    var known = false;
    for x in p.paths { if x.valid && same_address(x.address, from) { known = true; } }
    if !known || p.path < 0 { return; }
    if data[0] >= 20 && data[0] <= 63 {
        dtls_receive(p.dtls, p.identity, now, data) { content => if p.has_data { sctp_receive(p.data, now, content); } };
        if p.dtls.step == Step.Failed { close_with(p, p.dtls.problem); return; }
        if p.dtls.step == Step.Done && p.state == State.Connecting {
            let keys = srtp_pair(p.dtls);
            p.rtp = keys.rtp;
            p.rtcp = keys.rtcp;
            p.browser_rtcp = keys.browser_rtcp;
            p.state = State.Connected;
            p.want_key = true;
            p.report_at = now;
        }
    } else if data[0] >= 128 && data[0] <= 191 && p.state == State.Connected && data.len >= 8 && data[1] >= 192 && data[1] <= 223 {
        var packet: u8[>..] = [];
        packet.append(data);
        if open_rtcp(p.browser_rtcp, p.replays, packet) { take_feedback(p, now, packet); }
    }
}

fn take_stun(p: Peer&, now: i64, from: const Address&, data: const u8[:]) {
    let s, ok = parse_stun(data);
    if !ok { return; }
    if s.kind == BINDING_REQUEST {
        if p.state == State.New || !names_us(p, data, s) || !stun_authentic(data, s, p.password) { return; }
        var out: u8[>..] = [];
        if s.controlled {
            // Both sides wait for the other to choose. The browser made the
            // offer, so the choice is its own.
            begin_stun(out, BINDING_ERROR, s.id);
            stun_attribute(out, 0x0009, "\0\0\x04\x57Role Conflict");
            finish_stun(out, p.password);
            reply(p, from, out);
            return;
        }
        begin_stun(out, BINDING_SUCCESS, s.id);
        stun_address(out, 0x0020, from);
        finish_stun(out, p.password);
        reply(p, from, out);
        let i = add_path(p, now, from, s.priority);
        if i < 0 { return; }
        let x .= p.paths[i];
        x.asked_at = now;
        if s.nominated { x.nominated = true; }
        if !x.valid && x.tries > 0 && x.next_at > now + 50000 { x.next_at = now; x.tries = 1; }
        if x.tries == 0 { x.next_at = now; }
        choose_path(p, now, i);
    } else if s.kind == BINDING_SUCCESS && s.has_mapped {
        if p.discovering && s.id == p.server_id && same_address(from, p.server) {
            p.discovering = false;
            if !p.set.relay_only { add_local(p, s.mapped, REFLEXIVE); }
            return;
        }
        let i = path_of(p, s);
        if i < 0 || !same_address(p.paths[i].address, from) || !stun_authentic(data, s, p.remote_password) { return; }
        let x .= p.paths[i];
        if !p.measured && s.id == x.id { p.round_trip = now - x.sent_at; }
        x.valid = true;
        x.heard_at = now;
        x.tries = 1;
        x.next_at = now + 2500000;
        choose_path(p, now, i);
    }
}

fn reply(p: Peer&, to: const Address&, data: const u8[:]) {
    if p.replies.len == p.replies.cap || data.len > 120 { return; }
    p.replies.push(Reply { to: to, data: data });
}

// Uses the best path that the browser asked for. It may ask for several, and
// only moves away from a better one once that falls silent.
fn choose_path(p: Peer&, now: i64, i: i64) {
    let x .= p.paths[i];
    if !x.valid || !x.nominated || i == p.path { return; }
    if p.path >= 0 {
        let old .= p.paths[p.path];
        if x.rank <= old.rank && now - old.asked_at < 5000000 { return; }
    }
    p.path = i;
    if p.dtls.step == Step.Idle {
        var expected: u8[32] = p.dtls.fingerprint;
        dtls_start(p.dtls, now, expected);
        if p.dtls.step == Step.Failed { close_with(p, p.dtls.problem); }
    }
}

fn take_feedback(p: Peer&, now: i64, data: const u8[:]) {
    let f = parse_rtcp(data, p.video.ssrc, now);
    if f.key { p.want_key = true; }
    if f.round_trip >= 0 {
        p.round_trip = if p.measured { (p.round_trip * 3 + f.round_trip) / 4 } else { f.round_trip };
        p.measured = true;
    }
    if f.arrivals_from > 0 {
        let newest = take_arrivals(p.speed, now, p.round_trip, data[f.arrivals_from..f.arrivals_to]);
        // These come more often than the reports that tell the exact trip, but
        // the browser may hold them back for up to 100 ms.
        if newest >= 0 { p.round_trip = max(p.round_trip, now - newest - 100000); }
    }
    else if f.loss >= 0 && p.video.count_at == 0 {
        // Without those reports, loss is all there is to go by.
        judge_loss(p.speed, f.loss);
        if f.loss < 5 { p.speed.estimate += p.speed.estimate / 12; }
        p.speed.estimate = clamp(p.speed.estimate, p.set.min_bitrate, p.set.max_bitrate);
    }
    p.bitrate = p.speed.estimate;
    let q .= p.queue;
    // Without a stream for repeats, a lost packet costs a key picture, which the
    // browser asks for. It cannot go out again in its own stream: it would get a
    // new arrival number, and AES-GCM must never seal two packets with one nonce.
    if p.again.codec == 0 { return; }
    for m in f.missing {
        // The newest packet sent with this sequence number.
        let ahead = (p.video.first + q.sent - 1 - m) & 0xffff;
        let n = q.sent - 1 - ahead;
        if n < q.useful || q.made - n > SLOTS { continue; }
        let slot = n % SLOTS;
        // The browser asks again until it arrives. Let the first try land.
        if now - q.repeated[slot] < min(p.round_trip, 200000) || p.lost.len == p.lost.cap { continue; }
        q.repeated[slot] = now;
        p.lost.push(n);
    }
    // Repeating half a second of video only keeps the viewer waiting.
    if p.lost.len * PACKET * 8 * 2 > p.bitrate && p.lost.len > 20 { start_over(p); }
}

// --- Sending -----------------------------------------------------------------

// Whether to encode another picture now. False while the last ones are still
// on their way out, since more would only add delay.
fn ready(p: const Peer&) -> bool {
    return p.state == State.Connected && p.has_video && (p.queue.waiting + p.lost.len * PACKET) * 8 * 10 <= p.bitrate;
}

// Whether the next picture has to be a key picture. Asking clears it, so pass
// a yes on to the encoder.
fn take_key_request(p: Peer&, now: i64) -> bool {
    if !p.want_key || p.state != State.Connected || now - p.key_at < 300000 { return false; }
    p.want_key = false;
    p.key_at = now;
    return true;
}

// Sends one picture, an H.264 access unit in the Annex B format, captured at
// `time`. False if it was dropped. Then a key picture is needed.
fn send_video(p: Peer&, time: i64, picture: const u8[:]) -> bool {
    if p.state != State.Connected || !p.has_video || picture.len == 0 { return false; }
    if is_key_picture(picture) {
        // It makes up for everything before it.
        forget(p.queue);
        p.lost.clear();
        p.flowing = true;
    } else if !p.flowing { return false; }
    if queue_picture(p.queue, p.video, video_clock(p, time), picture) { return true; }
    start_over(p);
    return false;
}

fn start_over(p: Peer&) {
    forget(p.queue);
    p.lost.clear();
    p.flowing = false;
    p.want_key = true;
}

fn video_clock(p: const Peer&, time: i64) -> u32 { p.video.base + (time * 9 / 100) as! u32 }

// Sends sound captured from `time` on: samples from -1 to 1, one for each
// channel in turn. Works at any rate from 8000 to 192000.
fn send_sound(p: Peer&, time: i64, samples: const f32[:], channels: i64, rate: i64) {
    if p.state != State.Connected || !p.has_audio || p.opus { return; }
    telephone(p.telephone, samples, channels, rate) { part, left =>
        put_sound(p, time + (samples.len / channels - left) * 1000000 / rate - 20000, part, 160);
    };
}

// Sends one Opus packet that stands for `count` samples at 48 kHz. Needs the
// `opus` setting.
fn send_opus(p: Peer&, time: i64, packet: const u8[:], count: i64) {
    if p.state != State.Connected || !p.has_audio || !p.opus || packet.len > 1000 { return; }
    put_sound(p, time, packet, count);
}

fn put_sound(p: Peer&, time: i64, data: const u8[:], count: i64) {
    // The clock follows the samples, unless the source paused or drifted.
    let due = p.sound_start + p.sound_clock * 1000000 / p.sound_rate;
    if p.sound_clock == 0 || abs(time - due) > 60000 {
        let step = if p.sound_clock == 0 { 0 } else { max(time - due, 0) * p.sound_rate / 1000000 };
        p.sound_clock += step;
        p.sound_start = time - p.sound_clock * 1000000 / p.sound_rate;
    }
    if p.sounds.len < p.sounds.cap {
        let t .= p.audio;
        var s = Sound {};
        s.data = t.head[..];
        let seq = t.first + t.packets + p.sounds.len;
        s.data[2] = (seq >> 8) as! u8;
        s.data[3] = seq as! u8;
        crypto::put_u32be(s.data, 4, t.base + p.sound_clock as! u32);
        s.data.append(data);
        p.sounds.push(s);
    }
    p.sound_clock += count;
}

// Gives the next message that the page sent on a data channel. The page opens
// the channels, and `channel_name` tells them apart.
fn read_message(p: Peer&, m: Message&) -> bool { return p.has_data && p.state == State.Connected && next_message(p.data, m); }

// The name that the page gave a channel, or an empty text if it is not open.
fn channel_name(p: const Peer&, channel: i64) -> const u8[:] {
    let i = find_channel(p.data, channel);
    return if i < 0 { "" } else { p.data.channels[i].name[..] };
}

// Sends the page a message of up to 16 KB. False if the channel is not open or
// too much is waiting already.
fn send_message(p: Peer&, channel: i64, text: bool, data: const u8[:]) -> bool {
    if !p.has_data || p.state != State.Connected { return false; }
    if data.len == 0 { return queue_message(p.data, channel, if text { NO_TEXT } else { NO_BINARY }, "\0"); }
    return queue_message(p.data, channel, if text { TEXT } else { BINARY }, data);
}

fn sound_time(p: const Peer&, now: i64) -> u32 {
    return p.audio.base + ((now - p.sound_start) * p.sound_rate / 1000000) as! u32;
}

fn check_path(p: Peer&, now: i64, i: i64, out: u8[>..]&) {
    let x .= p.paths[i];
    x.tries += 1;
    x.sent_at = now;
    // A check that waits for its answer is repeated. An idle path just needs
    // to be kept open.
    x.next_at = now + (if x.valid { 500000 } else { min(50000 << min(x.tries, 5), 1000000) });
    x.id[11] += 1;
    begin_stun(out, BINDING_REQUEST, x.id);
    var name: u8[>..] = [];
    name.append(p.remote_ufrag);
    name.push(':');
    name.append(p.ufrag);
    stun_attribute(out, 0x0006, name);
    // What this address would be worth if the browser did not know it yet.
    stun_attribute(out, 0x0024, if x.address.relayed { "\0\xff\xff\xff" } else { "\x6e\xff\xff\xff" });
    stun_attribute(out, 0x8029, p.server_id[..8]);
    finish_stun(out, p.remote_password);
}

// Gives the next datagram to send and where to. Call it until it returns
// false, after each `receive`, after sending anything and at `next_wake`.
fn next_packet(p: Peer&, now: i64, to: Address&, out: u8[>..]&) -> bool {
    out.clear();
    if p.replies.len > 0 {
        to = p.replies[0].to;
        out.append(p.replies[0].data);
        remove_at(p.replies, 0);
        return true;
    }
    if p.discovering && now >= p.server_at {
        if p.server_tries == 5 { p.discovering = false; }
        else {
            p.server_tries += 1;
            p.server_at = now + (200000 << p.server_tries);
            begin_stun(out, BINDING_REQUEST, p.server_id);
            finish_stun(out, "");
            to = p.server;
            return true;
        }
    }
    if p.state == State.New || p.state == State.Closed { return false; }
    if p.state == State.Connecting && now - p.started_at > 30000000 {
        close_with(p, if p.path < 0 { "no connection to the browser was possible" } else { "the DTLS handshake took too long" });
        return false;
    }
    for i in p.paths.len {
        let x .= p.paths[i];
        if now < x.next_at { continue; }
        // Give up on a path that never answered until the browser tries it.
        if !x.valid && x.tries > 12 { continue; }
        // A path that fell silent is of no use, unless it is the one in use.
        if x.valid && i != p.path && now - x.heard_at > 10000000 { x.valid = false; x.tries = 13; continue; }
        check_path(p, now, i, out);
        to = x.address;
        return true;
    }
    if p.path < 0 { return false; }
    let current .= p.paths[p.path];
    if now - current.heard_at > p.set.timeout_ms * 1000 {
        close_with(p, "the browser is gone");
        return false;
    }
    to = current.address;
    if dtls_next(p.dtls, now, out) { return true; }
    if p.dtls.step == Step.Failed { close_with(p, p.dtls.problem); return false; }
    if p.state != State.Connected { return false; }

    if p.sounds.len > 0 {
        out.append(p.sounds[0].data);
        remove_at(p.sounds, 0);
        number_packet(p, p.audio, now, out);
        let index = p.audio.first + p.audio.packets;
        p.audio.packets += 1;
        p.audio.octets += out.len - p.audio.head.len;
        protect_rtp(p.rtp, out, p.audio.head.len, index);
        return true;
    }
    if p.has_data {
        var packet: u8[>..] = [];
        if sctp_next(p.data, now, packet) { dtls_send(p.dtls, packet, out); return true; }
    }
    if now >= p.report_at {
        p.report_at = now + 1000000;
        if p.video.packets + p.audio.packets > 0 {
            write_reports(p, now, out);
            seal_report(p, out);
            return true;
        }
    }
    let q .= p.queue;
    // Spread everything out a little faster than the connection's rate, so that
    // a large picture does not overrun a buffer on the way.
    if now < p.video_at { return false; }
    while p.lost.len > 0 {
        let n = p.lost[0];
        remove_at(p.lost, 0);
        if q.made - n > SLOTS { continue; }
        p.repeated += 1;
        repeat_packet(q, p.video, p.again, n, out);
        number_packet(p, p.video, now, out);
        let index = p.again.first + p.again.packets;
        p.again.packets += 1;
        protect_rtp(p.rtp, out, p.video.head.len, index);
        q.repeated[n % SLOTS] = now;
        pace(p, now, out.len);
        return true;
    }
    if q.sent < q.made {
        let n = q.sent;
        q.sent += 1;
        q.waiting -= q.sizes[n % SLOTS];
        video_packet(p, now, n, out);
        p.video.packets += 1;
        p.video.octets += out.len - p.video.head.len;
        pace(p, now, out.len);
        return true;
    }
    return false;
}

// A picture that is larger than most goes out quickly at first, which also
// shows what the connection can do. What takes longer goes at its real rate.
fn pace(p: Peer&, now: i64, size: i64) {
    let rate = if p.speed.count > 0 { steady_rate(p.speed) } else { p.bitrate };
    p.spent = max(p.spent - max(now - p.paced_at, 0) * rate / 8000000, 0) + size;
    p.paced_at = now;
    let quick = p.spent * 8 < p.bitrate / 12 && p.speed.waiting < LONG;
    p.video_at = max(p.video_at, now - 5000) + size * 8 * 1000000 / (if quick { p.bitrate * 5 / 2 } else { rate });
}

// Numbers a packet across all streams, for the reports about arrivals.
fn number_packet(p: Peer&, t: const Track&, now: i64, out: u8[>..]&) {
    if t.count_at == 0 { return; }
    let n = note_sent(p.speed, now, out.len + 28 + 10);
    out[t.count_at] = (n >> 8) as! u8;
    out[t.count_at + 1] = n as! u8;
}

// Only once for each `n`, since that is what makes the nonce.
fn video_packet(p: Peer&, now: i64, n: i64, out: u8[>..]&) {
    out.append(queued(p.queue, n));
    number_packet(p, p.video, now, out);
    protect_rtp(p.rtp, out, p.video.head.len, p.video.first + n);
}

fn write_reports(p: Peer&, now: i64, out: u8[>..]&) {
    var names: u32[..3] = [];
    if p.video.packets > 0 {
        write_sender_report(out, p.video.ssrc, now, video_clock(p, now), p.video.packets, p.video.octets);
        names.push(p.video.ssrc);
    }
    if p.audio.packets > 0 {
        write_sender_report(out, p.audio.ssrc, now, sound_time(p, now), p.audio.packets, p.audio.octets);
        names.push(p.audio.ssrc);
    }
    write_names(out, names);
}

fn seal_report(p: Peer&, out: u8[>..]&) {
    protect_rtcp(p.rtcp, out, p.reports);
    p.reports += 1;
}

// When to call `next_packet` again if nothing arrives and nothing is sent.
fn next_wake(p: const Peer&) -> i64 {
    const never: i64 = 0x7fffffffffffffff;
    if p.replies.len > 0 { return 0; }
    var at = never;
    if p.discovering { at = p.server_at; }
    if p.state == State.New || p.state == State.Closed { return at; }
    if p.state == State.Connecting { at = min(at, p.started_at + 30000001); }
    for x in p.paths { if x.valid || x.tries <= 12 { at = min(at, x.next_at); } }
    if p.path < 0 { return at; }
    at = min(at, p.paths[p.path].heard_at + p.set.timeout_ms * 1000 + 1);
    if p.dtls.due { at = min(at, p.dtls.send_at); }
    if p.state != State.Connected { return at; }
    if p.sounds.len > 0 { return 0; }
    at = min(at, p.report_at);
    if p.has_data { at = min(at, sctp_wake(p.data)); }
    if p.queue.sent < p.queue.made || p.lost.len > 0 { at = min(at, p.video_at); }
    return at;
}

// Ends the connection. The datagrams that it hands to `F`, each with its
// address, tell the browser, which otherwise waits before it gives up.
fn close<F>(p: Peer&) {
    if p.state == State.Connected {
        var to = p.paths[p.path].address;
        var out: u8[>..] = [];
        write_reports(p, p.report_at, out);
        var names: u32[..3] = [p.video.ssrc, p.audio.ssrc];
        write_goodbye(out, names);
        seal_report(p, out);
        F(to, out);
        out.clear();
        dtls_goodbye(p.dtls, out);
        to = p.paths[p.path].address;
        F(to, out);
    }
    close_with(p, "closed");
}
