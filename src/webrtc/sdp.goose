// Session descriptions (RFC 8866 and RFC 8829): reads a browser's offer and
// writes the answer.
namespace webrtc;

import std;
import webrtc.address;

const NO_CODEC: i64 = -1;

struct Media {
    video: bool = false,
    audio: bool = false,
    data: bool = false,         // a connection for data channels
    port: i64 = 0,              // that they use
    accepted: bool = false,
    mid: u8[..32] = [],
    head: u8[..80] = [],        // the offer's kind and protocol, to refuse it with
    codec: i64 = NO_CODEC,      // payload type
    rank: i64 = 0,              // how well the codec chosen so far fits
    resend: i64 = NO_CODEC,     // payload type for repeated packets
    opus: bool = false,         // or else PCMU
    opus_codec: i64 = NO_CODEC,
    pcmu_codec: i64 = NO_CODEC,
    profile: u8[..6] = [],
    nack: bool = false,
    pli: bool = false,
    fir: bool = false,
    arrivals: bool = false,     // reports when each packet came
    receives: bool = true,
    muxed: bool = false,
    // Header extensions by number, or 0.
    mid_extension: i64 = 0,
    count_extension: i64 = 0,
    delay_extension: i64 = 0,
}

const MAX_MEDIA: i64 = 8;
const MAX_CANDIDATES: i64 = 16;

// How ICE ranks the kinds of our addresses.
const HOST: i64 = 126;
const REFLEXIVE: i64 = 100;
const RELAYED: i64 = 0;

struct Candidate { address: Address = Address {}, priority: u32 = 0 }

struct Offer {
    media: Media[..8] = [],
    ufrag: u8[..256] = [],
    password: u8[..256] = [],
    fingerprint: u8[32] = [0; 32],
    has_fingerprint: bool = false,
    passive: bool = false,      // the browser can wait for our handshake
    lite: bool = false,
    bundled: bool = false,
    candidates: Candidate[..16] = [],
}

// The text after `name` if the line starts with it.
fn after(line: const u8[:], name: const u8[:]) -> const u8[:], bool {
    if !starts_with(line, name) { return "", false; }
    return line[name.len..], true;
}

// Splits a line at its spaces.
struct Words { text: const u8[:], at: i64 = 0 }
fn words_of(text: const u8[:]) -> Words { return Words { text: text, .. }; }
fn rest(w: const Words&) -> const u8[:] { return w.text[w.at..]; }
fn word(w: Words&) -> const u8[:] {
    let from = w.at;
    var i = from;
    while i < w.text.len && w.text[i] != ' ' { i += 1; }
    w.at = min(i + 1, w.text.len);
    return w.text[from..i];
}

fn number(text: const u8[:], limit: i64) -> i64 {
    if text.len == 0 || text.len > 10 { return -1; }
    var n: i64 = 0;
    for c in text {
        if !ascii::is_digit(c) { return -1; }
        n = n * 10 + (c - '0');
    }
    return if n > limit { -1 } else { n };
}

// Reads the candidates that can be used: UDP with a numeric address.
fn parse_candidate(text: const u8[:]) -> Candidate, bool {
    var c = Candidate {};
    var w = words_of(text);
    let foundation = word(w);
    let component = number(word(w), 256);
    let transport = word(w);
    let priority = number(word(w), 0xffffffff);
    let ip = word(w);
    let port = number(word(w), 65535);
    if component != 1 || (transport != "udp" && transport != "UDP") || priority < 0 || port < 1 { return c, false; }
    let address, ok = parse_address(ip, port as u16);
    c.address = address;
    c.priority = priority as u32;
    return c, ok;
}

fn read_fingerprint(text: const u8[:], out: u8[32]&) -> bool {
    var w = words_of(text);
    let kind = word(w);
    let digits = rest(w);
    if (kind != "sha-256" && kind != "SHA-256") || digits.len != 95 { return false; }
    for i in 32 {
        let high = ascii::hex_value(digits[3 * i]);
        let low = ascii::hex_value(digits[3 * i + 1]);
        if high < 0 || low < 0 || (i < 31 && digits[3 * i + 2] != ':') { return false; }
        out[i] = (high * 16 + low) as! u8;
    }
    return true;
}

// The value of one parameter in "a=1;b=2".
fn parameter(text: const u8[:], name: const u8[:]) -> const u8[:] {
    var at: i64 = 0;
    while at < text.len {
        var end = at;
        while end < text.len && text[end] != ';' { end += 1; }
        let part = trim(text[at..end]);
        if part.len > name.len && part[name.len] == '=' && starts_with(part, name) { return part[name.len + 1..]; }
        at = end + 1;
    }
    return "";
}

// How well an H.264 profile suits a Constrained Baseline stream. Every one of
// these decoders can play it, but the exact profile is the safest name.
fn profile_rank(profile: const u8[:]) -> i64 {
    if profile.len != 6 { return 0; }
    let a = ascii::hex_value(profile[0]) * 16 + ascii::hex_value(profile[1]);
    let limits = ascii::hex_value(profile[2]);
    if a == 0x42 { return if limits >= 0 && (limits & 4) != 0 { 5 } else { 4 }; }
    if a == 0x4d { return 3; }
    if a == 0x64 { return 2; }
    return 0;
}

fn each_line<F>(text: const u8[:]) {
    var at: i64 = 0;
    while at < text.len {
        var end = at;
        while end < text.len && text[end] != '\n' { end += 1; }
        var line = text[at..end];
        if line.len > 0 && line[line.len - 1] == '\r' { line .= line[..line.len - 1]; }
        F(line);
        at = end + 1;
    }
}

fn copy_text<B>(to: B&, from: const u8[:]) -> bool {
    if from.len > to.cap { return false; }
    to = from;
    return true;
}

// Reads an offer. Returns an empty text or what is wrong with it. Whether we
// can work with it is up to the caller.
fn parse_offer(text: const u8[:], o: Offer&) -> const u8[:] {
    if !starts_with(text, "v=0") { return "the offer is not a session description"; }
    var current: i64 = -1;
    var problem: const u8[:] = "";
    each_line(text) { line =>
        let head, is_media = after(line, "m=");
        if is_media {
            if o.media.len == o.media.cap { problem .= "the offer has too many media sections"; return problem from parse_offer; }
            var w = words_of(head);
            let kind = word(w);
            word(w);
            let protocol = word(w);
            var m = Media {};
            m.video = kind == "video" && protocol == "UDP/TLS/RTP/SAVPF";
            m.audio = kind == "audio" && protocol == "UDP/TLS/RTP/SAVPF";
            m.data = kind == "application" && protocol == "UDP/DTLS/SCTP" && rest(w) == "webrtc-datachannel";
            // Enough to refuse the section with, in the offer's own words.
            var refusal: u8[>..] = [];
            format(refusal, kind, " 0 ", protocol, " ", word(w));
            if !copy_text(m.head, refusal) { return "a media line is too long" from parse_offer; }
            o.media.push(m);
            current += 1;
        } else if starts_with(line, "a=") {
            read_attribute(line[2..], o, current);
        }
    };
    // RTX names its codec by number, which can come before or after it.
    current = -1;
    each_line(text) { line =>
        if starts_with(line, "m=") { current += 1; }
        let format_line, is_format = after(line, "a=fmtp:");
        if is_format && current >= 0 {
            var w = words_of(format_line);
            let kind = number(word(w), 127);
            let m .= o.media[current];
            if kind >= 0 && m.video && m.codec != NO_CODEC && number(parameter(rest(w), "apt"), 127) == m.codec {
                m.resend = kind;
            }
        }
        let feedback, is_feedback = after(line, "a=rtcp-fb:");
        if is_feedback && current >= 0 {
            var w = words_of(feedback);
            let kind = word(w);
            let what = rest(w);
            let m .= o.media[current];
            if kind == "*" || (m.codec != NO_CODEC && number(kind, 127) == m.codec) {
                if what == "nack" { m.nack = true; }
                if what == "nack pli" { m.pli = true; }
                if what == "ccm fir" { m.fir = true; }
                if what == "transport-cc" { m.arrivals = true; }
            }
        }
    };
    return problem;
}

fn read_attribute(line: const u8[:], o: Offer&, current: i64) {
    // Bundled sections all repeat the same values, so the first one counts.
    let ufrag, is_ufrag = after(line, "ice-ufrag:");
    if is_ufrag && o.ufrag.len == 0 { copy_text(o.ufrag, ufrag); return; }
    let password, is_password = after(line, "ice-pwd:");
    if is_password && o.password.len == 0 { copy_text(o.password, password); return; }
    let print_text, is_print = after(line, "fingerprint:");
    if is_print {
        if !o.has_fingerprint { o.has_fingerprint = read_fingerprint(print_text, o.fingerprint); }
        return;
    }
    let setup, is_setup = after(line, "setup:");
    if is_setup {
        if setup == "actpass" || setup == "passive" { o.passive = true; }
        return;
    }
    if line == "ice-lite" { o.lite = true; return; }
    if starts_with(line, "group:BUNDLE ") { o.bundled = true; return; }
    let candidate, is_candidate = after(line, "candidate:");
    if is_candidate {
        let c, ok = parse_candidate(candidate);
        if ok && o.candidates.len < o.candidates.cap {
            for known in o.candidates { if same_address(known.address, c.address) { return; } }
            o.candidates.push(c);
        }
        return;
    }
    if current < 0 { return; }
    let m .= o.media[current];
    let mid, is_mid = after(line, "mid:");
    if is_mid { copy_text(m.mid, mid); return; }
    let port, is_port = after(line, "sctp-port:");
    if is_port { m.port = max(number(port, 65535), 0); return; }
    if line == "rtcp-mux" { m.muxed = true; return; }
    if line == "sendonly" || line == "inactive" { m.receives = false; return; }
    let extension, is_extension = after(line, "extmap:");
    if is_extension {
        var w = words_of(extension);
        var name = word(w);
        for c, i in name { if c == '/' { name .= name[..i]; break; } }
        let id = number(name, 14);
        if id < 1 { return; }
        let uri = word(w);
        if uri == "urn:ietf:params:rtp-hdrext:sdes:mid" { m.mid_extension = id; }
        if uri == "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01" { m.count_extension = id; }
        if uri == "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay" { m.delay_extension = id; }
        return;
    }
    let map, is_map = after(line, "rtpmap:");
    if is_map && m.audio {
        var w = words_of(map);
        let kind = number(word(w), 127);
        if kind < 0 { return; }
        let what = rest(w);
        if what == "PCMU/8000" { m.pcmu_codec = kind; }
        if what == "opus/48000/2" || what == "OPUS/48000/2" { m.opus_codec = kind; }
        return;
    }
    let format_line, is_format = after(line, "fmtp:");
    if is_format && m.video {
        // Only H.264 has these two parameters.
        var w = words_of(format_line);
        let kind = number(word(w), 127);
        let profile = parameter(rest(w), "profile-level-id");
        let rank = profile_rank(profile);
        if kind >= 0 && parameter(rest(w), "packetization-mode") == "1" && rank > m.rank {
            m.rank = rank;
            m.codec = kind;
            m.profile = profile;
        }
    }
}

const HEX: const u8[:] = "0123456789ABCDEF";

struct AnswerSettings {
    ufrag: const u8[:],
    password: const u8[:],
    fingerprint: const u8[:],
    session: u64,
    video_ssrc: u32,
    resend_ssrc: u32,
    audio_ssrc: u32,
    level: i64,                 // of the H.264 stream, 40 for level 4.0
    longest: i64,               // message on a data channel
}

// Writes the answer. Sections that were not accepted are refused, and all the
// others share one connection.
fn write_answer(out: u8[>..]&, o: const Offer&, s: const AnswerSettings&, candidates: const Candidate[:]) {
    format(out, "v=0\r\no=- ", s.session, " 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE");
    for m in o.media { if m.accepted { format(out, " ", m.mid); } }
    out.append("\r\na=msid-semantic: WMS live\r\n");
    var first = true;
    for m in o.media {
        if !m.accepted {
            format(out, "m=", m.head, "\r\nc=IN IP4 0.0.0.0\r\na=inactive\r\n");
            if m.mid.len > 0 { format(out, "a=mid:", m.mid, "\r\n"); }
            continue;
        }
        if m.data { out.append("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n"); }
        else {
            let kind: const u8[:] = if m.video { "video" } else { "audio" };
            format(out, "m=", kind, " 9 UDP/TLS/RTP/SAVPF ", m.codec);
            if m.resend != NO_CODEC { format(out, " ", m.resend); }
            out.append("\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n");
        }
        format(out, "a=ice-ufrag:", s.ufrag, "\r\na=ice-pwd:", s.password, "\r\na=fingerprint:sha-256 ");
        for b, i in s.fingerprint {
            if i > 0 { out.push(':'); }
            out.push(HEX[(b >> 4) as i64]);
            out.push(HEX[(b & 15) as i64]);
        }
        format(out, "\r\na=setup:active\r\na=mid:", m.mid, "\r\n");
        if m.data { format(out, "a=sctp-port:5000\r\na=max-message-size:", s.longest, "\r\n"); }
        else { out.append("a=sendonly\r\na=rtcp-mux\r\n"); }
        if m.mid_extension > 0 { format(out, "a=extmap:", m.mid_extension, " urn:ietf:params:rtp-hdrext:sdes:mid\r\n"); }
        if m.count_extension > 0 {
            format(out, "a=extmap:", m.count_extension, " http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n");
        }
        if m.delay_extension > 0 {
            format(out, "a=extmap:", m.delay_extension, " http://www.webrtc.org/experiments/rtp-hdrext/playout-delay\r\n");
        }
        if m.video {
            format(out, "a=rtpmap:", m.codec, " H264/90000\r\n");
            // The offer's profile with the level that the stream really has.
            format(out, "a=fmtp:", m.codec, " level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=", m.profile[..4]);
            format_int(out, s.level, 16, 2, '0');
            out.append("\r\n");
            if m.nack && m.resend != NO_CODEC { format(out, "a=rtcp-fb:", m.codec, " nack\r\n"); }
            if m.pli { format(out, "a=rtcp-fb:", m.codec, " nack pli\r\n"); }
            if m.fir { format(out, "a=rtcp-fb:", m.codec, " ccm fir\r\n"); }
            if m.arrivals { format(out, "a=rtcp-fb:", m.codec, " transport-cc\r\n"); }
            if m.resend != NO_CODEC {
                format(out, "a=rtpmap:", m.resend, " rtx/90000\r\na=fmtp:", m.resend, " apt=", m.codec, "\r\n");
                format(out, "a=ssrc-group:FID ", s.video_ssrc, " ", s.resend_ssrc, "\r\n");
            }
            format(out, "a=ssrc:", s.video_ssrc, " cname:goose\r\na=ssrc:", s.video_ssrc, " msid:live video\r\n");
            if m.resend != NO_CODEC {
                format(out, "a=ssrc:", s.resend_ssrc, " cname:goose\r\na=ssrc:", s.resend_ssrc, " msid:live video\r\n");
            }
        } else if m.audio {
            if m.opus { format(out, "a=rtpmap:", m.codec, " opus/48000/2\r\na=fmtp:", m.codec, " minptime=10;stereo=1\r\n"); }
            else { format(out, "a=rtpmap:", m.codec, " PCMU/8000\r\n"); }
            if m.count_extension > 0 { format(out, "a=rtcp-fb:", m.codec, " transport-cc\r\n"); }
            format(out, "a=ssrc:", s.audio_ssrc, " cname:goose\r\na=ssrc:", s.audio_ssrc, " msid:live audio\r\n");
        }
        if first {
            for c, i in candidates {
                format(out, "a=candidate:", i + 1, " 1 udp ", c.priority, " ");
                write_ip(out, c.address);
                format(out, " ", c.address.port, " typ ");
                if (c.priority >> 24) == HOST { out.append("host\r\n"); }
                else { format(out, if (c.priority >> 24) == RELAYED { "relay" } else { "srflx" }, " raddr 0.0.0.0 rport 0\r\n"); }
            }
            out.append("a=end-of-candidates\r\n");
            first = false;
        }
    }
}
