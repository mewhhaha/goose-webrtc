// How long it takes to pack, encrypt and hand over video, without a network.
import std;
import os;
import webrtc.peer;

fn main() {
    for profile in [webrtc::PROFILE_CM, webrtc::PROFILE_GCM] {
        var identity = webrtc::Identity {};
        assert(webrtc::make_identity(identity));
        var p = webrtc::Peer {};
        assert(webrtc::open(p, identity, webrtc::Settings { bitrate: 1000000000, max_bitrate: 1000000000, .. }));
        // Pretend that the handshake is over.
        let key: u8[16] = [7; 16];
        let salt: u8[14] = [9; 14];
        p.rtp = webrtc::srtp_keyed(profile, key, salt[..webrtc::srtp_salt_size(profile)], false);
        p.rtcp = webrtc::srtp_keyed(profile, key, salt[..webrtc::srtp_salt_size(profile)], true);
        p.state = webrtc::State.Connected;
        p.has_video = true;
        webrtc::track_head(p.video, "0", 1, 2, 3);
        p.paths.push(webrtc::Path { valid: true, nominated: true, heard_at: 1 << 60, next_at: 1 << 60, .. });
        p.path = 0;
        var picture: u8[>..] = [];
        picture.append("\0\0\0\x01\x65");
        for i in 100000 { picture.push((i * 7 % 251 + 2) as! u8); }
        var best: i64 = 1 << 60;
        var packets: i64 = 0;
        var to = webrtc::Address {};
        var out: u8[>..] = [];
        for round in 60 {
            let before = clock_ns();
            packets = 0;
            assert(webrtc::send_video(p, round * 1000000, picture));
            for i in 1000 {
                if webrtc::next_packet(p, round * 1000000 + i * 1000, to, out) { packets += 1; }
            }
            best = min(best, clock_ns() - before);
        }
        print(if profile == webrtc::PROFILE_CM { "AES-CM with HMAC-SHA1: " } else { "AES-GCM: " },
            best / 1000, " us for a picture of 100 KB in ", packets, " packets, ", best / packets, " ns each");
    }
}
