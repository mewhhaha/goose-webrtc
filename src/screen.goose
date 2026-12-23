// Shows this computer's screen, with the sound it plays, in a browser:
//
//   screen [port]           asks which screen or window to share
//   screen port SOURCE      captures a PipeWire node by name or serial
//   --listen ADDRESS        opens the page to other computers, at this address
//   --input                 prints what viewers do with mouse and keyboard, one
//                           line each, for a program that carries it out
//
// room.goose has the web server and the sockets.
import std;
import os;
import h264.encoder;
import pipewire.connection;
import pipewire.dbus;
import pipewire.portal;
import pipewire.stream;
import room;

const FPS: i64 = 30;

// A piece of what the speaker plays.
struct Sound { time: i64, channels: i64, rate: i64, samples: f32[..960] }

fn fail(what: const u8[:], why: const u8[:]) {
    var text: u8[>..] = [];
    format(text, "screen: ", what, if why.len > 0 { ": " } else { "" }, why, "\n");
    write_stderr(text);
    exit(1);
}

// Has a thread of its own, because sound that nobody takes within 20 ms is
// lost, and a large picture takes longer than that to encode.
thread_fn listen() {
    var c = pipewire::Connection {};
    var s = pipewire::Stream {};
    var samples: f32[>..] = [];
    if pipewire::connect(c, "", "goose-screen")
        && pipewire::capture_audio(c, s, pipewire::AudioRequest { name: "goose-screen-sound", playback: true, .. }) {
        loop {
            samples.clear();
            let got = pipewire::next_audio(c, s, samples, 1000);
            if got == pipewire::Wait.Failed { break; }
            if got == pipewire::Wait.Timeout { continue; }
            let start = clock_ns() / 1000 - samples.len / s.channels * 1000000 / s.rate;
            var at: i64 = 0;
            while at < samples.len {
                let count = min(960, samples.len - at);
                var piece = Sound { time: start + at / s.channels * 1000000 / s.rate, channels: s.channels, rate: s.rate, samples: [] };
                piece.samples.append(samples[at..at + count]);
                qput(piece);
                at += count;
            }
        }
    }
    var text: u8[>..] = [];
    format(text, "screen: no sound: ", c.error, "\n");
    write_stderr(text);
}

fn main() {
    var a = Arguments {};
    let fine = read_arguments(a);
    let port = number_word(a, 0, 8080, 65535);
    if !fine || a.words.len > 2 || port == 0 {
        write_stderr("usage: screen [--listen ADDRESS] [--input] [port] [source]\n");
        exit(2);
    }

    var bus = pipewire::Bus {};             // stays open while sharing
    var portal = pipewire::Portal {};
    var c = pipewire::Connection {};
    var s = pipewire::Stream {};
    var target: u8[>..] = [];
    if a.words.len == 2 {
        target.append(a.words[1].text);
        if !pipewire::connect(c, "", "goose-screen") { fail("cannot reach PipeWire", c.error); }
    } else {
        let answer = pipewire::share_screen(bus, portal, pipewire::ShareRequest {}, 120000);
        if answer == pipewire::Answer.Declined { fail("sharing was declined", ""); }
        if answer != pipewire::Answer.Shared { fail("cannot ask for a screen", bus.error); }
        if !pipewire::share_connect(bus, portal, c, "goose-screen") { fail("cannot reach the shared screen", c.error); }
        format(target, portal.shared[0].serial);
    }
    if !pipewire::capture_video(c, s, pipewire::VideoRequest { target: target, name: "goose-screen", max_rate: FPS }) {
        fail("cannot capture", c.error);
    }
    var frame = pipewire::Frame {};
    if pipewire::next_frame(c, s, frame, 10000) != pipewire::Wait.Ready { fail("no picture arrived", c.error); }

    let _ = thread_spawn(listen);
    var r = Room { channels: a.input, .. };
    open_room(r, port, a.listen, true);
    var encoder = h264::Encoder {};
    var set = h264::Settings { width: 0, height: 0, fps: FPS, .. };
    var pixels: u8[>..] = [];
    var picture: u8[>..] = [];
    var picture_at: i64 = 0;
    var fresh = true;
    var changed = false;
    loop {
        // A still screen sends nothing. So always keep the last picture for
        // viewers that come later.
        if fresh && pipewire::copy_frame(s, frame, frame.crop, pixels) {
            let order = if frame.format == pipewire::BGRX || frame.format == pipewire::BGRA { h264::Order.Bgr } else { h264::Order.Rgb };
            if frame.crop.width != set.width || frame.crop.height != set.height || order != set.order {
                set.width = frame.crop.width;
                set.height = frame.crop.height;
                set.order = order;
                h264::start(encoder, set);
            }
            changed = true;
        }
        var now = clock_ns() / 1000;
        receive_all(r, now, encoder.level);
        var typed = false;
        each_message(r) { text =>
            // One line each, whatever a viewer puts into it.
            var clean = true;
            for c in text { if c < 32 || c == 127 { clean = false; } }
            if clean { print(text); typed = true; }
        };
        if typed { flush_stdout(); }
        // One encoder serves everyone, at the pace of the slowest connection.
        let seen = audience(r, now);
        if seen.want_key { h264::request_key(encoder); }
        // A still picture goes on getting sharper for a while.
        let due = seen.watching && set.width > 0 && (changed || encoder.want_key || encoder.stale > 0);
        if due && seen.ready && now >= picture_at {
            h264::set_bitrate(encoder, seen.bitrate);
            picture.clear();
            h264::encode(encoder, pixels, set.width * 4, now, picture);
            show_picture(r, now, picture);
            changed = false;
            picture_at = max(picture_at + 1000000 / FPS, now);
        }
        loop {
            let piece, some = qpoll<Sound>();
            if !some { break; }
            play_sound(r, piece.time, piece.samples, piece.channels, piece.rate);
        }
        now = clock_ns() / 1000;
        var wake = send_all(r, now);
        if seen.watching { wake = min(wake, now + 10000); }      // for the sound
        if due { wake = min(wake, max(picture_at, now + 1000)); }
        wait_room(r, [c.fd, s.wake_fd], wake - now);
        let got = pipewire::next_frame(c, s, frame, 0);
        if got == pipewire::Wait.Failed { fail("the capture has ended", c.error); }
        fresh = got == pipewire::Wait.Ready;
    }
}
