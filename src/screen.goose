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

fn fail(what: const u8[:], why: const u8[:]) {
    var text: u8[>..] = [];
    format(text, "screen: ", what, if why.len > 0 { ": " } else { "" }, why, "\n");
    write_stderr(text);
    exit(1);
}

fn no_sound(c: pipewire::Connection&) {
    var text: u8[>..] = [];
    format(text, "screen: no sound: ", c.error, "\n");
    write_stderr(text);
    pipewire::close(c);
}

// Sends what the speaker has played. Sound that nobody takes within 20 ms is
// lost, so this runs often, also while a picture is encoded.
fn hear(c: pipewire::Connection&, s: pipewire::Stream&, r: Room&) {
    if c.fd < 0 { return; }
    var samples: f32[>..] = [];
    let got = pipewire::next_audio(c, s, samples, 0);
    if got == pipewire::Wait.Failed { no_sound(c); return; }
    if samples.len == 0 { return; }
    let start = clock_ns() / 1000 - samples.len / s.channels * 1000000 / s.rate;
    play_sound(r, start, samples, s.channels, s.rate);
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

    // The sound comes over a connection of its own.
    var ear = pipewire::Connection {};
    var heard = pipewire::Stream {};
    if !pipewire::connect(ear, "", "goose-screen")
        || !pipewire::capture_audio(ear, heard, pipewire::AudioRequest { name: "goose-screen-sound", playback: true, .. }) {
        no_sound(ear);
    }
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
            h264::encode_with(encoder, pixels, set.width * 4, now, picture) {
                hear(ear, heard, r);
                let _ = send_all(r, clock_ns() / 1000);
            };
            show_picture(r, now, picture);
            changed = false;
            picture_at = max(picture_at + 1000000 / FPS, now);
        }
        hear(ear, heard, r);
        now = clock_ns() / 1000;
        var wake = send_all(r, now);
        if due { wake = min(wake, max(picture_at, now + 1000)); }
        wait_room(r, [c.fd, s.wake_fd, ear.fd, heard.wake_fd], wake - now);
        let got = pipewire::next_frame(c, s, frame, 0);
        if got == pipewire::Wait.Failed { fail("the capture has ended", c.error); }
        fresh = got == pipewire::Wait.Ready;
    }
}
