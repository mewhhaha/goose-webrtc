// Shows a moving test picture with sound in every browser that opens
// http://localhost:8080, and a mark where a viewer points. The mark is larger
// while a button is down. room.goose has the web server and the sockets.
import std;
import os;
import h264.encoder;
import room;
import scene;

fn main() {
    var a = Arguments {};
    let fine = read_arguments(a);
    let port = number_word(a, 0, 8080, 65535);
    let width = number_word(a, 1, 1280, 8192);
    let height = number_word(a, 2, 720, 8192);
    let fps = number_word(a, 3, 30, 240);
    if !fine || a.input || port * width * height * fps == 0 {
        write_stderr("usage: live [--listen ADDRESS] [port] [width] [height] [fps]\n");
        exit(2);
    }

    var r = Room { channels: true, .. };
    open_room(r, port, a.listen, false);
    var encoder = h264::Encoder {};
    h264::start(encoder, h264::Settings { width: width, height: height, fps: fps, .. });
    var pixels: u8[>..] = [];
    var picture: u8[>..] = [];
    var samples: f32[>..] = [];
    var sound_at: i64 = 0;
    var picture_at: i64 = 0;
    var x: f64 = 0.0;
    var y: f64 = 0.0;
    var pressed = false;
    loop {
        var now = clock_ns() / 1000;
        receive_all(r, now, encoder.level);
        each_message(r) { text =>
            let what, place, _ = split_once(text, ' ');
            if what == "down" { pressed = true; }
            if what == "up" { pressed = false; }
            if what == "down" || what == "up" || what == "move" {
                let across, rest, _ = split_once(place, ' ');
                let new_x, ok_x = parse_flt(across);
                let down, button, _ = split_once(rest, ' ');
                let new_y, ok_y = parse_flt(down);
                if ok_x && ok_y && new_x >= 0.0 && new_x <= 1.0 && new_y >= 0.0 && new_y <= 1.0 { x = new_x; y = new_y; }
            }
        };
        // One encoder serves everyone, at the pace of the slowest connection.
        let seen = audience(r, now);
        if seen.want_key { h264::request_key(encoder); }
        if seen.watching && now >= picture_at {
            if seen.ready {
                draw_scene(pixels, width, height, now / 1000);
                let side = min(if pressed { 48 } else { 24 }, min(width, height));
                fill_box(pixels, width, (x * (width - side)) as! i64, (y * (height - side)) as! i64, side, side, 0xff2020);
                h264::set_bitrate(encoder, seen.bitrate);
                picture.clear();
                h264::encode(encoder, pixels, width * 4, now, picture);
                show_picture(r, now, picture);
            }
            picture_at = max(picture_at + 1000000 / fps, now);
            if sound_at == 0 { sound_at = now * 48 / 1000; }
        }
        if seen.watching {
            // The sound of the last 10 ms, as a sound card would give it.
            while (sound_at + 480) * 1000 / 48 <= now {
                tone(samples, sound_at, 480);
                play_sound(r, sound_at * 1000 / 48, samples, 1, 48000);
                sound_at += 480;
            }
        } else { sound_at = 0; }
        now = clock_ns() / 1000;
        var wake = send_all(r, now);
        if seen.watching { wake = min(wake, min(picture_at, (sound_at + 480) * 1000 / 48)); }
        wait_room(r, [], wake - now);
    }
}
