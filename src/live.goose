// Shows a moving test picture with sound in every browser that opens
// http://localhost:8080. room.goose has the web server and the sockets.
import std;
import os;
import h264.encoder;
import room;
import scene;

fn number_argument(i: i64, fallback: i64) -> i64 {
    if i >= arg_count() { return fallback; }
    var text: u8[>..] = [];
    arg(i, text);
    let v, ok = parse_int(text);
    if !ok || v < 1 || v > 65535 { write_stderr("usage: live [port] [width] [height] [fps]\n"); exit(2); }
    return v;
}

fn main() {
    let port = number_argument(1, 8080);
    let width = number_argument(2, 1280);
    let height = number_argument(3, 720);
    let fps = number_argument(4, 30);

    var r = Room {};
    open_room(r, port, false);
    var encoder = h264::Encoder {};
    h264::start(encoder, h264::Settings { width: width, height: height, fps: fps, .. });
    var pixels: u8[>..] = [];
    var picture: u8[>..] = [];
    var samples: f32[>..] = [];
    var sound_at: i64 = 0;
    var picture_at: i64 = 0;
    loop {
        var now = clock_ns() / 1000;
        receive_all(r, now, encoder.level);
        // One encoder serves everyone, at the pace of the slowest connection.
        let a = audience(r, now);
        if a.want_key { h264::request_key(encoder); }
        if a.watching && now >= picture_at {
            if a.ready {
                draw_scene(pixels, width, height, now / 1000);
                h264::set_bitrate(encoder, a.bitrate);
                picture.clear();
                h264::encode(encoder, pixels, width * 4, now, picture);
                show_picture(r, now, picture);
            }
            picture_at = max(picture_at + 1000000 / fps, now);
            if sound_at == 0 { sound_at = now * 48 / 1000; }
        }
        if a.watching {
            // The sound of the last 10 ms, as a sound card would give it.
            while (sound_at + 480) * 1000 / 48 <= now {
                tone(samples, sound_at, 480);
                play_sound(r, sound_at * 1000 / 48, samples, 1, 48000);
                sound_at += 480;
            }
        } else { sound_at = 0; }
        now = clock_ns() / 1000;
        var wake = send_all(r, now);
        if a.watching { wake = min(wake, min(picture_at, (sound_at + 480) * 1000 / 48)); }
        wait_room(r, [], wake - now);
    }
}
