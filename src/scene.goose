// A moving test picture and a tone, for programs without a screen to show.
import std;

const WHITE: u32 = 0xffffff;

fn fill_box(pixels: u8[:], width: i64, x: i64, y: i64, w: i64, h: i64, color: u32) {
    for row in y..y + h {
        let line = pixels[(row * width + x) * 4..(row * width + x + w) * 4];
        for i in w {
            line[i * 4] = color as! u8;
            line[i * 4 + 1] = (color >> 8) as! u8;
            line[i * 4 + 2] = (color >> 16) as! u8;
        }
    }
}

// Draws a time in milliseconds along the top, as 24 black or white cells with
// the highest bit first, so that a test can read it back.
fn draw_time(pixels: u8[:], width: i64, height: i64, ms: i64) {
    let cell = width / 24;
    for i in 24 {
        fill_box(pixels, width, i * cell, 0, cell, min(cell, height / 4), if (ms >> (23 - i)) & 1 != 0 { WHITE } else { 0 });
    }
}

// Draws the picture for a time: that time, bars and a sliding square.
fn draw_scene(pixels: u8[>..]&, width: i64, height: i64, ms: i64) {
    const colors: u32[6] = [0x203040, 0x305878, 0x487850, 0x786838, 0x784048, 0x584878];
    if pixels.len != width * height * 4 {
        pixels.clear();
        pixels.resize(width * height * 4, 0);
    }
    draw_time(pixels, width, height, ms);
    let top = min(width / 24, height / 4);
    let bar = width / 6;
    for i in 6 { fill_box(pixels, width, i * bar, top, if i == 5 { width - 5 * bar } else { bar }, height - top, colors[i]); }
    let side = height / 4;
    let span = width - side;
    let x = ms / 4 % (2 * span);
    fill_box(pixels, width, if x < span { x } else { 2 * span - x }, height / 2, side, side, 0xf0c040);
}

// A 440 Hz tone at 48 kHz, one channel. `at` counts samples.
fn tone(samples: f32[>..]&, at: i64, count: i64) {
    samples.clear();
    for i in count {
        // A parabola on each half wave is close enough to a sine.
        let turn = ((at + i) * 440 % 48000) as f64 / 24000.0;
        let half = if turn < 1.0 { turn } else { turn - 1.0 };
        let v = 0.8 * half * (1.0 - half);
        samples.push((if turn < 1.0 { v } else { -v }) as f32);
    }
}
