// Sound as G.711 mu-law, which every browser takes. It carries one channel up
// to about 3.6 kHz, like a telephone. Better sound needs an Opus encoder.
namespace webrtc;

import std;

const TAPS: i64 = 96;
const PHASES: i64 = 32;

const PI: f64 = 3.14159265358979;

// wtime-aot programs have no sine of their own.
fn sine(x: f64) -> f64 {
    let turns = (x / (2.0 * PI) + (if x < 0.0 { -0.5 } else { 0.5 })) as! i64;
    let r = x - turns * 2.0 * PI;
    var term = r;
    var sum = r;
    for i in 1..14 {
        term *= -r * r / ((2 * i) * (2 * i + 1));
        sum += term;
    }
    return sum;
}

struct Telephone {
    rate: i64 = 0,
    history: f32[96] = [0.0; 96],   // a ring of the last mono samples
    next: i64 = 0,
    position: f64 = 0.0,            // of the next output, in input samples from now
    kernel: f32[3072] = [0.0; 3072],
    out: u8[..160] = [],
}

fn mulaw(x: f32) -> u8 {
    let v = clamp((x * 32768.0) as! i64, -32635, 32635);
    let sign: i64 = if v < 0 { 0x80 } else { 0 };
    let m = abs(v) + 132;
    let e = ilog2(m) - 7;
    return ~(sign | (e << 4) | ((m >> (e + 3)) & 15)) as! u8;
}

// A windowed sinc for each position between two input samples.
fn build_kernel(t: Telephone&, rate: i64) {
    t.rate = rate;
    t.position = 0.0;
    let cut = min(3600.0 / rate, 0.5) * 2.0;
    for p in PHASES {
        var total = 0.0;
        for i in TAPS {
            let x = i - TAPS / 2 + p as f64 / PHASES;
            let window = 0.5 + 0.5 * sine(PI * x / (TAPS / 2) + PI / 2);
            let v = if abs(x) < 0.000001 { cut } else { sine(PI * cut * x) / (PI * x) };
            t.kernel[p * TAPS + i] = (v * window) as f32;
            total += v * window;
        }
        for i in TAPS { t.kernel[p * TAPS + i] = (t.kernel[p * TAPS + i] / total) as f32; }
    }
}

// Takes interleaved samples from -1 to 1. Calls F with each 20 ms of mu-law
// and the number of input frames that were left when it filled up.
fn telephone<F>(t: Telephone&, samples: const f32[:], channels: i64, rate: i64) {
    assert(channels > 0 && samples.len % channels == 0 && rate >= 8000 && rate <= 192000);
    if t.rate != rate { build_kernel(t, rate); }
    let step = rate / 8000.0;
    let frames = samples.len / channels;
    for i in frames {
        var sum: f32 = 0.0;
        for c in channels { sum += samples[i * channels + c]; }
        t.history[t.next] = sum / channels;
        t.next = (t.next + 1) % TAPS;
        t.position -= 1.0;
        while t.position <= 0.0 {
            // position is how far before the newest sample the output lies.
            let phase = clamp((-t.position * PHASES) as! i64, 0, PHASES - 1);
            var y: f32 = 0.0;
            var from = t.next;
            for k in TAPS {
                y += t.history[from] * t.kernel[phase * TAPS + k];
                from = if from + 1 == TAPS { 0 } else { from + 1 };
            }
            t.out.push(mulaw(y));
            t.position += step;
            if t.out.len == 160 {
                F(t.out[..], frames - i - 1);
                t.out.clear();
            }
        }
    }
}
