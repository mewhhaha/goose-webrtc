// Finds out how much the connection can carry. The browser reports when each
// packet arrived (draft-holmer-rmcat-transport-wide-cc-extensions). Growing
// delays mean that a queue is filling up somewhere, as in Google's congestion
// control (draft-ietf-rmcat-gcc).
//
// A screen is quiet most of the time and then changes all at once. So the
// estimate never falls because little was sent, and it rises at once when a
// large picture got through quickly.
namespace webrtc;

import std;
import binary;

const RECENT: i64 = 2048;       // packets remembered
const WINDOW: i64 = 20;
const LONG: i64 = 80000;        // microseconds in a queue that viewers notice
const SHORT: i64 = 15000;       // more than jitter
const BINS: i64 = 10;           // of 50 ms, for the rate that arrives

enum Trend { Steady, Rising, Falling }

struct Speed {
    lowest: i64 = 0,
    highest: i64 = 0,
    estimate: i64 = 0,              // bits per second
    count: i64 = 0,                 // packets sent
    sent_at: i64[2048] = [0; 2048],
    sizes: u16[2048] = [0; 2048],
    // Packets sent within 5 ms count as one group.
    group_first: i64 = -1,          // times of sending and arrival
    group_sent: i64 = 0,
    group_arrived: i64 = 0,
    before_sent: i64 = -1,
    before_arrived: i64 = 0,
    // The delay over the last groups and the line through it.
    origin: i64 = 0,
    delay: f64 = 0.0,
    smooth: f64 = 0.0,
    times: f64[20] = [0.0; 20],
    delays: f64[20] = [0.0; 20],
    groups: i64 = 0,
    slope: f64 = 0.0,
    limit: f64 = 12.5,
    over_ms: f64 = 0.0,
    over_count: i64 = 0,
    trend: Trend = Trend.Steady,
    // A run of packets sent without a pause.
    run_sent: i64 = 0,
    run_arrived: i64 = 0,
    run_last_sent: i64 = -1000000,
    run_bytes: i64 = 0,
    run_packets: i64 = 0,
    run_rate: i64 = 0,              // what the last long run arrived at
    run_at: i64 = 0,
    bins: i64[10] = [0; 10],
    bin: i64 = 0,
    updated_at: i64 = 0,
    lowered_at: i64 = -1000000,
    knee: i64 = 0,                  // the rate at which delays last grew
    // How long packets now wait on the way: their travel time beyond the
    // shortest seen in the last while. The clocks differ by a constant.
    waiting: i64 = 0,
    least: i64 = 0,
    least_next: i64 = 0,
    least_until: i64 = -1,
    lost: i64 = 0,
    seen: i64 = 0,
    judged_at: i64 = 0,
    arrived_last: i64 = 0,
}

// The rate to send at when there is more than usual to send.
fn steady_rate(s: const Speed&) -> i64 {
    // Pictures without a pause would otherwise never let a queue drain.
    return if s.waiting > LONG { s.estimate * 6 / 10 }
        else if s.waiting > SHORT { s.estimate * 9 / 10 }
        else { s.estimate * 11 / 10 };
}

// Records a packet. Returns the number that it has to carry.
fn note_sent(s: Speed&, now: i64, size: i64) -> u16 {
    let n = s.count;
    s.sent_at[n % RECENT] = now;
    s.sizes[n % RECENT] = size as! u16;
    s.count += 1;
    return n as! u16;
}

fn restart_trend(s: Speed&) {
    s.group_first = -1;
    s.before_sent = -1;
    s.groups = 0;
    s.delay = 0.0;
    s.smooth = 0.0;
    s.slope = 0.0;
    s.over_ms = 0.0;
    s.over_count = 0;
    s.trend = Trend.Steady;
}

// Fits a line through the last delays, in milliseconds.
fn add_delay(s: Speed&, sent_ms: f64, change: f64, arrived: i64) {
    if s.groups == 0 { s.origin = arrived; }
    s.delay += change;
    s.smooth = 0.9 * s.smooth + 0.1 * s.delay;
    s.times[s.groups % WINDOW] = (arrived - s.origin) / 1000.0;
    s.delays[s.groups % WINDOW] = s.smooth;
    s.groups += 1;
    let before = s.slope;
    let count = min(s.groups, WINDOW);
    if count >= 5 {
        let mean_t = sum(s.times[..count]) / count;
        let mean_d = sum(s.delays[..count]) / count;
        var above = 0.0;
        var below = 0.0;
        for i in count {
            let t = s.times[i] - mean_t;
            above += t * (s.delays[i] - mean_d);
            below += t * t;
        }
        if below > 0.0 { s.slope = above / below; }
    }
    let signal = min(s.groups, 60) * s.slope * 4.0;
    if signal > s.limit {
        s.over_ms += sent_ms;
        s.over_count += 1;
        if s.over_ms > 10.0 && s.over_count > 1 && s.slope >= before { s.trend = Trend.Rising; }
    } else {
        s.over_ms = 0.0;
        s.over_count = 0;
        s.trend = if signal < -s.limit { Trend.Falling } else { Trend.Steady };
    }
    // The threshold follows slowly, or one competing download starves us.
    let size = abs(signal);
    if size < s.limit + 15.0 {
        let gain = if size < s.limit { 0.039 } else { 0.0087 };
        s.limit = clamp(s.limit + gain * (size - s.limit) * min(sent_ms, 100.0), 6.0, 600.0);
    }
}

fn note_arrival(s: Speed&, n: i64, arrived: i64) {
    let sent = s.sent_at[n % RECENT];
    let size: i64 = s.sizes[n % RECENT];
    if abs(arrived - s.arrived_last) > 5000000 { restart_trend(s); }
    // The browser's clock starts again every 12 days.
    if arrived < s.arrived_last - 5000000 {
        s.bins = [0; 10];
        s.bin = arrived / 50000;
        s.run_rate = 0;
        s.least_until = -1;
    }
    s.arrived_last = arrived;

    let travel = arrived - sent;
    if arrived > s.least_until || s.least_until < 0 {
        s.least = if s.least_until < 0 { travel } else { s.least_next };
        s.least_next = travel;
        s.least_until = arrived + 20000000;
    }
    s.least = min(s.least, travel);
    s.least_next = min(s.least_next, travel);
    s.waiting = travel - s.least;

    let bin = arrived / 50000;
    if bin > s.bin {
        for i in min(bin - s.bin, BINS) { s.bins[(bin - i) % BINS] = 0; }
        s.bin = bin;
    }
    if bin > s.bin - BINS { s.bins[bin % BINS] += size; }

    if sent - s.run_last_sent > 15000 || arrived < s.run_arrived {
        s.run_sent = sent;
        s.run_arrived = arrived;
        s.run_bytes = 0;
        s.run_packets = 0;
    } else {
        s.run_bytes += size;
        s.run_packets += 1;
        let span = max(arrived - s.run_arrived, sent - s.run_sent);
        if s.run_packets >= 12 && span >= 10000 {
            s.run_rate = s.run_bytes * 8 * 1000000 / span;
            s.run_at = arrived;
        }
    }
    s.run_last_sent = sent;

    if s.group_first >= 0 && sent - s.group_first <= 5000 {
        s.group_sent = max(s.group_sent, sent);
        s.group_arrived = max(s.group_arrived, arrived);
        return;
    }
    if s.group_first >= 0 {
        if s.before_sent >= 0 {
            let sent_gap = s.group_sent - s.before_sent;
            let gap = s.group_arrived - s.before_arrived;
            add_delay(s, sent_gap / 1000.0, (gap - sent_gap) / 1000.0, s.group_arrived);
        }
        s.before_sent = s.group_sent;
        s.before_arrived = s.group_arrived;
    }
    s.group_first = sent;
    s.group_sent = sent;
    s.group_arrived = arrived;
}

// Takes in one report, the part of the RTCP packet after both sources. Returns
// when the newest packet in it was sent, or -1.
fn take_arrivals(s: Speed&, now: i64, round_trip: i64, data: const u8[:]) -> i64 {
    if data.len < 8 { return -1; }
    let base = binary::u16be(data, 0);
    let count: i64 = binary::u16be(data, 2);
    var arrived = (binary::u32be(data, 4) >> 8) as i64 * 64000;
    // The report is about the latest packets with these numbers.
    let first = s.count - 1 - (((s.count - 1) - base) & 0xffff);
    if first + count > s.count || first < 0 || s.count - first > RECENT { return -1; }
    // First how each packet fared, then the times of those that arrived.
    var kinds: u8[..2048] = [];
    var at: i64 = 8;
    while kinds.len < count {
        if at + 2 > data.len { return -1; }
        let chunk: i64 = binary::u16be(data, at);
        at += 2;
        let left = count - kinds.len;
        if chunk < 0x8000 {
            for i in min(chunk & 0x1fff, left) { kinds.push(((chunk >> 13) & 3) as! u8); }
            if chunk & 0x1fff == 0 { return -1; }
        } else if chunk & 0x4000 == 0 {
            for i in min(14, left) { kinds.push(((chunk >> (13 - i)) & 1) as! u8); }
        } else {
            for i in min(7, left) { kinds.push(((chunk >> (12 - 2 * i)) & 3) as! u8); }
        }
    }
    var newest: i64 = -1;
    for kind, i in kinds {
        s.seen += 1;
        if kind == 0 { s.lost += 1; continue; }
        if kind == 1 {
            if at + 1 > data.len { return -1; }
            arrived += data[at] as i64 * 250;
            at += 1;
        } else {
            if at + 2 > data.len { return -1; }
            arrived += (binary::u16be(data, at) as! i16) as i64 * 250;
            at += 2;
        }
        note_arrival(s, first + i, arrived);
        newest = s.sent_at[(first + i) % RECENT];
    }
    adjust(s, now, round_trip);
    return newest;
}

// Bits per second over the last half second.
fn arriving_rate(s: const Speed&) -> i64 {
    return sum(s.bins[..]) * 8 * 1000000 / (BINS * 50000);
}

fn adjust(s: Speed&, now: i64, round_trip: i64) {
    let arriving = arriving_rate(s);
    let run = if s.arrived_last - s.run_at < 500000 { s.run_rate } else { 0 };
    let passed = min(now - s.updated_at, 1000000);
    s.updated_at = now;
    // A long queue is a clear sign, whatever its trend. A trend without any
    // queue is only jitter.
    if (s.trend == Trend.Rising && s.waiting > SHORT) || (s.waiting > LONG && run > 0) {
        if now - s.lowered_at > round_trip + 100000 {
            let real = max(arriving, run);
            s.knee = real;
            // A queue behind a long run shows the limit. Otherwise, what
            // arrives may be little because little was sent. Then go down
            // step by step. Real trouble persists.
            let shown = run > 0 && s.waiting > LONG;
            let least = if shown { 0 } else { s.estimate * 7 / 10 };
            s.estimate = min(s.estimate, max(real * 85 / 100, least));
            s.lowered_at = now;
        }
    } else if s.trend == Trend.Steady {
        if run * 85 / 100 > s.estimate && now - s.lowered_at > 500000 { s.estimate = run * 85 / 100; }
        else if arriving * 3 > s.estimate * 2 {
            // Only a rate that is in use may grow, and carefully near the
            // one that was too much last time.
            let near = s.knee > 0 && s.estimate * 10 > s.knee * 8 && s.estimate * 10 < s.knee * 12;
            let step = if near { 10000 * 1000000 / (round_trip + 100000) } else { s.estimate * 8 / 100 };
            s.estimate += step * passed / 1000000;
        }
    }
    if s.seen >= 20 && now - s.judged_at > round_trip + 300000 {
        judge_loss(s, s.lost * 256 / s.seen);
        s.lost = 0;
        s.seen = 0;
        s.judged_at = now;
    }
    s.estimate = clamp(s.estimate, s.lowest, s.highest);
}

// Heavy loss means a queue overflows, even where delays do not show it. A few
// percent are normal for a radio link.
fn judge_loss(s: Speed&, out_of_256: i64) {
    if out_of_256 > 26 { s.estimate -= s.estimate * out_of_256 / 512; }
}
