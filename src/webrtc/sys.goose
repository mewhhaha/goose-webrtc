// Every call to the operating system: UDP for the media and just enough TCP to
// exchange session descriptions. Results are negative errno values on failure.
// Linux is reached through the host that goose-to-wasm has for wtime-aot. A
// program with its own sockets does not need this file.
namespace webrtc;

import std;
import binary;
import linux;
import webrtc.address;

// A socket knows its family by whether it takes IPv4 in IPv6 clothes.
struct Socket { fd: i32 = -1, dual: bool = true }

// struct sockaddr_in6, or sockaddr_in for machines without IPv6.
fn native_address(s: Socket, a: const Address&, out: u8[28]&) -> i64 {
    out = [0; 28];
    let from: i64 = if s.dual { 0 } else { 12 };
    out[0] = if s.dual { 10 } else { 2 };
    out[2] = (a.port >> 8) as! u8;
    out[3] = a.port as! u8;
    for i in 16 - from { out[(if s.dual { 8 } else { 4 }) + i] = a.ip[from + i]; }
    return if s.dual { 28 } else { 16 };
}
fn from_native(raw: const u8[:]) -> Address {
    var a = ipv4(raw[4], raw[5], raw[6], raw[7], binary::u16be(raw, 2));
    if raw[0] == 10 { for i in 16 { a.ip[i] = raw[8 + i]; } }
    return a;
}

fn open_socket(kind: i64, a: const Address&) -> Socket, i64 {
    var s = Socket {};
    s.fd = linux::socket(linux::INET6, kind) as! i32;
    // IPV6_V6ONLY off takes both families.
    if s.fd < 0 || linux::set_option(s.fd, 41, 26, 0) < 0 {
        sys_close(s.fd);
        s.dual = false;
        s.fd = linux::socket(linux::INET, kind) as! i32;
        if s.fd < 0 { return s, s.fd; }
    }
    if kind == linux::STREAM { let _ = linux::set_option(s.fd, 1, 2, 1); }      // SO_REUSEADDR
    else { let _ = linux::set_option(s.fd, 1, 7, 1 << 20); }    // SO_SNDBUF: room for the burst of a large picture
    var raw: u8[28] = [0; 28];
    let n = native_address(s, a, raw);
    let e = linux::bind(s.fd, raw[..n]);
    if e < 0 {
        sys_close(s.fd);
        s.fd = -1;
        return s, e;
    }
    return s, 0;
}

// Opens a UDP socket on every address of the machine. Port 0 picks any.
fn udp_open(port: u16) -> Socket, i64 {
    let any = Address { port: port, .. };
    let s, e = open_socket(linux::DATAGRAM, any);
    return s, e;
}

// Opens a TCP socket that waits for connections to one address.
fn tcp_listen(a: Address) -> Socket, i64 {
    let s, e = open_socket(linux::STREAM, a);
    if e < 0 { return s, e; }
    return s, min(linux::listen(s.fd, 16), 0);
}
fn tcp_accept(s: Socket) -> i64 { return linux::accept(s.fd); }

fn local_port(s: Socket) -> u16 {
    var raw: u8[28] = [0; 28];
    if linux::local_address(s.fd, raw[..]) < 0 { return 0; }
    return binary::u16be(raw, 2);
}

// Negative if the datagram could not go. That is like losing it on the way.
fn udp_send(s: Socket, to: const Address&, data: const u8[:]) -> i64 {
    var raw: u8[28] = [0; 28];
    if data.len == 0 || (!s.dual && !is_ipv4(to)) { return -97; }
    let n = native_address(s, to, raw);
    return linux::send_to(s.fd, raw[..n], data);
}

// Reads one datagram into `data`, whose length is the most to take. Negative
// if there is none.
fn udp_receive(s: Socket, data: u8[:], from: Address&) -> i64 {
    var raw: u8[28] = [0; 28];
    let got, _n = linux::receive_from(s.fd, data, raw[..]);
    if got >= 0 { from = from_native(raw); }
    return got;
}

fn tcp_send(fd: i32, data: const u8[:]) -> i64 { return linux::send(fd, data, [], linux::DONTWAIT); }
fn tcp_receive(fd: i32, data: u8[:]) -> i64 { return linux::read(fd, data); }

fn sys_close(fd: i32) { if fd >= 0 { let _ = linux::close(fd); } }

// Waits until one of up to 16 descriptors can be read, or for some
// microseconds.
fn sys_wait(fds: const i32[:], us: i64) { let _ = linux::wait_us(fds, linux::READABLE, clamp(us, 0, 1000000000)); }

// Asks the kernel for a list and hands each entry to `F`: 18 for the network
// interfaces, 22 for their addresses.
fn each_entry<F>(fd: i32, what: i64) {
    // A header of 16 bytes and a body that asks for everything.
    var ask: u8[32] = [0; 32];
    ask[0] = 32;
    ask[4] = what as! u8;
    ask[6] = 1;                                 // a request
    ask[7] = 3;                                 // for all entries
    var kernel: u8[12] = [0; 12];
    kernel[0] = linux::NETLINK as! u8;
    if linux::send_to(fd, kernel, ask) < 0 { return; }
    var buffer: u8[32768] = [0; 32768];
    loop {
        let n = linux::read(fd, buffer);
        if n <= 0 { return; }
        var at: i64 = 0;
        while at + 16 <= n {
            let size: i64 = binary::u32le(buffer, at);
            let kind = binary::u16le(buffer, at + 4);
            if size < 16 || at + size > n || kind == 2 || kind == 3 { return; }     // an error, or the end
            F(buffer[at + 16..at + size]);
            at += (size + 3) / 4 * 4;
        }
    }
}

// The addresses of this machine that others can reach it at, with a port
// filled in. Loopback comes last, for browsers on the same machine.
fn local_addresses(port: u16, out: Address[..8]&) {
    let fd = linux::socket(linux::NETLINK, linux::RAW) as! i32;
    if fd < 0 { return; }
    defer { sys_close(fd); }
    // Numbers of the interfaces that are up.
    var others: u32[..64] = [];
    var loopbacks: u32[..4] = [];
    each_entry(fd, 18) { entry =>
        if entry.len >= 16 {
            let number = binary::u32le(entry, 4);
            let flags = binary::u32le(entry, 8);
            if flags & 9 == 1 && others.len < others.cap { others.push(number); }
            if flags & 9 == 9 && loopbacks.len < loopbacks.cap { loopbacks.push(number); }
        }
    };
    var last: Address[..8] = [];
    each_entry(fd, 22) { entry =>
        if entry.len >= 8 && (entry[0] == 2 || entry[0] == 10) {
            let size: i64 = if entry[0] == 2 { 4 } else { 16 };
            let number = binary::u32le(entry, 4);
            var a = Address { port: port, .. };
            var found: i64 = 0;
            var at: i64 = 8;
            while at + 4 <= entry.len {
                let n: i64 = binary::u16le(entry, at);
                let kind: i64 = binary::u16le(entry, at + 2);
                if n < 4 || at + n > entry.len { break; }
                // 2 is our own address. 1 is the same, or the other end of a tunnel.
                if (kind == 1 || kind == 2) && n == 4 + size && kind > found {
                    let raw = entry[at + 4..at + n];
                    if size == 4 { a = ipv4(raw[0], raw[1], raw[2], raw[3], port); }
                    else { for i in 16 { a.ip[i] = raw[i]; } }
                    found = kind;
                }
                at += (n + 3) / 4 * 4;
            }
            // Link-local IPv6 addresses only work with an interface number.
            let near = size == 16 && a.ip[0] == 0xfe && (a.ip[1] & 0xc0) == 0x80;
            if found > 0 && !near {
                for x in others { if x == number && out.len < out.cap { out.push(a); } }
                for x in loopbacks { if x == number && last.len < last.cap { last.push(a); } }
            }
        }
    };
    for a in last { if out.len < out.cap { out.push(a); } }
}
