// Every call to the operating system: UDP for the media and just enough TCP to
// exchange session descriptions. Results are negative errno values on failure.
// Native builds bind libc. This is the only file to change for Goose programs
// that reach Linux another way, and the only one that a program with its own
// sockets does not need.
namespace webrtc;

import std;
import binary;
import webrtc.address;

extern "libc.so.6" {
    fn c_errno() -> u64 = "__errno_location";
    fn c_socket(domain: i32, kind: i32, protocol: i32) -> i32 = "socket";
    fn c_option(fd: i32, level: i32, name: i32, value: const i32&, n: u32) -> i32 = "setsockopt";
    fn c_bind(fd: i32, address: const u8&, n: u32) -> i32 = "bind";
    fn c_listen(fd: i32, backlog: i32) -> i32 = "listen";
    fn c_accept(fd: i32, address: u64, n: u64, flags: i32) -> i32 = "accept4";
    fn c_name(fd: i32, address: u8&, n: u32&) -> i32 = "getsockname";
    fn c_sendto(fd: i32, data: const u8&, n: u64, flags: i32, to: const u8&, size: u32) -> i64 = "sendto";
    fn c_receive(fd: i32, data: u8&, n: u64, flags: i32, from: u8&, size: u32&) -> i64 = "recvfrom";
    fn c_send(fd: i32, data: const u8&, n: u64, flags: i32) -> i64 = "send";
    fn c_recv(fd: i32, data: u8&, n: u64, flags: i32) -> i64 = "recv";
    fn c_poll(fds: i32&, n: u64, time: const i64&, mask: u64) -> i32 = "ppoll";
    fn c_close(fd: i32) -> i32 = "close";
    fn c_interfaces(list: u64&) -> i32 = "getifaddrs";
    fn c_free_interfaces(list: u64) = "freeifaddrs";
    fn c_load_words(to: u64&, from: u64, n: u64) -> u64 = "memcpy";
    fn c_load_bytes(to: u8&, from: u64, n: u64) -> u64 = "memcpy";
    fn c_load_i32(to: i32&, from: u64, n: u64) -> u64 = "memcpy";
}

fn failure() -> i64 {
    var e: i32 = 0;
    let _ = c_load_i32(e, c_errno(), 4);
    return -(e as i64);
}
fn result(r: i64) -> i64 { if r < 0 { failure() } else { r } }

const CLOEXEC: i32 = 0x80000;
const NONBLOCK: i32 = 0x800;

// A socket knows its family by whether it takes IPv4 in IPv6 clothes.
struct Socket { fd: i32 = -1, dual: bool = true }

// struct sockaddr_in6, or sockaddr_in for machines without IPv6.
fn native_address(s: Socket, a: const Address&, out: u8[28]&) -> u32 {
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

fn open_socket(kind: i32, a: const Address&) -> Socket, i64 {
    var s = Socket {};
    let off: i32 = 0;
    let on: i32 = 1;
    s.fd = c_socket(10, kind | CLOEXEC | NONBLOCK, 0);
    // IPV6_V6ONLY off takes both families.
    if s.fd < 0 || c_option(s.fd, 41, 26, off, 4) < 0 {
        sys_close(s.fd);
        s.dual = false;
        s.fd = c_socket(2, kind | CLOEXEC | NONBLOCK, 0);
        if s.fd < 0 { return s, failure(); }
    }
    if kind == 1 { let _ = c_option(s.fd, 1, 2, on, 4); }      // SO_REUSEADDR
    else {
        // Room for the burst of a large picture.
        let size: i32 = 1 << 20;
        let _ = c_option(s.fd, 1, 7, size, 4);
    }
    var raw: u8[28] = [0; 28];
    if c_bind(s.fd, raw[0], native_address(s, a, raw)) < 0 {
        let e = failure();
        sys_close(s.fd);
        s.fd = -1;
        return s, e;
    }
    return s, 0;
}

// Opens a UDP socket on every address of the machine. Port 0 picks any.
fn udp_open(port: u16) -> Socket, i64 {
    let any = Address { port: port, .. };
    let s, e = open_socket(2, any);
    return s, e;
}

// Opens a TCP socket that waits for connections to one address.
fn tcp_listen(a: Address) -> Socket, i64 {
    let s, e = open_socket(1, a);
    if e < 0 { return s, e; }
    if c_listen(s.fd, 16) < 0 { return s, failure(); }
    return s, 0;
}
fn tcp_accept(s: Socket) -> i64 { return result(c_accept(s.fd, 0, 0, CLOEXEC | NONBLOCK)); }

fn local_port(s: Socket) -> u16 {
    var raw: u8[28] = [0; 28];
    var n: u32 = 28;
    if c_name(s.fd, raw[0], n) < 0 { return 0; }
    return binary::u16be(raw, 2);
}

// Negative if the datagram could not go. That is like losing it on the way.
fn udp_send(s: Socket, to: const Address&, data: const u8[:]) -> i64 {
    var raw: u8[28] = [0; 28];
    if data.len == 0 || (!s.dual && !is_ipv4(to)) { return -97; }
    let n = native_address(s, to, raw);
    return result(c_sendto(s.fd, data[0], data.len as u64, 0x40, raw[0], n));
}

// Reads one datagram into `data`, whose length is the most to take. Negative
// if there is none.
fn udp_receive(s: Socket, data: u8[:], from: Address&) -> i64 {
    var raw: u8[28] = [0; 28];
    var n: u32 = 28;
    let got = c_receive(s.fd, data[0], data.len as u64, 0x40, raw[0], n);
    if got < 0 { return failure(); }
    from = from_native(raw);
    return got;
}

fn tcp_send(fd: i32, data: const u8[:]) -> i64 {
    if data.len == 0 { return 0; }
    return result(c_send(fd, data[0], data.len as u64, 0x4040));   // NOSIGNAL, DONTWAIT
}
fn tcp_receive(fd: i32, data: u8[:]) -> i64 { return result(c_recv(fd, data[0], data.len as u64, 0x40)); }

fn sys_close(fd: i32) { if fd >= 0 { let _ = c_close(fd); } }

// Waits until a descriptor can be read, or for some microseconds.
fn sys_wait(fds: const i32[:], us: i64) {
    var records: i32[64] = [0; 64];
    assert(fds.len <= 32);
    for fd, i in fds { records[2 * i] = fd; records[2 * i + 1] = 1; }
    let t = clamp(us, 0, 1000000000);
    let time: i64[2] = [t / 1000000, t % 1000000 * 1000];
    let _ = c_poll(records[0], fds.len as u64, time[0], 0);
}

// The addresses of this machine that others can reach it at, with a port
// filled in. Loopback comes last, for browsers on the same machine.
fn local_addresses(port: u16, out: Address[..8]&) {
    var list: u64 = 0;
    if c_interfaces(list) < 0 { return; }
    for loopback in 2 {
        var at = list;
        while at != 0 {
            // struct ifaddrs: next, name, flags, address.
            var entry: u64[4] = [0; 4];
            let _ = c_load_words(entry[0], at, 32);
            at = entry[0];
            let up = entry[2] & 1 != 0;
            if entry[3] == 0 || !up || ((entry[2] >> 3) & 1) as i64 != loopback { continue; }
            var raw: u8[28] = [0; 28];
            let _ = c_load_bytes(raw[0], entry[3], 2);
            if raw[0] != 2 && raw[0] != 10 { continue; }
            let _ = c_load_bytes(raw[0], entry[3], if raw[0] == 2 { 16 } else { 28 });
            var a = from_native(raw);
            a.port = port;
            // Link-local IPv6 addresses only work with an interface number.
            if raw[0] == 10 && a.ip[0] == 0xfe && (a.ip[1] & 0xc0) == 0x80 { continue; }
            if out.len < out.cap { out.push(a); }
        }
    }
    c_free_interfaces(list);
}
