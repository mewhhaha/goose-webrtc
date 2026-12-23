"""Puts a peer on a real UDP socket behind a simulated connection."""
import asyncio
import random
import socket

from peer import Peer, clock

SOCKET_BUFFER = 1 << 21


class Link(asyncio.DatagramProtocol):
    """Carries what the peer sends at `rate` bits per second, `delay` seconds
    late, with room for `queue` seconds, and loses a share of it. `loss_back` is
    the share of what the browser sends."""

    def __init__(self, peer, rate=1e9, delay=0.0, loss=0.0, queue=0.3, seed=1, loss_back=0.0):
        self.peer, self.rate, self.delay, self.loss, self.queue = peer, rate, delay, loss, queue
        self.random, self.loss_back = random.Random(seed), loss_back
        self.free = 0.0
        self.timer = None
        self.sent = self.lost = self.overflowed = self.bytes = 0
        self.connected_from = None

    async def open(self):
        self.loop = asyncio.get_running_loop()
        await self.loop.create_datagram_endpoint(lambda: self, local_addr=("127.0.0.1", 0))
        return self

    def connection_made(self, transport):
        self.transport = transport
        raw = transport.get_extra_info("socket")
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
        self.address = transport.get_extra_info("sockname")

    def datagram_received(self, data, source):
        if self.random.random() < self.loss_back:
            return
        self.loop.call_later(self.delay, self.arrive, data, source)

    def arrive(self, data, source):
        if self.transport.is_closing():
            return
        self.peer.receive(source, data)
        self.flush()

    def carry(self, to, data):
        now = self.loop.time()
        self.sent += 1
        if self.random.random() < self.loss:
            self.lost += 1
            return
        self.free = max(self.free, now)
        if self.free - now > self.queue:
            self.overflowed += 1
            return
        self.free += (len(data) + 28) * 8 / self.rate
        self.bytes += len(data) + 28
        self.loop.call_at(self.free + self.delay, self.deliver, data, to)

    def deliver(self, data, to):
        if not self.transport.is_closing():
            self.transport.sendto(data, to)

    def flush(self):
        packets, wake = self.peer.poll()
        for to, data in packets:
            self.carry(to, data)
        if self.timer:
            self.timer.cancel()
        wait = min(max(wake - clock(), 0) / 1e6, 1.0)
        self.timer = self.loop.call_later(wait, self.flush)

    def stop(self):
        if self.timer:
            self.timer.cancel()
        self.transport.close()
