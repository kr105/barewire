# barewire

Interfaces, neighbors, routes and sockets form one state machine that does
no I/O. The stack uses `no_std` with `alloc`. It handles ARP, answers pings
and sends and receives UDP datagrams over IPv4.

## UDP sockets

`udp_bind` opens a socket. Bind to a local IP or use `0.0.0.0` for all
local addresses. Port zero lets the stack choose a free ephemeral port.
Use `udp_connect` to set the destination for `udp_send` and accept new
datagrams from just that IP and port. Changing the peer keeps both queues.

After handing frames to `Stack::receive`, call `udp_recv` to take the oldest
datagram. Its payload borrows a buffer from the stack. `Some` can carry
an empty payload. `None` means the queue is empty.

Use `udp_send_to` to choose a destination for one datagram, even on a
connected socket. Both send calls return `Ok(())` once the socket has
queued a copy of the whole payload. A wildcard socket picks its source
for each datagram. The packet must fit the outgoing MTU and the IPv4
length field. With an MTU of 1500, up to 1472 bytes of payload fit.

```rust
use barewire::{Error, InterfaceConfig, Stack, packet::MacAddress};
use core::net::{Ipv4Addr, SocketAddrV4};
use core::time::Duration;

fn main() -> Result<(), Error> {
    let mut stack = Stack::new([7; 16]); // Use a fresh secret seed in production
    let interface = stack.add_interface(InterfaceConfig {
        mac: MacAddress([2, 0, 0, 0, 0, 2]),
        mtu: 1500,
        reply_slots: 8,
        max_neighbors: 64,
        confirm_neighbors_after: Duration::from_secs(30),
    })?;
    stack.add_address(interface, Ipv4Addr::new(192, 0, 2, 2), 24)?;
    let socket = stack.udp_bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    let local = stack.udp_local_addr(socket)?;
    assert_ne!(local.port(), 0);

    let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9000);
    stack.udp_connect(socket, peer)?;
    stack.udp_send(socket, b"hello")?;
    let other = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 3), 9000);
    stack.udp_send_to(socket, other, b"hello")?;
    assert_eq!(stack.udp_peer_addr(socket)?, Some(peer));

    // Hand each complete frame to the device before reusing the buffer
    let mut buffer = [0; 1514];
    while let Some(len) = stack.transmit(Duration::ZERO, interface, &mut buffer)? {
        let frame = &buffer[..len];
        // Both neighbors are unknown, so the first frames are ARP requests
        assert_eq!(&frame[12..14], &[0x08, 0x06]);
    }

    // Drain the queue after feeding received frames to the stack
    while let Some(datagram) = stack.udp_recv(socket)? {
        assert_eq!(datagram.source, peer);
        assert_eq!(datagram.destination.port(), local.port());
    }

    stack.udp_disconnect(socket)?;
    assert_eq!(stack.udp_local_addr(socket)?, local);
    stack.udp_close(socket)
}
```

Each socket queues up to 32 datagrams in each direction by default.
Change these limits with `udp_set_receive_limit` and `udp_set_send_limit`.
A full receive queue drops new arrivals. A full send queue returns
`Error::SendQueueFull`. Lowering a limit keeps the datagrams already
queued. Closing the socket discards both queues and returns their buffers
to the stack for reuse.

The stack counts drops on the receiving interface. This includes datagrams
with a bad checksum, no bound socket, a mismatched peer or a full queue.
ICMP errors for closed ports are still pending.

## Transmitting frames

Call `stack.transmit(now, interface, buffer)` while the device has room.
Each `Some(len)` gives you one complete Ethernet frame in `buffer[..len]`.
Stop on `None` and check `next_deadline` again after receiving frames or
queueing sends. A deadline of zero means a frame is ready now.

The stack writes the IPv4 and UDP headers and checksums directly into
the buffer. Allow 14 bytes for Ethernet plus the interface MTU. A frame
that does not fit is dropped and counted in `drops.buffer_too_short`.
The same call can still return a smaller frame.

Datagrams for the same next hop on one interface leave in send order.
Ready hops take turns, so a datagram waiting for ARP does not block a
later send to another hop. A queued send keeps its resolved neighbor
in the table and uses its latest MAC address at transmission time.

## Waiting for ARP

UDP sends and echo replies share one lookup per interface and next hop.
A send that needs a new neighbor when the table has no room returns
`Error::NeighborTableFull` and leaves the queue intact.

The stack starts at time zero. Both `receive` and `transmit` advance the
clock and process ARP timers on all interfaces before handling a frame.
Call `transmit` when `next_deadline` is due, even if no frame arrives.
If the application wakes up to send after an idle period, call
`stack.advance_time(now)` first so the send sees the current age of
cached neighbors.

While ARP is pending, the interface keeps the latest echo reply for that
hop. A saved reply counts as `Received::Handled`. A newer one reuses its
slot and increments `drops.echo_replaced`. The last free slot stays
available for ready replies, including ARP. If only that slot is free,
an echo that would need a new waiting slot is dropped with
`DropReason::UnknownNeighbor`. With one slot the interface can still
resolve neighbors and answer pings from known hosts.

After three unanswered requests the stack releases the waiting packets
and counts each in `drops.arp_timeout`. A route change discards UDP sends
whose selected interface, source or next hop changes. Reconfiguring an
interface discards its queued sends and replies. These drops count in
`drops.reconfigured`.

Closing a socket or changing routes cancels a lookup when its last
waiting packet is removed. If a request just went out, the stack keeps
its one-second interval so reopening the socket cannot immediately
repeat it. Another neighbor can reuse the slot during that interval.
