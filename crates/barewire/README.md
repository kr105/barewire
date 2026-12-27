# barewire

Interfaces, neighbors, routes and sockets form one state machine that does
no I/O. The stack uses `no_std` with `alloc`. It handles ARP, answers pings
and receives UDP datagrams over IPv4. It can queue outgoing UDP datagrams.
`Stack::transmit` does not yet emit UDP frames.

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
