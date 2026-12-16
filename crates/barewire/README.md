# barewire

Interfaces, neighbors, routes and sockets form one state machine that does
no I/O. The stack uses `no_std` with `alloc`. It handles ARP, answers pings
and receives UDP datagrams over IPv4.

## UDP sockets

`udp_bind` opens a socket. Bind to a local IP or use `0.0.0.0` for all
local addresses. Port zero lets the stack choose a free ephemeral port.
Use `udp_connect` to accept new datagrams from just one IP and port.
Changing the peer keeps datagrams that have already arrived.

After handing frames to `Stack::receive`, call `udp_recv` to take the oldest
datagram. Its payload borrows a buffer from the stack. `Some` can carry
an empty payload. `None` means the queue is empty.

```rust
use barewire::{Error, Stack};
use core::net::{Ipv4Addr, SocketAddrV4};

fn main() -> Result<(), Error> {
    let mut stack = Stack::new([7; 16]); // Use a fresh secret seed in production
    let socket = stack.udp_bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    let local = stack.udp_local_addr(socket)?;
    assert_ne!(local.port(), 0);

    let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9000);
    stack.udp_connect(socket, peer)?;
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

Each socket queues up to 32 datagrams by default. Change that count with
`udp_set_receive_limit`. A full queue drops new arrivals. Reading a datagram
or closing the socket returns its buffers to the stack for reuse.

The stack counts drops on the receiving interface. This includes datagrams
with a bad checksum, no bound socket, a mismatched peer or a full queue.
UDP transmission and ICMP errors for closed ports are still pending.
