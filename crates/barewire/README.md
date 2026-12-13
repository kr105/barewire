# barewire

Interfaces, neighbors, routes and sockets form one state machine that does
no I/O. The stack uses `no_std` with `alloc`. It handles ARP and answers pings.

## UDP sockets

`udp_bind` opens a socket. Bind to a local IP or use `0.0.0.0` for all
local addresses. Port zero lets the stack choose a free ephemeral port.
You can set, change or clear the peer without sending a packet. UDP data
transfer is still pending.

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
    stack.udp_disconnect(socket)?;
    assert_eq!(stack.udp_local_addr(socket)?, local);
    stack.udp_close(socket)
}
```
