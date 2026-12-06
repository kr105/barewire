# barewire

A sans-I/O network stack in Rust: you hand it frames and the time, and it
hands back frames to send. It runs on TAP, `AF_XDP`, a simulator or your own
operating system.

Made for machines with a heap, several cores and multi-queue network cards.
Without a heap, use [smoltcp](https://github.com/smoltcp-rs/smoltcp).

**Work in progress.** The goal is a complete network stack.

## Crates

- [`barewire-packet`](crates/barewire-packet): views over packet buffers
- [`barewire`](crates/barewire): the stack (for now, it answers ARP requests
  and pings)
- [`barewire-linux`](crates/barewire-linux): what the Linux devices share
- [`barewire-tap`](crates/barewire-tap): a TAP device
- [`barewire-xdp`](crates/barewire-xdp): `AF_XDP` sockets (empty for now)

How they fit together is in [ARCHITECTURE.md](ARCHITECTURE.md).

## License

Apache-2.0
