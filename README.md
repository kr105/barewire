# barewire

A sans-I/O network stack in Rust: you hand it frames and the time, and it
hands back frames to send. It runs on TAP, `AF_XDP`, a simulator or your own
operating system.

Made for machines with a heap, several cores and multi-queue network cards.
Without a heap, use [smoltcp](https://github.com/smoltcp-rs/smoltcp).

**Work in progress.** The goal is a complete network stack.

## Why not generate one?

With today's agents you can get a custom network stack running in hours.
That is enough for a prototype, but a stack that faces a real network has
to survive RFC corner cases, bad peers, floods and memory limits. Reaching
a design that handles all of that takes many iterations.

barewire puts that design and those iterations into one library, built
with LLM assistance and guided by years of running networks and writing
high-performance network code. Whether a human or an agent is building the
system above it, there is no reason to re-learn the same networking
lessons on every project.

## Crates

- [`barewire-packet`](crates/barewire-packet): views over packet buffers
- [`barewire`](crates/barewire): the stack, with ARP, ping replies and UDP
  sockets that send and receive datagrams over IPv4
- [`barewire-linux`](crates/barewire-linux): what the Linux devices share
- [`barewire-tap`](crates/barewire-tap): a TAP device
- [`barewire-xdp`](crates/barewire-xdp): `AF_XDP` sockets (empty for now)

How they fit together is in [ARCHITECTURE.md](ARCHITECTURE.md).

## Checking the stack

`cargo test --locked -p barewire --lib '::model::'` runs two deterministic
comparisons. The [neighbor model](crates/barewire/src/neighbors/model.rs)
orders a flat table by time and checks ARP requests, expiration, replacement
and queue links. The [route model](crates/barewire/src/routes/model.rs)
scans address ranges to choose the interface, source and next hop.

The separate [fuzz workspace](fuzz) uses cargo-fuzz. The `packets` target
checks packet views against wire bytes and computes checksums independently.
The `stack` target receives the input as a raw Ethernet frame and then
uses it to drive ARP, ICMP, UDP, socket operations and virtual time.
Both targets run in memory.

```sh
cargo install cargo-fuzz --locked
cargo fuzz run -s none packets -- -runs=100000
cargo fuzz run -s none stack -- -runs=100000
```

These commands use coverage feedback on stable Rust with sanitizers
disabled. To replay a saved input, replace `-- -runs=100000` with the
path to the file under `fuzz/artifacts/<target>/`.

## Testing UDP in memory

The [UDP integration tests](crates/barewire/tests/udp.rs) connect two stacks
over a direct link and a simulated IPv4 router. They use virtual time to
drop an ARP reply, wait for a retry and check that other traffic still
flows. Both hosts compare the received addresses, ports and payload bytes.

The [allocation test](tools/barewire-memory/tests/memory/udp_exchange.rs)
fails each allocation in a request and reply in turn. It checks recovery
on the same two stacks, including retries by the application.

```sh
cargo test --locked -p barewire --test udp
cargo test --locked -p barewire-memory --test memory udp_exchange
```

## Testing UDP against Linux

Run [`scripts/test-linux-udp.sh`](scripts/test-linux-udp.sh) to exchange
datagrams between barewire and Linux UDP sockets over TAP. The tests
cover all unfragmented payload sizes at five MTUs, concurrent sockets,
ARP retries, checksums, queue limits and an off-link destination.

The script needs Linux with unprivileged user namespaces, `/dev/net/tun`,
`unshare`, `mount` and `ip`. It creates private network and mount namespaces.
The TAP devices disappear on exit. These tests are skipped by the regular
`cargo test` run.

## License

Apache-2.0
