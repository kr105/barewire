# Architecture

How barewire is designed, and why. This is a guide for making decisions, not
a plan: it describes the design, not the state of the code or the order in
which it gets built.

## What barewire is

A network stack, as a library, for complete machines: a heap, 64 bits,
several cores, and network cards with several queues and offloads.

The same code has to serve all of these, and the list is not closed:

| Who | Takes from barewire | Brings |
|---|---|---|
| A pcap reader, or any tool that only looks at packets | the packet formats | everything else |
| A traffic simulator | the formats, and one stack per simulated host | virtual time, and the links between hosts |
| A process on a TAP interface | the stack and the Linux glue | its application |
| A process on `AF_XDP` | the stack, one per queue, and the Linux glue | its application |
| A bare-metal operating system | the stack, one or one per core | drivers, a clock, scheduling, system calls |

A decision is good when it holds for every row.

## Two pieces

- **The packet formats.** Views over bytes: fields are read and written in
  place, and nothing is copied or allocated. `no_std`, without `alloc`. They
  are useful alone.
- **The stack.** One instance holds its interfaces, neighbors, routes and
  sockets. `no_std` with `alloc`. It is one closed piece: its protocols are
  not offered one by one.

The protocols stay together because they depend on each other in both
directions: IP needs neighbors, and an ICMP error has to reach a TCP
connection. Every boundary between them would become a promise to keep.
Closed, the inside can be rewritten without breaking anyone.

Around the stack goes the **platform glue**: the device, the clock and the
loop. barewire ships the glue for Linux, for TAP and `AF_XDP`; an operating
system writes its own. Glue is the only place for `std`, system calls and
`unsafe`.

## Crates

| Crate | Piece | Builds on |
|---|---|---|
| `barewire-packet` | the packet formats | `core` |
| `barewire` | the stack | `core` and `alloc` |
| `barewire-dhcp` | a DHCP client | `core` and `alloc` |
| `barewire-linux` | what the Linux glue shares | `std` |
| `barewire-tap` | the glue for TAP | `std` |
| `barewire-xdp` | the glue for `AF_XDP` | `std` |

A crate depends only on crates above it in the table. The stack re-exports
the packet formats, so an integrator uses the version the stack was built
with. `unsafe` is forbidden in the packet formats, the stack and the DHCP
client; a glue crate allows it only where a system call has no safe wrapper.

## The stack does no I/O

The stack is a state machine. It never touches a device, a clock, a thread
or a source of randomness: the integrator, whoever puts the stack to work,
owns the loop and hands it everything.

| In | Out |
|---|---|
| received frames, the interface of each, and whether another instance passed it on | frames to send, per interface |
| the current time, a monotonic value | the time it next needs to be called, and whether there is something to send |
| a secret random seed, when it is created | which sockets changed |
| socket operations | counters |
| configuration | for each received frame, whether it belongs here, to another instance or to all |

Configuration is an input like the others. Which interfaces, addresses and
routes exist is decided outside, and can change while the stack runs: the
stack looks a route up, it does not choose it. Only
[how the card spreads flows](#one-instance-one-thread) is fixed for the
life of an instance.

What follows:

- **The same inputs give the same outputs.** A test, a simulation on virtual
  time and a replayed capture all run without a network, and can be repeated
  exactly.
- **Nothing is global or static**, so a process can hold any number of
  instances.
- **Any source of frames fits**, because the stack knows none of them.
- **What the stack does not handle stays possible.** The integrator sees
  every frame before the stack and can send its own, so a protocol the
  stack does not handle, such as LLDP, is an application of the integrator,
  built on the packet formats. DHCP is one too, but almost every host needs
  it, so barewire ships a client. It does no I/O either.

## Frames are lent

A frame is one contiguous run of bytes that the device lends for the length
of a call, with a little metadata. The stack is not generic over the device:
it sees slices.

```rust
// One turn of the loop: the shape, not an API
let now = clock.now();
for frame in device.received(BATCH) {
    stack.receive(now, interface, frame.bytes, frame.meta);
}
for buffer in device.free_buffers(BATCH) {
    match stack.transmit(now, interface, buffer.bytes) {
        Some(sent) => device.send(buffer, sent),
        None => break,
    }
}
device.flush();
wait(stack.next_deadline(), &device);
```

- **Headers are read and written in place.**
- **The stack copies data once in each direction**, at the socket: on the
  way in, from the frame to the socket's buffer; on the way out, from the
  socket's buffer to a buffer the device lends. An application that uses the
  socket's buffer in place adds no copy; an operating system adds one,
  between that buffer and the process. In exchange no layer has to know a
  buffer type, nothing is owned by two parties, and a slow application
  cannot hold the card's buffers.
- **TCP rebuilds segments from the socket's buffer**, where data stays until
  it is acknowledged, so a device buffer is free as soon as it is sent.
- **Offloads are metadata.** The metadata says what the device already did
  or still has to do: a checksum verified or left to compute, the segment
  size when one frame carries several segments, the hash of the flow. The
  device states what it can do when its interface is created. With no
  offloads the metadata is empty and the stack does the work.
- **A frame can be larger than the MTU**, when the device joins or splits
  segments, but it is never spread over several buffers.
- **Receiving does not send.** A received frame only changes state; frames
  go out when the device has room. So the loop works in batches: receive
  several, send several, tell the card once. Each turn handles a bounded
  number, so neither side starves the other.
- **Nothing happens between turns.** One is due when a frame arrives, when
  the time the stack gave comes, when a full device has room again, and
  after using a socket, if the stack says there is something to send.
- **A reply that belongs to no connection waits in a slot.** An ARP reply,
  an echo reply, an ICMP error or a reset needs bytes of the frame that
  asked for it, so it is written whole while that frame is lent, into one
  of a few slots its interface reserves. It leaves at the next transmit,
  before anything else. With no free slot, an unknown neighbor or a reply
  larger than the MTU, it is dropped. What belongs to a connection or a
  neighbor, such as an acknowledgement or an ARP request, needs no slot:
  it is built from their state when there is room.

## One instance, one thread

An instance belongs to one thread at a time. It has no locks and no atomics.
It can move to another thread, and cannot be shared.

More cores means more instances: one per queue of the card, which spreads
flows by a hash of their addresses and ports. Instances share no memory.
Each one knows how the card spreads flows, as configuration that does not
change while it runs, so any instance can tell which one owns a
connection: the one the card delivers it to.

- **A connection is born where its packets arrive.** One that arrives
  belongs to the instance that receives it. One that is opened picks its
  local port so that the hash brings the answers back to the instance
  that opened it, so two instances never pick the same connection.
- **What arrives at the wrong instance is passed on.** An ICMP error is
  spread by its addresses alone, but belongs to the connection it quotes.
  For each received frame the instance says whether it belongs here, to
  another instance, or to all of them, and the integrator passes it on.
- **Every instance learns the neighbors.** An ARP or NDP frame goes to all
  of them; the ones it was passed to learn from it and do not reply.
- **What belongs to no connection is handled where it lands**, such as an
  echo request, or a connection arriving at a listening socket, of which
  each instance holds one.
- **A reassembled datagram that belongs to another instance is dropped.**
  Fragments are spread by their addresses, so all of them reach one
  instance. TCP avoids fragments, so this only reaches large UDP
  datagrams.

Addresses and routes reach each instance as configuration, and frames
passed on reach it as input, both carried by the integrator in a way this
guide does not fix. With one instance every frame belongs to it, and none
of this costs anything.

An application on another thread reaches its instance through queues the
integrator owns, or through a lock around the instance. No call blocks, so
the lock is never held while waiting.

## Memory and limits

- **The heap holds what lives as long as a connection or a table entry**,
  reserved when it is created and freed when it closes. Nothing is reserved
  per packet: a datagram being reassembled is an entry of its own table,
  and replies wait in slots reserved with their interface.
- **A socket's buffers take memory only while they hold data.** They start
  empty, grow up to the socket's limit, and give the memory back when the
  data is read or acknowledged, so an idle connection costs only its state.
  The memory comes in blocks that the instance keeps to use again, so this
  does not reach the heap with every packet either.
- **Lookups do not grow with the tables.** Finding a connection or a
  neighbor is a hash lookup, and a timer costs the same with ten connections
  or a million.
- **Everything has a limit**, set while running and changeable: every table,
  every queue, each socket on its own, so a slow one cannot take from the
  rest, and the buffers of all the sockets together. Past a limit the stack
  refuses or drops, as early as it can.
- **Every drop is counted.**
- **Running out of memory is an error, not an abort.** A reservation that
  fails is handled as a limit reached: the operation is refused, or the
  frame dropped, and counted. The caller is told that the connection could
  not be opened. An operating system cannot use a stack that stops the
  machine. Rust's collections abort when memory runs out, so the stack
  grows memory only through a few calls that can fail, and a test fails
  each reservation of a run in turn.

## Applications

A socket is a handle into its instance. Its operations are plain calls on
the instance's thread and never block: they move data between the
application and the socket's buffer, or lend that buffer to be read or
written in place. An operation that cannot be done yet says so, and the
instance says which sockets changed, so the application knows when to try
again without asking each one. A socket can also be asked what it is ready
for.

The operations do what they do in POSIX, so an adapter can offer the POSIX
API with little work. TCP has connect, listen, accept, read, write, shutdown
and close; UDP has bind, connect, send and receive, with or without an
address, and close. ICMP has an echo socket, which sends pings and receives
their replies: doing it outside would take the stack's routes and neighbors.

- **A listening socket keeps listening.** Connections wait in its queue, and
  accepting one takes it out as a new socket.
- **Closing does not wait.** The stack sends what is left, ends the
  connection on its own and frees it.
- **A socket says why its connection ended**: refused, reset, timed out.
- **An old handle is an error**, not a panic.

Blocking calls, `async`, other threads and the POSIX API itself are adapters,
built outside the stack: they add the waiting, the file descriptors and the
error codes. The exact shape of the API is not part of this guide.

## The protocols of a current host

Ethernet, ARP, NDP and MLD, IPv4 and IPv6, ICMP, UDP and TCP. IPv6 stands
level with IPv4.

An address belongs to an interface. A packet for an address of another
interface is dropped, and so is a neighbor's question about it, so the
addresses of one network cannot be reached from another. An address that has
to be reached through several interfaces is added to each of them.

The loopback is an interface with no device and no neighbors: what it sends,
the integrator gives back as received. Each instance has its own, for what
the instance sends to a loopback address or to one of its own, so it alone
takes packets for any address of its instance.

Choosing addresses is configuration, and happens outside: DHCP, router
advertisements, and checking that an address is free before it is given
to the stack. Taking part in the link with the addresses it has belongs
to the stack: answering neighbors, and the MLD reports that make switches
deliver neighbor solicitations.

TCP is the one servers run today: window scaling, selective
acknowledgements, timestamps, and current loss recovery and congestion
control. The aim is complete, not minimal: what makes real connections
faster, and current hosts already do, belongs.

## The network is hostile

- **No received byte can cause a panic.** A view checks its length when it
  is built, and the stack checks every value before trusting it.
- **Limits bound what a peer can make the stack remember.**
- **A flood of connection requests costs no memory.** When half-open
  connections reach their limit, the stack answers with a SYN cookie made
  from its seed instead of remembering the request. A connection born
  that way has window scaling and selective acknowledgements only if the
  peer uses timestamps: the stack writes in its own what the peer offered,
  and the peer sends it back.
- **The seed keeps the stack unpredictable**: initial sequence numbers,
  ephemeral ports, and the hashes of its tables, so nobody can pick
  addresses that collide.
- **`unsafe` stays in the platform glue**, for system calls with no safe
  wrapper, such as mapping the memory of `AF_XDP`.

## Not goals

- Microcontrollers and systems without a heap, which
  [smoltcp](https://github.com/smoltcp-rs/smoltcp) already serves.
- Forwarding between interfaces, as a router or a bridge does. Not for now.
- Links other than Ethernet.
- The POSIX sockets API (`socket`, `recv`, file descriptors) in the stack
  itself, or running existing programs over barewire unchanged. An adapter
  outside the stack can offer it.
- Frames spread over several buffers, or that outlive the call that lends
  them.
- The stack's protocols offered as separate pieces.
