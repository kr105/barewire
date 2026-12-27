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
| A process on a TAP or TUN interface, such as a VPN client | the stack and the Linux glue | its application |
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
loop. barewire ships the glue for Linux, for TAP, TUN and `AF_XDP`; an
operating system writes its own. Glue is the only place for `std`, system
calls and `unsafe`.

## Crates

| Crate | Piece | Builds on |
|---|---|---|
| `barewire-packet` | the packet formats | `core` |
| `barewire` | the stack | `core` and `alloc` |
| `barewire-dhcp` | a DHCP client | the stack |
| `barewire-linux` | what the Linux glue shares | `std` |
| `barewire-tap` | the glue for TAP and TUN | `std` |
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
| | the link-layer multicast addresses each interface has to receive |
| | the addresses that another host also uses |

Configuration is an input like the others. Which interfaces, addresses and
routes exist is decided outside, and can change while the stack runs: the
stack looks a route up, it does not choose it. A route can name several
gateways in order, and the stack uses the first that answers, as only the
stack knows which neighbors answer. Only
[how a card spreads flows](#one-instance-one-thread) is fixed, for as long
as its interface exists.

What follows:

- **The same inputs give the same outputs.** A test, a simulation on virtual
  time and a replayed capture all run without a network, and can be repeated
  exactly.
- **Nothing is global or static**, so a process can hold any number of
  instances.
- **Any source of frames fits**, because the stack knows none of them.
- **What the stack does not handle stays possible on the link.** The
  integrator sees every frame before the stack and can send its own, so a
  protocol of the link that the stack does not handle, such as LLDP, is an
  application of the integrator, built on the packet formats. Above IP, a
  protocol needs the stack's routes and neighbors, so it goes through one
  of the stack's sockets.
- **DHCP works on both sides.** Before a host has an address, its DHCP
  client sends and receives frames of its own; once it has one, it renews
  through a UDP socket, which reaches the server through the stack's routes
  and neighbors. Almost every host needs it, so barewire ships a client,
  and the packet formats include its messages. It does no I/O either: the
  integrator hands it frames and the time, and gives the stack the address
  and the routes the client obtains.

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
  segments, but it is never spread over several buffers. On `AF_XDP`,
  which joins and splits no segments, it means that a jumbo frame needs
  chunks that large, backed by huge pages.
- **Receiving does not send.** A received frame only changes state; frames
  go out when the device has room. So the loop works in batches: receive
  several, send several, tell the card once. Each turn handles a bounded
  number, so neither side starves the other.
- **Nothing happens between turns.** One is due when a frame arrives, when
  the time the stack gave comes, when a full device has room again, and
  after using a socket, if the stack says there is something to send.
- **A reply that belongs to no connection waits in a slot.** An ARP reply,
  an echo reply, an ICMP error or a reset needs bytes of the frame that
  asked for it, so the stack copies what it needs into one of a few slots
  its interface reserves. Replies leave in the order they become ready.
  A reply must fit the MTU and have a slot. An acknowledgement or an ARP
  request needs no slot. The stack builds it from the connection's or
  neighbor's state when the device has room.
- **Packets share an ARP lookup per interface and next hop.** While the
  MAC is unknown, each socket keeps its accepted UDP datagrams. The
  interface keeps the latest echo reply for that hop
  ([RFC 1122, section 2.3.2.2](https://www.rfc-editor.org/rfc/rfc1122.html#section-2.3.2.2))
  and leaves the last free slot for a ready reply, including an ARP
  reply. Learning the MAC completes the echo's Ethernet header. If the
  lookup expires, the stack finds the affected sends by next hop and
  releases their buffers along with the pending echo. Closing a socket
  or changing routes cancels the lookup once its last waiting packet
  is gone. A canceled request can yield its slot immediately while still
  limiting retries to the same neighbor for one second.
- **The caller supplies the time.** `receive` and `transmit` run ARP
  timers on all interfaces before handling frames. This frees expired
  packets before an application can enqueue a response to an incoming
  datagram. After an idle period, `advance_time` updates the clock and
  runs the same timers without requiring a frame or a transmit buffer.
- **An interface drops its queued replies when its addresses or routes
  change.** A reply may use an old source address or gateway. When an
  address first becomes local, every interface drops its queue because
  any of them could have used that address as a destination or gateway.
  Few replies wait at any time and a lost one is asked for again, so the
  stack does not check which are still good. Reapplying the same
  configuration leaves the queues intact. For UDP sends the stack checks
  the route again using the socket's binding. It discards a send if the
  selected interface, source or next hop changes. Reconfiguring an
  interface itself discards all sends on that interface.
- **Ready UDP sockets take turns on each interface.** A socket gets one
  datagram per turn, even if it uses several next hops or shares a gateway
  with other sockets. Each socket sends in order per hop. Resolving ARP
  makes the waiting datagrams ready without allocating. A queued datagram
  keeps its neighbor in the table and uses the current MAC when the
  device lends a buffer.
  The stack writes the Ethernet, IPv4 and UDP headers there and computes
  both checksums using the packet's endpoints, even through a gateway.
- **Replies do not hold back the rest.** UDP alternates with replies and
  ARP requests whenever both have work. At most four replies precede a
  due ARP request. ARP requests leave in deadline order, whether first
  requests or retries. When only one kind of frame is ready, it can use
  every buffer.

## One instance, one thread

An instance belongs to one thread at a time. It has no locks and no atomics.
It can move to another thread, and cannot be shared.

More cores means more instances, each reading its own queues of the cards.
A card spreads flows over its queues by a hash of their addresses and
ports. Instances share no memory. When an interface is added, it is told
how its card spreads flows, as a table from hashes to instances, and that
does not change while the interface exists: a card that spread flows
another way would deliver open connections to instances that do not hold
them. The integrator sets it on the card, or reads it from the card; a
card that allows neither leaves it unknown.

- **A connection is born where its packets arrive.** One that arrives
  belongs to the instance that receives it. One that is opened picks its
  local port so that the hash brings the answers back to the instance
  that opened it, so two instances never pick the same connection.
- **When the hash is unknown, the port tells.** Each instance opens
  connections only from a share of the ports that is its own, such as
  every Nth port with N instances. The answers land anywhere, and the
  instance that receives one passes it on by its port. An echo socket uses
  its identifier as a port.
- **What arrives at the wrong instance is passed on.** An ICMP error is
  spread by its addresses alone, but belongs to the connection it quotes.
  For each received frame the instance says whether it belongs here, to
  another instance, or to all of them, and the integrator passes it on.
  What has nothing to tell its instance by, such as an error about a
  connection that arrived through a card whose hash is unknown, goes to
  all of them.
- **Every instance learns the neighbors.** An ARP, NDP or MLD frame goes
  to all of them: the instance that received it replies, and the ones it
  was passed to only learn from it. They all have the same addresses, so
  one reply serves them all.
- **What waits for any peer is in every instance.** A listening socket, or
  a UDP socket bound without a peer, has a copy in each instance, and the
  application reads them all. What belongs to no connection is handled
  where it lands, such as an echo request, or a connection arriving at a
  listening socket.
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

- **Connections and table entries own their state.** They reserve it on
  creation and release it on close. Socket buffers grow as data arrives
  and return space when data is read or acknowledged. Reassembly draws
  on the same memory budget as socket buffers.
- **Interfaces reserve reply slots when configured.** UDP sockets start
  with empty queues. Each direction limits payload bytes and datagrams.
  The instance also limits both totals across all UDP queues, so even
  empty datagrams and sends waiting for ARP have a bound.
- **UDP slots return to a shared pool.** Reading, transmitting, discarding
  or closing releases space for other sockets. The stack reuses payload
  allocations within the shared byte budget. Under pressure it releases
  cached buffers and visits only live slots with spare capacity for
  compaction. Lowering the budget preserves accepted data. As slots are
  released, the pool returns allocations above the budget. A borrowed
  payload stays valid until the caller returns to the stack. Queue
  metadata and allocator overhead are separate from the payload budget.
- **Lookups do not grow with the tables.** Finding a connection or a
  neighbor is a hash lookup, and a timer costs the same with ten connections
  or a million.
- **Learning a neighbor cannot interrupt a pending ARP request.** The stack
  keeps using a known MAC while it checks it again.
- **Everything has a limit**, set while running and changeable: every table,
  every queue, each socket on its own, so a slow one cannot take from the
  rest, and the buffers of all the sockets together. Past a limit the stack
  refuses or drops, as early as it can.
- **Every drop is counted**, by reason, so a pending ARP request, a full
  table and a lack of memory can be told apart.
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
- **UDP queues whole datagrams.** Each send selects its source, destination
  and interface before copying the payload. A send to an explicit destination
  leaves the socket's peer unchanged. Changing the peer affects future
  calls and leaves both queues intact.
- **UDP readiness is available by handle or by event.** A receive queue
  signals when it becomes readable. After a queue limit refuses a send,
  the socket signals when the payload fits again. Readers have a ready
  list. A writer waits for space on its own socket before joining a
  min-heap ordered by payload size. The smallest request tells the stack
  whether any writer can use the available shared space. A single event
  can report both directions.
- **Closing does not wait.** Closing a UDP socket releases its binding and
  returns both queues' buffers to the stack. For TCP the stack sends what
  is left, ends the connection on its own and frees it.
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

For IPv4 unicast, a socket bound to a specific address can send only through
interfaces that own it. An echo reply stays on the interface that received
the request. Among the eligible interfaces the longest matching prefix wins.
For that prefix, a connected network takes precedence over an explicit route,
then the interface added first wins. A gateway must be reachable directly on
its own link. If no entry for the winning prefix can be used, the lookup
fails without trying a shorter prefix, even when the interface has lost
its last address.

No interface treats an address of the stack as a remote destination.
A connected network with a prefix shorter than /31 reserves its first
and last addresses only on its own link. Another interface with a route
for the same prefix may still reach those addresses.

When the socket leaves the source unspecified, the stack uses the address
it would use to ask for the next hop with ARP. This is the oldest address
of the connected network, or the oldest address of the interface for an
explicit on-link route.

An interface is of one of two kinds. An Ethernet interface has a MAC
address and neighbors, found with ARP and NDP. An IP interface has no link
layer: its frames are bare IP packets, as a TUN device carries them.

The loopback is an IP interface with no device: what it sends, the
integrator gives back as received. Each instance has its own, for what the
instance sends to a loopback address or to one of its own, so it alone
takes packets for any address of its instance.

Choosing addresses is configuration, and happens outside: DHCP, router
advertisements, and checking that an address is free before it is given
to the stack. Whoever checks an IPv6 address also sends, with frames of
its own, the MLD report that lets the answer reach it.

Taking part in the link with the addresses it has belongs to the stack:
answering neighbors, and for each IPv6 address joining the multicast
groups it needs, with the MLD reports that make switches deliver neighbor
solicitations. The stack says which link-layer multicast addresses each
interface has to receive, so that the integrator lets them through the
card.

Another host that uses one of the stack's addresses is a conflict: the
stack says so, and defends the address with an announcement at most once
every 10 seconds. Giving the address up is decided outside, as choosing
it was.

TCP is the one servers run today: window scaling, selective
acknowledgements, timestamps, and current loss recovery and congestion
control. The aim is complete, not minimal: what makes real connections
faster, and current hosts already do, belongs.

What the network says about a path stays with the connection it is about.
TCP keeps the path MTU of each connection, and probes for it when the
messages that would report it do not arrive. The stack keeps no cache of
destinations: over IPv4 a UDP datagram goes without the don't fragment
flag, so routers can split it, and over IPv6 the stack splits what exceeds
1280 bytes, which every IPv6 link carries. Redirects are ignored, and
counted: the router that sends one forwards the packet anyway.

## The network is hostile

- **No received byte can cause a panic.** A view checks its length when it
  is built, and the stack checks every value before trusting it.
- **Limits bound what a peer can make the stack remember.**
- **An ICMP error is believed only by the connection it quotes**, and only
  if it quotes data that connection has in flight, so a forged one cannot
  shrink or end another.
- **ICMP errors and TCP challenge acknowledgements have a rate**: each
  instance draws them from a budget that refills with time, set like any
  other limit, so a flood cannot make the stack send them without end.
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
- Multicast groups beyond the ones its own addresses need, IGMP, and IPv4
  broadcasts to applications. Not for now.
- Links other than Ethernet and bare IP.
- The POSIX sockets API (`socket`, `recv`, file descriptors) in the stack
  itself, or running existing programs over barewire unchanged. An adapter
  outside the stack can offer it.
- Frames spread over several buffers, or that outlive the call that lends
  them.
- The stack's protocols offered as separate pieces.
