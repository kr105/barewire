//! The stack itself

use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::time::Duration;

use crate::counters::{Counters, DropReason};
use crate::interface::{Interface, InterfaceConfig};
use crate::routes::{AddressChange, Routes};
use crate::{Error, Seed};

mod ipv4;
mod udp;

pub use udp::{UdpDatagram, UdpSocketId};

/// A network stack, with any number of interfaces
///
/// It does no I/O: hand it the frames that arrive with
/// [`receive`](Self::receive), and send the ones that
/// [`transmit`](Self::transmit) writes.
///
/// It has no clock either: it has to be told the time, as how long has passed
/// since some moment, always the same one, such as the start of the program.
/// The time never goes back.
///
/// It handles ARP (RFC 826) and answers pings (RFC 792). [Bound UDP
/// sockets](Self::udp_bind) send and receive datagrams over IPv4 (RFC 768)
pub struct Stack {
    seed: Seed,
    /// Socket operations take place at the last time supplied by the caller
    now: Duration,
    interfaces: Vec<Interface>,
    routes: Routes,
    udp: udp::Sockets,
}

/// An interface of a [`Stack`], as [`Stack::add_interface`] returns it
///
/// It means nothing to another stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfaceId(pub(crate) usize);

/// What the stack did with a frame it received
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// It handled the frame
    Handled,
    /// It dropped the frame
    Dropped(DropReason),
}

impl Stack {
    /// Creates a stack without interfaces
    ///
    /// The seed has to be random and secret
    #[must_use]
    pub const fn new(seed: [u8; 16]) -> Self {
        let seed = Seed(seed);
        Self {
            seed,
            now: Duration::ZERO,
            interfaces: Vec::new(),
            routes: Routes::new(seed),
            udp: udp::Sockets::new(seed),
        }
    }

    /// Updates the time for socket operations and processes ARP timers on all interfaces
    ///
    /// [`receive`](Self::receive) and [`transmit`](Self::transmit) do this
    /// automatically. Call it before sending after an idle period so the
    /// stack can use the current age of cached neighbors
    pub fn advance_time(&mut self, now: Duration) {
        // Only at the clock limit can an ARP response interval end as it starts
        if now == self.now && now != Duration::MAX {
            return;
        }
        self.now = now;
        // A receive turn can enqueue a new send before the next transmit
        // turn, even on a different interface from the one that received it
        for (index, interface) in self.interfaces.iter_mut().enumerate() {
            interface.advance_time(now, |ip| self.udp.expire(InterfaceId(index), ip));
        }
    }

    /// Adds an interface, without addresses, reserving all the memory that its
    /// replies use
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidMtu`] if the [`mtu`](InterfaceConfig::mtu) is too
    /// small for IPv4 or [`Error::OutOfMemory`] if there is not enough memory.
    /// Nothing is added on error
    pub fn add_interface(&mut self, config: InterfaceConfig) -> Result<InterfaceId, Error> {
        let interface = Interface::new(config, self.seed)?;
        self.interfaces.try_reserve_exact(1).map_err(|_| Error::OutOfMemory)?;
        self.routes.add_interface()?;
        let id = InterfaceId(self.interfaces.len());
        self.interfaces.push(interface);
        Ok(id)
    }

    /// Changes the configuration of an interface, which keeps its addresses and
    /// its routes
    ///
    /// A change drops replies and UDP sends on this interface, cancels unresolved
    /// lookups and keeps the known neighbors that fit. Repeating the configuration
    /// changes nothing
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface,
    /// [`Error::InvalidMtu`] if the [`mtu`](InterfaceConfig::mtu) is too small
    /// for IPv4 or [`Error::OutOfMemory`] if there is not enough memory.
    /// Nothing changes on error
    pub fn configure_interface(&mut self, id: InterfaceId, config: InterfaceConfig) -> Result<(), Error> {
        let interface = self.interfaces.get_mut(id.0).ok_or(Error::UnknownInterface)?;
        if interface.configure(config)? {
            self.udp.discard_sends(
                |_, route, _| route.interface == id,
                |route, last| interface.udp_invalidated(route.next_hop, last),
            );
        }
        Ok(())
    }

    /// Adds an address to an interface
    ///
    /// The first `prefix_len` bits of the address are the ones of its network:
    /// the hosts that start with them can be reached without a router. An
    /// address that the interface already has gets the new prefix.
    ///
    /// An interface only answers for its own addresses: what arrives for an
    /// address of another is dropped, as in the Strong ES Model (RFC 1122,
    /// section 3.3.4.2). To answer on several interfaces, add the address to
    /// each. No interface takes it for another host's address either: what
    /// arrives from it is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPrefix`] if `prefix_len` is 0 or greater than 32,
    /// [`Error::InvalidAddress`] if `ip` cannot be a host's address in its
    /// network, [`Error::OutOfMemory`] if there is not enough memory, and
    /// [`Error::UnknownInterface`] if the stack has no such interface. Nothing
    /// changes.
    pub fn add_address(&mut self, id: InterfaceId, ip: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        let change = self.routes.add_address(id, ip, prefix_len)?;
        if change == AddressChange::Unchanged {
            return Ok(());
        }

        self.routes_changed(id);
        if change == AddressChange::BecameLocal {
            self.notify_other_interfaces(id, ip);
        }
        Ok(())
    }

    /// Invalidates replies on the changed link and sends whose selected
    /// route changed, even if a better route appeared on another interface
    fn routes_changed(&mut self, id: InterfaceId) {
        self.udp.discard_sends(
            |local, route, destination| self.routes.lookup(local, destination, None) != Some(route),
            |route, last| self.interfaces[route.interface.0].udp_invalidated(route.next_hop, last),
        );
        self.interfaces[id.0].routes_changed(self.routes.of(id), |ip| self.udp.has_sends(id, ip));
    }

    /// Tells the other interfaces that `ip` is now the stack's, as they may have
    /// used it as a destination or gateway
    fn notify_other_interfaces(&mut self, owner: InterfaceId, ip: Ipv4Addr) {
        for (index, other) in self.interfaces.iter_mut().enumerate() {
            if index != owner.0 {
                other.address_became_local(ip, |hop| self.udp.has_sends(InterfaceId(index), hop));
            }
        }
    }

    /// Removes an address from an interface, if it has it
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn remove_address(&mut self, id: InterfaceId, ip: Ipv4Addr) -> Result<(), Error> {
        self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        if self.routes.remove_address(id, ip) {
            self.routes_changed(id);
        }
        Ok(())
    }

    /// Adds a route to an interface, or replaces its route for that prefix
    ///
    /// Packets for `network` go through `gateway`, or directly on the link from
    /// the interface's oldest address if `gateway` is `None` (RFC 1122, section
    /// 3.3.1.2). The longest prefix wins (RFC 4632, section 5.1), and a
    /// connected network wins over a route with the same prefix.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPrefix`] if `prefix_len` is greater than 32 or
    /// `network` has bits past it, [`Error::OutOfMemory`] if there is not
    /// enough memory, and [`Error::UnknownInterface`] if the stack has no such
    /// interface. Nothing changes.
    pub fn add_route(
        &mut self,
        id: InterfaceId,
        network: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        if self.routes.add_route(id, network, prefix_len, gateway)? {
            self.routes_changed(id);
        }
        Ok(())
    }

    /// Removes a route from an interface, if it has it
    ///
    /// The network of an address is not removed here: it goes with the address.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPrefix`] if `prefix_len` is greater than 32 or
    /// `network` has bits past it, and [`Error::UnknownInterface`] if the stack
    /// has no such interface.
    pub fn remove_route(&mut self, id: InterfaceId, network: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        if self.routes.remove_route(id, network, prefix_len)? {
            self.routes_changed(id);
        }
        Ok(())
    }

    /// Handles a frame that arrived now through an interface
    ///
    /// If the frame asks for a reply, the reply waits for
    /// [`transmit`](Self::transmit), in one of the interface's
    /// [`reply_slots`](InterfaceConfig::reply_slots). While ARP resolves a
    /// next hop, the interface keeps only its latest echo reply. Drops
    /// are recorded in the interface's [`counters`](Self::counters)
    ///
    /// An accepted UDP datagram waits in its socket's queue until
    /// [`udp_recv`](Self::udp_recv) reads it or the socket closes
    ///
    /// Changing an interface's addresses or routes drops its queued replies.
    /// When an address first becomes local, all interfaces drop their queued
    /// replies. Repeating the same configuration leaves the queues intact
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn receive(&mut self, now: Duration, id: InterfaceId, frame: &[u8]) -> Result<Received, Error> {
        self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        self.advance_time(now);
        let incoming = self.interfaces[id.0].receive(now, self.routes.of(id), frame, |ip| self.udp.has_sends(id, ip));
        let handled = match incoming {
            Ok(Some(packet)) => self.receive_ipv4(now, id, packet),
            Ok(None) => Ok(()),
            Err(reason) => Err(reason),
        };
        Ok(self.interfaces[id.0].count_received(handled))
    }

    /// Writes the next frame to send now through an interface at the start of
    /// `buffer`, and returns its length
    ///
    /// Ready UDP datagrams alternate with replies and ARP requests. At most
    /// four replies precede a due ARP request. UDP sends to the same next hop
    /// leave in order. Other hops can transmit while one waits for ARP
    ///
    /// Returns `Ok(None)` if there is nothing to send. A buffer that fits the
    /// Ethernet header and the [`mtu`](InterfaceConfig::mtu) fits any frame:
    /// one that does not fit is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn transmit(&mut self, now: Duration, id: InterfaceId, buffer: &mut [u8]) -> Result<Option<usize>, Error> {
        self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        self.advance_time(now);
        let interface = &mut self.interfaces[id.0];
        loop {
            let result = if let Some(control) = interface.transmit_control(now, self.routes.of(id), buffer) {
                control
            } else if let Some((ip, mac)) = interface.next_udp(now) {
                let Some((datagram, last)) = self.udp.take_send(id, ip) else {
                    interface.udp_drained(ip);
                    continue;
                };
                if last {
                    interface.udp_drained(ip);
                }
                ipv4::write_udp(interface, buffer, mac, datagram)
            } else {
                return Ok(None);
            };
            if let Some(len) = interface.count_transmit(result) {
                return Ok(Some(len));
            }
        }
    }

    /// Returns when to call [`transmit`](Self::transmit) next, on every
    /// interface, even if no frame arrives before
    ///
    /// A time that has already come means now. An ARP timer can expire
    /// without producing a frame. Returns `None` if no work is scheduled
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        let deadlines = self.interfaces.iter().filter_map(Interface::next_deadline);
        deadlines.min()
    }

    /// Returns what an interface has counted
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn counters(&self, id: InterfaceId) -> Result<&Counters, Error> {
        let interface = self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        Ok(interface.counters())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Drops;
    use alloc::vec;
    use core::time::Duration;

    use barewire_packet::arp::{self, Operation};
    use barewire_packet::ethernet::{self, EtherType, Frame};
    use barewire_packet::icmpv4::{self, MessageType};
    use barewire_packet::{IpProtocol, MacAddress, ipv4};

    mod routes;
    mod udp;

    const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x02]);
    const IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
    const PEER_MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x01]);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
    const CONFIG: InterfaceConfig = InterfaceConfig {
        mac: MAC,
        mtu: 1500,
        reply_slots: 8,
        max_neighbors: 8,
        confirm_neighbors_after: Duration::from_secs(30),
    };
    const SECOND: Duration = Duration::from_secs(1);

    /// The peer asks for the stack's MAC
    #[rustfmt::skip]
    const ARP_REQUEST: [u8; 42] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet source
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, // Ethernet and IPv4, address lengths
        0x00, 0x01, // request
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 10, 77, 0, 1, // sender
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, 77, 0, 2, // target
    ];
    /// The stack asks for the peer's MAC
    #[rustfmt::skip]
    const ASK: [u8; 42] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet source
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, // Ethernet and IPv4, address lengths
        0x00, 0x01, // request
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 10, 77, 0, 2, // sender
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, 77, 0, 1, // target
    ];
    #[rustfmt::skip]
    const ARP_REPLY: [u8; 42] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet source
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, // Ethernet and IPv4, address lengths
        0x00, 0x02, // reply
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 10, 77, 0, 2, // sender
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 10, 77, 0, 1, // target
    ];
    /// A ping with IP options, an odd number of data bytes and Ethernet padding
    #[rustfmt::skip]
    const ECHO_REQUEST: [u8; 60] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet source
        0x08, 0x00, // IPv4
        0x46, 0x00, 0x00, 0x29, // version 4, IHL 6, DSCP/ECN 0, total length 41
        0x1c, 0x46, 0x00, 0x00, // identification, no flags, offset 0
        0x3f, 0x01, 0x47, 0xf1, // TTL 63, ICMP, checksum
        10, 77, 0, 1, // source
        10, 77, 0, 2, // destination
        0x01, 0x01, 0x01, 0x00, // options: three no-operations, end
        0x08, 0x00, 0x06, 0x34, // echo request, code 0, checksum
        0x12, 0x34, 0x00, 0x02, // identifier, sequence number 2
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', b'!', // data
        0xa5, 0x00, 0x00, 0x00, 0x00, // padding, not all zero
    ];
    #[rustfmt::skip]
    const ECHO_REPLY: [u8; 51] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet source
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x25, // version 4, IHL 5, DSCP/ECN 0, total length 37
        0x00, 0x00, 0x40, 0x00, // identification 0, DF, offset 0
        0x40, 0x01, 0x26, 0x3c, // TTL 64, ICMP, checksum
        10, 77, 0, 2, // source
        10, 77, 0, 1, // destination
        0x00, 0x00, 0x0e, 0x34, // echo reply, code 0, checksum
        0x12, 0x34, 0x00, 0x02, // identifier, sequence number 2
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', b'!', // data
    ];

    /// A stack with one interface, which has `IP`
    fn new_stack(config: InterfaceConfig) -> (Stack, InterfaceId) {
        let mut stack = Stack::new([0; 16]);
        let interface = stack.add_interface(config).unwrap();
        stack.add_address(interface, IP, 24).unwrap();
        (stack, interface)
    }

    /// A stack that knows the peer since the start
    fn stack_with_peer(config: InterfaceConfig) -> (Stack, InterfaceId) {
        let (mut stack, interface) = new_stack(config);
        receive(&mut stack, interface, &ARP_REQUEST);
        transmit(&mut stack, interface);
        (stack, interface)
    }

    /// What an interface does with a frame that arrives at a time
    fn receive_at(now: Duration, stack: &mut Stack, interface: InterfaceId, frame: &[u8]) -> Received {
        stack.receive(now, interface, frame).unwrap()
    }

    /// What an interface does with a frame that arrives at the start
    fn receive(stack: &mut Stack, interface: InterfaceId, frame: &[u8]) -> Received {
        receive_at(Duration::ZERO, stack, interface, frame)
    }

    /// The next frame that an interface sends at a time
    fn transmit_at(now: Duration, stack: &mut Stack, interface: InterfaceId) -> Option<Vec<u8>> {
        let mut buffer = vec![0xaa; 16_384]; // a device does not clear what it lends
        let len = stack.transmit(now, interface, &mut buffer).unwrap()?;
        buffer.truncate(len);
        Some(buffer)
    }

    /// The next frame that an interface sends at the start
    fn transmit(stack: &mut Stack, interface: InterfaceId) -> Option<Vec<u8>> {
        transmit_at(Duration::ZERO, stack, interface)
    }

    /// What a stack that knows the peer sends after receiving `frame`
    fn reply_to(frame: &[u8]) -> Option<Vec<u8>> {
        let (mut stack, interface) = stack_with_peer(CONFIG);
        receive(&mut stack, interface, frame);
        let reply = transmit(&mut stack, interface);
        assert_eq!(transmit(&mut stack, interface), None); // a reply leaves only once
        reply
    }

    /// An ARP packet, sent to everyone
    fn arp(operation: Operation, mac: MacAddress, ip: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
        let mut bytes = vec![0; ethernet::HEADER_LEN + arp::LEN];
        let mut frame = Frame::new(&mut bytes[..]).unwrap();
        frame.set_destination(MacAddress::BROADCAST);
        frame.set_source(mac);
        frame.set_ethertype(EtherType::ARP);
        let mut packet = arp::Packet::new(frame.payload_mut()).unwrap();
        packet.set_ethernet_ipv4();
        packet.set_operation(operation);
        packet.set_sender_mac(mac);
        packet.set_sender_ip(ip);
        packet.set_target_ip(target);
        bytes
    }

    /// A ping from the peer with `data_len` bytes of data
    fn ping(sequence: u16, data_len: usize) -> Vec<u8> {
        let message_len = icmpv4::HEADER_LEN + data_len;
        let mut bytes = vec![0; ethernet::HEADER_LEN + ipv4::MIN_HEADER_LEN + message_len];
        let mut frame = Frame::new(&mut bytes[..]).unwrap();
        frame.set_destination(MAC);
        frame.set_source(PEER_MAC);
        frame.set_ethertype(EtherType::IPV4);
        let mut packet = ipv4::Packet::init(frame.payload_mut()).unwrap();
        packet.set_ttl(63);
        packet.set_protocol(IpProtocol::ICMP);
        packet.set_source(PEER_IP);
        packet.set_destination(IP);
        packet.fill_checksum();
        let mut message = icmpv4::Message::init(packet.payload_mut()).unwrap();
        message.set_message_type(MessageType::ECHO_REQUEST);
        message.set_echo_sequence(sequence);
        message.fill_checksum();
        bytes
    }

    /// `ECHO_REQUEST`, from another address
    fn ping_from(ip: Ipv4Addr) -> [u8; 60] {
        let mut bytes = ECHO_REQUEST;
        let mut packet = ipv4::Packet::new(&mut bytes[ethernet::HEADER_LEN..]).unwrap();
        packet.set_source(ip);
        packet.fill_checksum();
        bytes
    }

    #[test]
    fn answers_arp_requests() {
        assert_eq!(reply_to(&ARP_REQUEST).unwrap(), ARP_REPLY);

        // Linux asks again without broadcast, to check a MAC it already knows
        let mut unicast = ARP_REQUEST;
        unicast[..6].copy_from_slice(&MAC.0);
        assert_eq!(reply_to(&unicast).unwrap(), ARP_REPLY);

        // a host asks from 0.0.0.0 to check that the address is free (RFC 5227)
        let mut probe = ARP_REQUEST;
        probe[28..32].fill(0);
        assert!(reply_to(&probe).is_some());
    }

    #[test]
    fn answers_pings() {
        let (mut stack, interface) = new_stack(CONFIG);
        let received = receive(&mut stack, interface, &ARP_REQUEST);
        assert_eq!(received, Received::Handled);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ARP_REPLY);

        // the request said who the peer is, so the stack does not have to ask
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ECHO_REPLY);
    }

    type Edit<T> = fn(&mut T);
    type PacketEdit = fn(&mut ipv4::Packet<&mut [u8]>);

    /// Checks that a new stack does not answer `frame`, and that it counts what
    /// `count` does
    fn assert_dropped(frame: &[u8], count: Edit<Drops>, case: usize) {
        let mut drops = Drops::default();
        count(&mut drops);
        let (mut stack, interface) = new_stack(CONFIG);
        let received = receive(&mut stack, interface, frame);
        assert_eq!(transmit(&mut stack, interface), None, "case {case}");
        // the reason it gives is the one it counts
        let Received::Dropped(reason) = received else {
            panic!("case {case}: {received:?}");
        };
        let mut counted = Counters::default();
        counted.count_drop(reason);
        assert_eq!(counted.drops, drops, "case {case}");
        let counters = Counters {
            received: 1,
            drops,
            ..Counters::default()
        };
        assert_eq!(stack.counters(interface), Ok(&counters), "case {case}");
    }

    #[test]
    fn ignores_arp_it_must_not_answer() {
        #[rustfmt::skip]
        let cases: [(Edit<Drops>, Edit<[u8; 42]>); 7] = [
            (|drops| drops.not_for_us = 1, |bytes| bytes[..6].copy_from_slice(&PEER_MAC.0)), // to another MAC
            (|drops| drops.not_for_us = 1, |bytes| bytes[41] = 3), // for another IP
            (|drops| drops.bad_source = 1, |bytes| bytes[22..28].fill(0xff)), // from the broadcast MAC
            (|drops| drops.unsupported = 1, |bytes| bytes[15] = 6), // not Ethernet
            (|drops| drops.unsupported = 1, |bytes| bytes[21] = 3), // not a request or a reply
            (|drops| drops.unsolicited = 1, |bytes| bytes[21] = 2), // reply without a request
            (|drops| drops.bad_source = 1, |bytes| {
                bytes[21] = 2; // reply from another network
                bytes[28..32].copy_from_slice(&[8, 8, 8, 8]);
            }),
        ];
        for (case, (count, edit)) in cases.into_iter().enumerate() {
            let mut bytes = ARP_REQUEST;
            edit(&mut bytes);
            assert_dropped(&bytes, count, case);
        }
        assert_dropped(&ARP_REQUEST[..41], |drops| drops.malformed = 1, cases.len());
    }

    #[test]
    fn ignores_ipv4_it_must_not_answer() {
        #[rustfmt::skip]
        let frame_cases: [(Edit<Drops>, Edit<[u8; 60]>); 6] = [
            (|drops| drops.not_for_us = 1, |bytes| bytes[5] = 0x03), // to another MAC
            (|drops| drops.not_for_us = 1, |bytes| bytes[..6].fill(0xff)), // to the broadcast MAC
            (|drops| drops.bad_source = 1, |bytes| bytes[6] = 0x03), // from a multicast MAC
            (|drops| drops.bad_checksum = 1, |bytes| bytes[24] ^= 0x01), // of IPv4
            (|drops| drops.bad_checksum = 1, |bytes| bytes[54] ^= 0x01), // of ICMP
            (|drops| drops.unsupported = 1, |bytes| bytes[12..14].copy_from_slice(&[0x86, 0xdd])), // IPv6
        ];
        for (case, (count, edit)) in frame_cases.into_iter().enumerate() {
            let mut bytes = ECHO_REQUEST;
            edit(&mut bytes);
            assert_dropped(&bytes, count, case);
        }

        #[rustfmt::skip]
        let packet_cases: [(Edit<Drops>, PacketEdit); 15] = [
            (|drops| drops.not_for_us = 1, |packet| packet.set_destination(Ipv4Addr::new(10, 77, 0, 255))),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::UNSPECIFIED)),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::new(0, 0, 0, 1))),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::BROADCAST)),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::new(224, 0, 0, 1))),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::LOCALHOST)),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(IP)),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::new(10, 77, 0, 0))),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::new(10, 77, 0, 255))),
            (|drops| drops.no_route = 1, |packet| packet.set_source(Ipv4Addr::new(192, 0, 2, 1))), // without a gateway
            (|drops| drops.unsupported = 1, |packet| packet.set_more_fragments(true)),
            (|drops| drops.unsupported = 1, |packet| packet.set_fragment_offset(8)),
            (|drops| drops.unsupported = 1, |packet| packet.set_protocol(IpProtocol::TCP)),
            (|drops| drops.malformed = 1, |packet| {
                let mut message = icmpv4::Message::new(packet.payload_mut()).unwrap();
                message.set_code(1);
                message.fill_checksum();
            }),
            (|drops| drops.unsupported = 1, |packet| {
                // two stacks answering each other's replies would never stop
                let mut message = icmpv4::Message::new(packet.payload_mut()).unwrap();
                message.set_message_type(MessageType::ECHO_REPLY);
                message.fill_checksum();
            }),
        ];
        for (case, (count, edit)) in packet_cases.into_iter().enumerate() {
            let mut bytes = ECHO_REQUEST;
            let mut packet = ipv4::Packet::new(&mut bytes[ethernet::HEADER_LEN..]).unwrap();
            edit(&mut packet);
            packet.fill_checksum();
            assert_dropped(&bytes, count, frame_cases.len() + case);
        }
    }

    #[test]
    fn lengths_at_the_limit() {
        for frame in [&ARP_REQUEST[..], &ECHO_REQUEST[..]] {
            for len in 0..frame.len() {
                let _ = reply_to(&frame[..len]); // must not panic
            }
        }

        // a whole packet, but too short for the message in it
        for total_len in 24..41 {
            let mut bytes = ECHO_REQUEST;
            bytes[17] = total_len;
            ipv4::Packet::new(&mut bytes[ethernet::HEADER_LEN..])
                .unwrap()
                .fill_checksum();
            assert_eq!(reply_to(&bytes), None, "total length {total_len}");
        }

        // the largest reply that fits the MTU, and one byte more
        for (mtu, data_len) in [(68, 40), (1300, 1272), (9000, 8972)] {
            let (mut stack, interface) = new_stack(InterfaceConfig { mtu, ..CONFIG });
            let received = receive(&mut stack, interface, &ping(1, data_len + 1));
            assert_eq!(received, Received::Dropped(DropReason::ReplyTooLong));
            assert_eq!(transmit(&mut stack, interface), None); // no pointless ARP request
            receive(&mut stack, interface, &ARP_REQUEST);
            assert_eq!(transmit(&mut stack, interface).unwrap(), ARP_REPLY);
            receive(&mut stack, interface, &ping(1, data_len));
            let reply = transmit(&mut stack, interface).unwrap();
            assert_eq!(reply.len(), ethernet::HEADER_LEN + mtu);
            let counters = stack.counters(interface).unwrap();
            assert_eq!((counters.received, counters.sent), (3, 2));
            assert_eq!(counters.drops.reply_too_long, 1);
        }

        // without slots the stack neither sends a reply nor asks for a neighbor
        let (mut stack, interface) = new_stack(InterfaceConfig {
            reply_slots: 0,
            ..CONFIG
        });
        for frame in [&ECHO_REQUEST[..], &ARP_REQUEST[..]] {
            let received = receive(&mut stack, interface, frame);
            assert_eq!(received, Received::Dropped(DropReason::NoReplySlot));
            assert_eq!(transmit(&mut stack, interface), None);
        }

        // a reply that does not fit the buffer does not block the next one,
        // and frees its slot
        let (mut stack, interface) = stack_with_peer(InterfaceConfig {
            reply_slots: 2,
            ..CONFIG
        });
        for _ in 0..2 {
            receive(&mut stack, interface, &ECHO_REQUEST);
            receive(&mut stack, interface, &ARP_REQUEST);
            let mut buffer = [0; ARP_REPLY.len()];
            let len = stack.transmit(Duration::ZERO, interface, &mut buffer);
            assert_eq!(len, Ok(Some(ARP_REPLY.len())));
            assert_eq!(buffer, ARP_REPLY);
        }
        let counters = stack.counters(interface).unwrap();
        assert_eq!((counters.received, counters.sent), (5, 3));
        assert_eq!(counters.drops.buffer_too_short, 2);
    }

    #[test]
    fn replies_wait_in_order_up_to_a_limit() {
        let (mut stack, interface) = stack_with_peer(CONFIG);
        // the second time, every slot has been used before
        for _ in 0..2 {
            for sequence in 1..=9 {
                receive(&mut stack, interface, &ping(sequence, 0));
            }
            assert_eq!(stack.next_deadline(), Some(Duration::ZERO)); // now
            for sequence in 1..=8 {
                let reply = transmit(&mut stack, interface).unwrap();
                let packet = ipv4::Packet::new(&reply[ethernet::HEADER_LEN..]).unwrap();
                let message = icmpv4::Message::new(packet.payload()).unwrap();
                assert_eq!(message.echo_sequence(), sequence);
            }
            assert_eq!(transmit(&mut stack, interface), None);
        }
        let counters = stack.counters(interface).unwrap();
        assert_eq!((counters.received, counters.sent), (19, 17));
        assert_eq!(counters.drops.no_reply_slot, 2);
    }

    #[test]
    fn interfaces_answer_only_for_their_own_addresses() {
        let (mut stack, a) = new_stack(CONFIG);
        let b_mac = MacAddress([0x02, 0, 0, 0, 0, 0x0b]);
        let b = stack.add_interface(InterfaceConfig { mac: b_mac, ..CONFIG }).unwrap();

        // the address is of `a`, and the peer asks on `b`
        let mut ping = ECHO_REQUEST;
        ping[..6].copy_from_slice(&b_mac.0);
        receive(&mut stack, b, &ARP_REQUEST);
        receive(&mut stack, b, &ping);
        assert_eq!(transmit(&mut stack, b), None);
        assert_eq!(transmit(&mut stack, a), None);

        // a reply leaves through the interface that was asked
        receive(&mut stack, a, &ARP_REQUEST);
        assert_eq!(transmit(&mut stack, b), None);
        assert_eq!(transmit(&mut stack, a).unwrap(), ARP_REPLY);

        // with the address on both, each one answers with its own MAC
        stack.add_address(b, IP, 24).unwrap();
        receive(&mut stack, b, &ARP_REQUEST);
        let reply = transmit(&mut stack, b).unwrap();
        assert_eq!(reply[6..12], b_mac.0); // Ethernet source
        assert_eq!(reply[22..28], b_mac.0); // ARP sender

        // removing it from one leaves it on the other
        stack.remove_address(b, IP).unwrap();
        receive(&mut stack, a, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, a).unwrap(), ECHO_REPLY);
        let received = receive(&mut stack, a, &ping_from(IP));
        assert_eq!(received, Received::Dropped(DropReason::BadSource));

        // an address of one is not another host for the other, while it has it
        let b_ip = Ipv4Addr::new(10, 77, 0, 3);
        stack.add_address(b, b_ip, 24).unwrap();
        let received = receive(&mut stack, a, &ping_from(b_ip));
        assert_eq!(received, Received::Dropped(DropReason::BadSource));
        stack.remove_address(b, b_ip).unwrap();
        let received = receive(&mut stack, a, &ping_from(b_ip));
        assert_eq!(received, Received::Handled);
    }

    #[test]
    fn configuration_changes_while_running() {
        let (mut stack, interface) = new_stack(CONFIG);
        receive(&mut stack, interface, &ARP_REQUEST);
        let mac = MacAddress([0x02, 0, 0, 0, 0, 0x0c]);
        let config = InterfaceConfig {
            mac,
            reply_slots: 1,
            ..CONFIG
        };
        stack.configure_interface(interface, config).unwrap();
        assert_eq!(transmit(&mut stack, interface), None); // the one that waited had the old MAC

        receive(&mut stack, interface, &ARP_REQUEST);
        receive(&mut stack, interface, &ARP_REQUEST); // there is only one slot now
        assert_eq!(transmit(&mut stack, interface).unwrap()[6..12], mac.0);
        assert_eq!(transmit(&mut stack, interface), None);

        stack.add_address(interface, IP, 24).unwrap(); // already there, so removing it once is enough
        stack.remove_address(interface, IP).unwrap();
        receive(&mut stack, interface, &ARP_REQUEST);
        assert_eq!(transmit(&mut stack, interface), None);

        let counters = Counters {
            received: 4,
            sent: 1,
            drops: Drops {
                reconfigured: 1,
                no_reply_slot: 1,
                not_for_us: 1,
                ..Drops::default()
            },
            ..Counters::default()
        };
        assert_eq!(stack.counters(interface), Ok(&counters));
    }

    #[test]
    fn removing_a_shared_address_drops_replies_only_on_that_interface() {
        let config = InterfaceConfig {
            reply_slots: 2,
            ..CONFIG
        };
        let (mut stack, a) = new_stack(config);
        let b = stack.add_interface(config).unwrap();
        stack.add_address(b, IP, 24).unwrap();
        for id in [a, b] {
            receive(&mut stack, id, &ARP_REQUEST);
            receive(&mut stack, id, &ECHO_REQUEST);
        }

        stack.remove_address(a, IP).unwrap();
        assert_eq!(stack.counters(a).unwrap().drops.reconfigured, 2);
        assert_eq!(transmit(&mut stack, a), None);
        assert_eq!(transmit(&mut stack, b).unwrap(), ARP_REPLY);
        assert_eq!(transmit(&mut stack, b).unwrap(), ECHO_REPLY);

        // Both slots are free again
        stack.add_address(a, IP, 24).unwrap();
        assert_eq!(receive(&mut stack, a, &ARP_REQUEST), Received::Handled);
        assert_eq!(receive(&mut stack, a, &ECHO_REQUEST), Received::Handled);
    }

    #[test]
    fn a_route_change_drops_the_replies_that_wait() {
        let (mut stack, id) = stack_with_peer(CONFIG);
        let anywhere = Ipv4Addr::UNSPECIFIED;
        let ping = ping_from(Ipv4Addr::new(192, 0, 2, 1));
        stack.add_route(id, anywhere, 0, Some(PEER_IP)).unwrap();
        assert_eq!(receive(&mut stack, id, &ping), Received::Handled);
        let gateway = Ipv4Addr::new(10, 77, 0, 254);
        stack.add_route(id, anywhere, 0, Some(gateway)).unwrap();
        assert_eq!(transmit(&mut stack, id), None); // nothing goes to the old gateway

        stack.add_route(id, anywhere, 0, Some(PEER_IP)).unwrap();
        assert_eq!(receive(&mut stack, id, &ping), Received::Handled);
        stack.remove_route(id, anywhere, 0).unwrap();
        assert_eq!(transmit(&mut stack, id), None);
    }

    #[test]
    fn only_a_new_local_address_drops_replies_on_other_interfaces() {
        let (mut stack, a) = stack_with_peer(CONFIG);
        let b = stack.add_interface(CONFIG).unwrap();
        assert_eq!(receive(&mut stack, a, &ECHO_REQUEST), Received::Handled);

        // Sharing the address and changing its prefix only affect b
        stack.add_address(b, IP, 24).unwrap();
        receive(&mut stack, b, &ARP_REQUEST);
        stack.add_address(b, IP, 25).unwrap();
        assert_eq!(transmit(&mut stack, b), None);
        assert_eq!(stack.counters(b).unwrap().drops.reconfigured, 1);
        assert_eq!(transmit(&mut stack, a).unwrap(), ECHO_REPLY);

        assert_eq!(receive(&mut stack, a, &ECHO_REQUEST), Received::Handled);
        stack.add_address(b, PEER_IP, 32).unwrap();
        assert_eq!(transmit(&mut stack, a), None); // the reply went to an address that is now the stack's
        assert_eq!(stack.counters(a).unwrap().drops.reconfigured, 1);
    }

    #[test]
    fn the_same_configuration_keeps_the_replies() {
        let (mut stack, a) = new_stack(CONFIG);
        let b = stack.add_interface(CONFIG).unwrap();
        let anywhere = Ipv4Addr::UNSPECIFIED;
        stack.add_address(b, IP, 24).unwrap();
        stack.add_route(a, anywhere, 0, Some(PEER_IP)).unwrap();
        for id in [a, b] {
            receive(&mut stack, id, &ARP_REQUEST);
            receive(&mut stack, id, &ECHO_REQUEST);
        }

        stack.configure_interface(a, CONFIG).unwrap();
        stack.add_address(a, IP, 24).unwrap();
        stack.remove_address(a, PEER_IP).unwrap();
        stack.add_route(a, anywhere, 0, Some(PEER_IP)).unwrap();
        stack.remove_route(a, Ipv4Addr::new(10, 77, 0, 0), 24).unwrap(); // connected only
        stack.remove_route(b, anywhere, 0).unwrap(); // only a has this route

        for id in [a, b] {
            assert_eq!(stack.counters(id).unwrap().drops.reconfigured, 0);
            assert_eq!(transmit(&mut stack, id).unwrap(), ARP_REPLY);
            assert_eq!(transmit(&mut stack, id).unwrap(), ECHO_REPLY);
        }
    }

    #[test]
    fn an_invalid_mtu_leaves_replies_and_arp_retries_intact() {
        let (mut stack, id) = stack_with_peer(CONFIG);
        let other = Ipv4Addr::new(10, 77, 0, 3);
        let ask = arp(Operation::REQUEST, MAC, IP, other);
        receive(&mut stack, id, &ping_from(other));
        assert_eq!(transmit(&mut stack, id).unwrap(), ask);
        receive(&mut stack, id, &ECHO_REQUEST);

        let small = InterfaceConfig { mtu: 67, ..CONFIG };
        assert_eq!(stack.add_interface(small), Err(Error::InvalidMtu));
        assert_eq!(stack.configure_interface(id, small), Err(Error::InvalidMtu));
        assert_eq!(transmit(&mut stack, id).unwrap(), ECHO_REPLY);
        assert_eq!(stack.next_deadline(), Some(SECOND));
        assert_eq!(stack.counters(id).unwrap().drops.reconfigured, 0);
        assert_eq!(transmit_at(SECOND, &mut stack, id).unwrap(), ask);

        // A successful change drops the echo and stops its lookup
        let minimum = InterfaceConfig { mtu: 68, ..CONFIG };
        stack.configure_interface(id, minimum).unwrap();
        assert_eq!(stack.next_deadline(), None);
        assert_eq!(stack.counters(id).unwrap().drops.reconfigured, 1);
    }

    #[test]
    fn a_single_slot_allows_arp_to_resolve_without_saving_the_echo() {
        let (mut stack, id) = new_stack(InterfaceConfig {
            reply_slots: 1,
            ..CONFIG
        });
        let received = receive(&mut stack, id, &ECHO_REQUEST);
        assert_eq!(received, Received::Dropped(DropReason::UnknownNeighbor));
        assert_eq!(transmit(&mut stack, id).unwrap(), ASK);
        assert_eq!(receive(&mut stack, id, &ARP_REQUEST), Received::Handled);
        assert_eq!(transmit(&mut stack, id).unwrap(), ARP_REPLY);
        assert_eq!(transmit(&mut stack, id), None);
        assert_eq!(receive(&mut stack, id, &ECHO_REQUEST), Received::Handled);
        assert_eq!(transmit(&mut stack, id).unwrap(), ECHO_REPLY);
    }

    #[test]
    fn only_the_latest_ping_leaves_once_the_neighbor_answers() {
        let (mut stack, id) = new_stack(CONFIG);
        assert_eq!(receive(&mut stack, id, &ping(1, 256)), Received::Handled);
        assert_eq!(stack.next_deadline(), Some(Duration::ZERO));
        assert_eq!(transmit(&mut stack, id).unwrap(), ASK);
        assert_eq!(receive(&mut stack, id, &ECHO_REQUEST), Received::Handled);
        assert_eq!(stack.next_deadline(), Some(SECOND));
        assert_eq!(transmit(&mut stack, id), None);

        let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
        assert_eq!(receive(&mut stack, id, &answer), Received::Handled);
        assert_eq!(receive(&mut stack, id, &answer), Received::Handled);
        assert_eq!(stack.next_deadline(), Some(Duration::ZERO));
        assert_eq!(transmit(&mut stack, id).unwrap(), ECHO_REPLY);
        assert_eq!(transmit(&mut stack, id), None);
        assert_eq!(stack.next_deadline(), None);
        assert_eq!(
            stack.counters(id).unwrap().drops,
            Drops {
                echo_replaced: 1,
                ..Drops::default()
            }
        );
    }

    #[test]
    fn a_pending_gateway_keeps_one_echo_and_leaves_room_for_arp() {
        let (mut stack, id) = new_stack(InterfaceConfig {
            reply_slots: 2,
            ..CONFIG
        });
        stack.add_route(id, Ipv4Addr::UNSPECIFIED, 0, Some(PEER_IP)).unwrap();
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let last = Ipv4Addr::new(192, 0, 2, 2);
        assert_eq!(receive(&mut stack, id, &ping_from(first)), Received::Handled);
        assert_eq!(transmit(&mut stack, id).unwrap(), ASK);

        // The last slot still accepts an ARP reply, and even with both
        // slots occupied we can replace the echo for the same gateway
        let other = Ipv4Addr::new(10, 77, 0, 3);
        let mac = MacAddress([2, 0, 0, 0, 0, 3]);
        let dropped = receive(&mut stack, id, &ping_from(other));
        assert_eq!(dropped, Received::Dropped(DropReason::UnknownNeighbor));
        let request = arp(Operation::REQUEST, mac, other, IP);
        assert_eq!(receive(&mut stack, id, &request), Received::Handled);
        assert_eq!(receive(&mut stack, id, &ping_from(last)), Received::Handled);
        let reply = transmit(&mut stack, id).unwrap();
        assert_eq!(reply[..6], mac.0);
        assert_eq!(Frame::new(reply).unwrap().ethertype(), EtherType::ARP);
        assert_eq!(stack.next_deadline(), Some(SECOND));

        let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
        assert_eq!(receive(&mut stack, id, &answer), Received::Handled);
        let echo = transmit(&mut stack, id).unwrap();
        assert_eq!(echo[..6], PEER_MAC.0);
        assert_eq!(echo[30..34], last.octets());
        assert_eq!(transmit(&mut stack, id), None);
        assert_eq!(
            stack.counters(id).unwrap().drops,
            Drops {
                unknown_neighbor: 1,
                echo_replaced: 1,
                ..Drops::default()
            }
        );
    }

    #[test]
    fn a_zero_neighbor_limit_still_allows_arp_replies() {
        let (mut stack, id) = new_stack(InterfaceConfig {
            max_neighbors: 0,
            ..CONFIG
        });
        assert_eq!(receive(&mut stack, id, &ARP_REQUEST), Received::Handled);
        assert_eq!(transmit(&mut stack, id).unwrap(), ARP_REPLY);
        let counters = stack.counters(id).unwrap();
        assert_eq!(counters.drops, Drops::default());
        assert_eq!(counters.not_learned, 1);

        let received = receive(&mut stack, id, &ECHO_REQUEST);
        assert_eq!(received, Received::Dropped(DropReason::NeighborTableFull));
        assert_eq!(stack.next_deadline(), None);
        assert_eq!(transmit(&mut stack, id), None);
        let expected = Counters {
            received: 2,
            sent: 1,
            drops: Drops {
                neighbor_table_full: 1,
                ..Drops::default()
            },
            not_learned: 1,
        };
        assert_eq!(stack.counters(id), Ok(&expected));
    }

    #[test]
    fn arp_requests_progress_while_replies_keep_arriving() {
        let (mut stack, interface) = new_stack(CONFIG);
        let other = Ipv4Addr::new(10, 77, 0, 3);
        receive(&mut stack, interface, &ping_from(other));
        let ask = arp(Operation::REQUEST, MAC, IP, other);

        // One buffer per turn. A fresh reply is always waiting when it arrives
        let mut attempts = Vec::new();
        for turn in 0..100 {
            let now = SECOND * turn;
            assert_eq!(receive_at(now, &mut stack, interface, &ARP_REQUEST), Received::Handled);
            assert_eq!(stack.next_deadline(), Some(Duration::ZERO));
            let sent = transmit_at(now, &mut stack, interface).unwrap();
            if sent == ask {
                attempts.push(turn);
            } else {
                assert_eq!(sent, ARP_REPLY);
            }
        }
        assert_eq!(attempts, [4, 9, 14]); // four replies before each attempt

        // The unanswered lookup has expired. Only the three displaced replies remain
        let now = SECOND * 100;
        for _ in 0..3 {
            assert_eq!(transmit_at(now, &mut stack, interface).unwrap(), ARP_REPLY);
        }
        assert_eq!(stack.next_deadline(), None);
        assert_eq!(stack.counters(interface).unwrap().sent, 103);
    }

    #[test]
    fn each_interface_shares_transmit_turns_in_order() {
        // Eight ready replies and two more waiting for different neighbors
        let config = InterfaceConfig {
            reply_slots: 10,
            ..CONFIG
        };
        let (mut stack, a) = new_stack(config);
        let b = stack.add_interface(config).unwrap();
        stack.add_address(b, IP, 24).unwrap();
        let first = Ipv4Addr::new(10, 77, 0, 3);
        let second = Ipv4Addr::new(10, 77, 0, 4);
        for id in [a, b] {
            receive(&mut stack, id, &ping_from(first));
            receive(&mut stack, id, &ARP_REQUEST); // the first reply, and learn the peer
            for sequence in 1..8 {
                receive(&mut stack, id, &ping(sequence, 0));
            }
        }

        // Interleave the two interfaces. Each gets its own four replies per request
        for id in [a, b] {
            assert_eq!(transmit(&mut stack, id).unwrap(), ARP_REPLY);
        }
        for id in [a, b] {
            receive_at(SECOND, &mut stack, id, &ping_from(second));
        }
        for (sequences, target) in [(1..=3, first), (4..=7, second)] {
            for sequence in sequences {
                for id in [a, b] {
                    let sent = transmit_at(SECOND, &mut stack, id).unwrap();
                    let packet = ipv4::Packet::new(&sent[ethernet::HEADER_LEN..]).unwrap();
                    let message = icmpv4::Message::new(packet.payload()).unwrap();
                    assert_eq!(message.echo_sequence(), sequence);
                }
            }
            let ask = arp(Operation::REQUEST, MAC, IP, target);
            for id in [a, b] {
                assert_eq!(transmit_at(SECOND, &mut stack, id).unwrap(), ask);
            }
        }
        assert_eq!(stack.next_deadline(), Some(SECOND * 2));
    }

    #[test]
    fn new_lookups_cannot_delay_an_overdue_retry() {
        let (mut stack, interface) = new_stack(CONFIG);
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ASK);

        // Two new lookups arrive after the peer's retry was due
        let now = SECOND * 2;
        let first = Ipv4Addr::new(10, 77, 0, 3);
        let second = Ipv4Addr::new(10, 77, 0, 4);
        receive_at(now, &mut stack, interface, &ping_from(first));
        receive_at(now, &mut stack, interface, &ping_from(second));
        assert_eq!(stack.next_deadline(), Some(SECOND));
        assert_eq!(transmit_at(now, &mut stack, interface).unwrap(), ASK);
        assert_eq!(stack.next_deadline(), Some(now));

        // An announcement cancels the first lookup without disturbing either list
        let announcement = arp(Operation::REQUEST, MacAddress([2, 0, 0, 0, 0, 3]), first, first);
        assert_eq!(receive_at(now, &mut stack, interface, &announcement), Received::Handled);
        let reply = transmit_at(now, &mut stack, interface).unwrap();
        assert_eq!(reply[30..34], first.octets());
        let ask = arp(Operation::REQUEST, MAC, IP, second);
        assert_eq!(transmit_at(now, &mut stack, interface).unwrap(), ask);
        assert_eq!(stack.next_deadline(), Some(now + SECOND));
        assert_eq!(transmit_at(now + SECOND, &mut stack, interface).unwrap(), ASK);
    }

    #[test]
    fn answers_leave_the_other_retries_waiting() {
        let (mut stack, interface) = new_stack(CONFIG);
        let [a, b, c] = [3, 4, 5].map(|host| Ipv4Addr::new(10, 77, 0, host));
        let announcement = |ip| arp(Operation::REQUEST, MacAddress([2, 0, 0, 0, 0, 3]), ip, ip);
        for ip in [a, b] {
            receive(&mut stack, interface, &ping_from(ip));
            transmit(&mut stack, interface).unwrap();
        }

        // The last one to wait answers, another takes its place, and the first answers
        receive(&mut stack, interface, &announcement(b));
        receive(&mut stack, interface, &ping_from(c));
        let ask = arp(Operation::REQUEST, MAC, IP, c);
        assert_eq!(transmit(&mut stack, interface).unwrap()[30..34], b.octets());
        assert_eq!(transmit(&mut stack, interface).unwrap(), ask);
        receive(&mut stack, interface, &announcement(a));
        assert_eq!(transmit(&mut stack, interface).unwrap()[30..34], a.octets());

        assert_eq!(stack.next_deadline(), Some(SECOND));
        assert_eq!(transmit_at(SECOND, &mut stack, interface).unwrap(), ask);
    }

    #[test]
    fn gives_up_on_a_neighbor_that_does_not_answer() {
        let (mut stack, interface) = new_stack(CONFIG);
        receive(&mut stack, interface, &ECHO_REQUEST);
        receive(&mut stack, interface, &ECHO_REQUEST); // it already asks
        for second in 0..3 {
            let now = SECOND * second;
            assert_eq!(stack.next_deadline(), Some(now));
            assert_eq!(transmit_at(now, &mut stack, interface).unwrap(), ASK);
            let too_soon = now + Duration::from_millis(999);
            assert_eq!(transmit_at(too_soon, &mut stack, interface), None);
        }

        // it gives up, but not on one that it asked for later
        let late = Duration::from_millis(2999);
        receive_at(late, &mut stack, interface, &ping_from(Ipv4Addr::new(10, 77, 0, 3)));
        assert!(transmit_at(late, &mut stack, interface).is_some());
        assert_eq!(transmit_at(SECOND * 3, &mut stack, interface), None);
        assert_eq!(stack.next_deadline(), Some(late + SECOND));

        receive_at(SECOND * 3, &mut stack, interface, &ECHO_REQUEST); // it can ask again
        assert_eq!(transmit_at(SECOND * 3, &mut stack, interface).unwrap(), ASK);
    }

    #[test]
    fn confirms_a_neighbor_that_it_uses() {
        let mut unicast_ask = ASK;
        unicast_ask[..6].copy_from_slice(&PEER_MAC.0);
        let (mut stack, interface) = stack_with_peer(CONFIG);
        let ping = |now, stack: &mut Stack| {
            receive_at(now, stack, interface, &ECHO_REQUEST);
            let reply = transmit_at(now, stack, interface);
            assert_eq!(reply.unwrap(), ECHO_REPLY);
        };

        // the neighbor answers, and it is good for another 30 seconds
        for (second, asks) in [(29, false), (30, true), (59, false)] {
            let now = SECOND * second;
            ping(now, &mut stack);
            let ask = transmit_at(now, &mut stack, interface);
            assert_eq!(ask, asks.then(|| unicast_ask.to_vec()), "second {second}");
            if asks {
                let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
                receive_at(now, &mut stack, interface, &answer);
            }
        }

        // it does not answer, and is forgotten, even if it is used meanwhile
        for second in 60..63 {
            let now = SECOND * second;
            ping(now, &mut stack);
            let ask = transmit_at(now, &mut stack, interface);
            assert_eq!(ask.unwrap(), unicast_ask);
            assert_eq!(transmit_at(now, &mut stack, interface), None);
        }
        let now = SECOND * 63;
        assert_eq!(transmit_at(now, &mut stack, interface), None);
        receive_at(now, &mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit_at(now, &mut stack, interface).unwrap(), ASK);
    }

    #[test]
    fn a_full_table_keeps_a_neighbor_awaiting_reconfirmation() {
        let (mut stack, id) = stack_with_peer(InterfaceConfig {
            max_neighbors: 1,
            ..CONFIG
        });
        let now = CONFIG.confirm_neighbors_after;
        let mut unicast = ASK;
        unicast[..6].copy_from_slice(&PEER_MAC.0);
        receive_at(now, &mut stack, id, &ECHO_REQUEST);
        assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ECHO_REPLY);
        assert_eq!(transmit_at(now, &mut stack, id).unwrap(), unicast);

        // Answer another host without losing the peer's MAC or its retry
        let other = Ipv4Addr::new(10, 77, 0, 3);
        let mac = MacAddress([2, 0, 0, 0, 0, 3]);
        let request = arp(Operation::REQUEST, mac, other, IP);
        receive_at(now, &mut stack, id, &request);
        assert_eq!(transmit_at(now, &mut stack, id).unwrap()[..6], mac.0);
        assert_eq!(stack.next_deadline(), Some(now + SECOND));
        let received = receive_at(now, &mut stack, id, &ping_from(other));
        assert_eq!(received, Received::Dropped(DropReason::NeighborTableFull));
        let counters = stack.counters(id).unwrap();
        assert_eq!(counters.not_learned, 1);
        assert_eq!(counters.drops.neighbor_table_full, 1);
        assert_eq!(counters.drops.unknown_neighbor, 0);
        assert_eq!(transmit_at(now, &mut stack, id), None);
        receive_at(now, &mut stack, id, &ECHO_REQUEST);
        assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ECHO_REPLY);
        assert_eq!(transmit_at(now, &mut stack, id), None);
        assert_eq!(transmit_at(now + SECOND, &mut stack, id).unwrap(), unicast);

        stack.remove_address(id, IP).unwrap();
        assert_eq!(stack.next_deadline(), None);
    }

    #[test]
    fn a_pending_reconfirmation_leaves_other_old_neighbors_replaceable() {
        let (mut stack, id) = stack_with_peer(InterfaceConfig {
            max_neighbors: 2,
            ..CONFIG
        });
        let old = Ipv4Addr::new(10, 77, 0, 3);
        let mac = MacAddress([2, 0, 0, 0, 0, 3]);
        receive(&mut stack, id, &arp(Operation::REQUEST, mac, old, IP));
        transmit(&mut stack, id).unwrap();

        // Both entries are old, but the peer's first request is already queued
        let now = CONFIG.confirm_neighbors_after;
        receive_at(now, &mut stack, id, &ECHO_REQUEST);
        let new = Ipv4Addr::new(10, 77, 0, 4);
        let request = arp(Operation::REQUEST, MacAddress([2, 0, 0, 0, 0, 4]), new, IP);
        receive_at(now, &mut stack, id, &request);
        assert_eq!(receive_at(now, &mut stack, id, &ping_from(new)), Received::Handled);
        let late = arp(Operation::REPLY, mac, old, IP);
        let received = receive_at(now, &mut stack, id, &late);
        assert_eq!(received, Received::Dropped(DropReason::Unsolicited));
    }

    #[test]
    fn shrinking_the_table_forgets_unused_neighbors_before_reconfirmations() {
        let (mut stack, id) = stack_with_peer(CONFIG);
        let now = CONFIG.confirm_neighbors_after;
        let other = Ipv4Addr::new(10, 77, 0, 3);
        let request = arp(Operation::REQUEST, MacAddress([2, 0, 0, 0, 0, 3]), other, IP);
        receive_at(now, &mut stack, id, &request);
        receive_at(now, &mut stack, id, &ECHO_REQUEST);

        let limit = |max_neighbors| InterfaceConfig {
            max_neighbors,
            ..CONFIG
        };
        stack.configure_interface(id, limit(1)).unwrap();
        assert_eq!(stack.next_deadline(), Some(now));
        assert_eq!(transmit_at(now, &mut stack, id).unwrap()[..6], PEER_MAC.0);
        stack.configure_interface(id, limit(0)).unwrap();
        assert_eq!(stack.next_deadline(), None);
    }

    #[test]
    fn confirms_neighbors_as_often_as_configured() {
        for (configured, actual_ms) in [
            (SECOND * 60, 60_000),
            (Duration::ZERO, 1000), // it asks once per second at most
        ] {
            let (mut stack, interface) = stack_with_peer(CONFIG);
            let config = InterfaceConfig {
                confirm_neighbors_after: configured,
                ..CONFIG
            };
            stack.configure_interface(interface, config).unwrap();
            for (ms, asks) in [(actual_ms - 1, false), (actual_ms, true)] {
                let now = Duration::from_millis(ms);
                receive_at(now, &mut stack, interface, &ECHO_REQUEST);
                let reply = transmit_at(now, &mut stack, interface);
                assert_eq!(reply.unwrap(), ECHO_REPLY);
                let ask = transmit_at(now, &mut stack, interface);
                assert_eq!(ask.is_some(), asks, "{configured:?}, at {now:?}");
            }
        }
    }

    #[test]
    fn asks_for_several_neighbors_at_once() {
        let (mut stack, a) = new_stack(CONFIG);
        let b = stack.add_interface(CONFIG).unwrap();
        stack.add_address(b, IP, 24).unwrap();
        let other = Ipv4Addr::new(10, 77, 0, 3);
        let half = SECOND / 2;
        // the last number of the address that it asks for
        let ask = |now, stack: &mut Stack, id| transmit_at(now, stack, id).map(|ask| ask[41]);

        receive_at(half, &mut stack, a, &ping_from(other));
        assert_eq!(ask(half, &mut stack, a), Some(3));
        receive_at(half * 2, &mut stack, a, &ECHO_REQUEST);
        assert_eq!(ask(half * 2, &mut stack, a), Some(1));
        assert_eq!(stack.next_deadline(), Some(half * 3)); // the one that was asked for first

        // the peer answers, and the other is still asked for
        let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
        receive_at(half * 2, &mut stack, a, &answer);
        assert_eq!(transmit_at(half * 2, &mut stack, a).unwrap(), ECHO_REPLY);
        assert_eq!(ask(half * 3, &mut stack, a), Some(3));

        // each interface asks for its own, and the first deadline counts
        receive_at(half * 4, &mut stack, b, &ping_from(other));
        assert_eq!(stack.next_deadline(), Some(half * 4)); // of `b`
        assert_eq!(ask(half * 4, &mut stack, b), Some(3));
        assert_eq!(stack.next_deadline(), Some(half * 5)); // of `a`

        // without an address in its network, it is forgotten immediately
        stack.remove_address(a, IP).unwrap();
        assert_eq!(stack.next_deadline(), Some(half * 6)); // of `b`
        assert_eq!(ask(half * 5, &mut stack, a), None);
    }

    #[test]
    fn a_neighbor_can_change_its_mac() {
        let (mut stack, interface) = stack_with_peer(CONFIG);
        let mac = MacAddress([0x02, 0, 0, 0, 0, 0x0d]);
        // it announces itself, asking for its own address (RFC 5227)
        let announcement = arp(Operation::REQUEST, mac, PEER_IP, PEER_IP);
        receive(&mut stack, interface, &announcement);
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap()[..6], mac.0);
    }

    #[test]
    fn learns_only_from_its_network() {
        let mac = MacAddress([0x02, 0, 0, 0, 0, 0x0e]);
        let config = InterfaceConfig {
            max_neighbors: 1, // once the peer is old, learning another forgets it
            ..CONFIG
        };
        let old = SECOND * 30;
        #[rustfmt::skip]
        let cases = [
            (Operation::REQUEST, Ipv4Addr::new(8, 8, 8, 8), IP), // from another network
            (Operation::REQUEST, Ipv4Addr::UNSPECIFIED, IP), // a probe
            (Operation::REQUEST, IP, IP), // from the stack's own address
            (Operation::REQUEST, Ipv4Addr::new(10, 77, 0, 255), IP), // from the broadcast address
            (Operation::REQUEST, Ipv4Addr::new(10, 77, 0, 9), PEER_IP), // asks for someone else
            (Operation::REPLY, Ipv4Addr::new(10, 77, 0, 9), IP), // unsolicited reply
        ];
        for (operation, sender, target) in cases {
            let (mut stack, interface) = stack_with_peer(config);
            let packet = arp(operation, mac, sender, target);
            receive_at(old, &mut stack, interface, &packet);
            transmit_at(old, &mut stack, interface); // the reply, if it asked for the stack
            receive_at(old, &mut stack, interface, &ECHO_REQUEST);
            let reply = transmit_at(old, &mut stack, interface);
            assert_eq!(reply.unwrap(), ECHO_REPLY, "from {sender}");
        }
    }

    #[test]
    fn a_full_table_forgets_the_longest_unconfirmed() {
        let host = |n| Ipv4Addr::new(10, 77, 0, n);
        let request = |n| {
            let mac = MacAddress([0x02, 0, 0, 0, 0, n]);
            arp(Operation::REQUEST, mac, host(n), IP)
        };
        let (mut stack, interface) = new_stack(InterfaceConfig {
            max_neighbors: 2,
            ..CONFIG
        });
        let learn = |now, n, stack: &mut Stack| {
            receive_at(now, stack, interface, &request(n));
            assert!(transmit_at(now, stack, interface).is_some()); // ARP reply
        };
        for (second, n) in [(0, 10), (1, 11), (2, 10)] {
            learn(SECOND * second, n, &mut stack);
        }

        // what a host that pings gets: a reply, or that the stack asks for it
        let ping = |now, n, stack: &mut Stack| {
            receive_at(now, stack, interface, &ping_from(host(n)));
            let sent = transmit_at(now, stack, interface)?;
            Some(Frame::new(&sent[..]).unwrap().ethertype())
        };
        let (reply, ask) = (Some(EtherType::IPV4), Some(EtherType::ARP));

        // while both entries are fresh, a flood of ARP requests cannot push them out
        learn(SECOND * 3, 12, &mut stack);
        assert_eq!(ping(SECOND * 3, 10, &mut stack), reply);
        assert_eq!(ping(SECOND * 3, 11, &mut stack), reply);
        assert_eq!(ping(SECOND * 3, 12, &mut stack), None);

        // once 11 is old, 12 takes its place
        learn(SECOND * 31, 12, &mut stack);
        for (second, n, sent) in [
            (31, 10, reply),
            (31, 12, reply),
            (31, 11, None), // the other two were confirmed less than 30 seconds ago
            (32, 11, ask),  // 10 was not, and is forgotten
            (32, 13, None), // 11 has not answered yet
            (32, 12, reply),
        ] {
            let now = SECOND * second;
            assert_eq!(ping(now, n, &mut stack), sent, "host {n}, second {second}");
        }

        // 13 asking for the stack cannot push out the pending request for 11
        let now = SECOND * 32;
        learn(now, 13, &mut stack);
        assert_eq!(stack.next_deadline(), Some(SECOND * 33));

        // once 11 gives up, 13 fits
        for second in 33..=35 {
            let _ = transmit_at(SECOND * second, &mut stack, interface);
        }
        assert_eq!(stack.next_deadline(), None);
        let now = SECOND * 35;
        learn(now, 13, &mut stack);
        for n in [12, 13] {
            assert_eq!(ping(now, n, &mut stack), reply, "host {n}");
        }

        let config = InterfaceConfig {
            max_neighbors: 0,
            ..CONFIG
        };
        stack.configure_interface(interface, config).unwrap();
        learn(now, 12, &mut stack); // it does not fit either
        assert_eq!(ping(now, 12, &mut stack), None);
    }

    #[test]
    fn an_unconfirmed_neighbor_does_not_block_forgetting_old_ones() {
        let host = |n| Ipv4Addr::new(10, 77, 0, n);
        let (mut stack, interface) = new_stack(InterfaceConfig {
            max_neighbors: 2,
            ..CONFIG
        });
        for n in [10, 11] {
            let mac = MacAddress([0x02, 0, 0, 0, 0, n]);
            receive(&mut stack, interface, &arp(Operation::REQUEST, mac, host(n), IP));
            let _ = transmit(&mut stack, interface);
            receive(&mut stack, interface, &ping_from(host(n)));
            assert!(transmit(&mut stack, interface).is_some()); // active
        }

        // once both are old, asking for one does not block asking for another
        let old = SECOND * 30;
        for n in [12, 13] {
            receive_at(old, &mut stack, interface, &ping_from(host(n)));
            let ask = transmit_at(old, &mut stack, interface).unwrap();
            assert_eq!(ask[38..42], host(n).octets(), "host {n}");
        }
    }

    #[test]
    fn an_arp_request_flood_cannot_block_outgoing_lookups() {
        let host = |n| Ipv4Addr::new(10, 77, 0, n);
        let mac = |n| MacAddress([0x02, 0, 0, 0, 0, n]);
        let (mut stack, interface) = new_stack(InterfaceConfig {
            max_neighbors: 2,
            ..CONFIG
        });

        // a flood of ARP requests fills the table with neighbors that were
        // never used, and keeps refreshing them
        for (second, n) in [(0, 10), (0, 11), (1, 10), (1, 11)] {
            let now = SECOND * second;
            let request = arp(Operation::REQUEST, mac(n), host(n), IP);
            receive_at(now, &mut stack, interface, &request);
            assert!(transmit_at(now, &mut stack, interface).is_some());
        }

        // asking for another neighbor still forgets one that was never used
        let now = SECOND;
        receive_at(now, &mut stack, interface, &ping_from(host(12)));
        let ask = transmit_at(now, &mut stack, interface).unwrap();
        assert_eq!(ask[38..42], host(12).octets());

        // another ARP request cannot push out the neighbor it is asking for
        let request = arp(Operation::REQUEST, mac(13), host(13), IP);
        receive_at(now, &mut stack, interface, &request);
        assert!(transmit_at(now, &mut stack, interface).is_some());
        let answer = arp(Operation::REPLY, mac(12), host(12), IP);
        assert_eq!(receive_at(now, &mut stack, interface, &answer), Received::Handled);
        assert_eq!(transmit_at(now, &mut stack, interface).unwrap()[..6], mac(12).0);
    }

    #[test]
    fn forgets_neighbors_that_are_no_longer_on_the_link() {
        let (mut stack, interface) = stack_with_peer(InterfaceConfig {
            max_neighbors: 1,
            ..CONFIG
        });
        // make PEER_IP active and fresh
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ECHO_REPLY);

        // moving to another network forgets PEER_IP, freeing its slot right away
        let new_ip = Ipv4Addr::new(10, 88, 0, 2);
        let new_peer = Ipv4Addr::new(10, 88, 0, 1);
        stack.remove_address(interface, IP).unwrap();
        stack.add_address(interface, new_ip, 24).unwrap();
        let mut ping = ping_from(new_peer);
        let mut packet = ipv4::Packet::new(&mut ping[ethernet::HEADER_LEN..]).unwrap();
        packet.set_destination(new_ip);
        packet.fill_checksum();
        receive(&mut stack, interface, &ping);
        let ask = transmit(&mut stack, interface).unwrap();
        assert_eq!(ask[38..42], new_peer.octets());

        // replacing its route with a gateway forgets it as an on-link neighbor
        let answer = arp(Operation::REPLY, PEER_MAC, new_peer, new_ip);
        assert_eq!(receive(&mut stack, interface, &answer), Received::Handled);
        let gateway = Ipv4Addr::new(10, 88, 0, 254);
        stack.add_route(interface, new_peer, 32, Some(gateway)).unwrap();
        receive(&mut stack, interface, &ping);
        let ask = transmit(&mut stack, interface).unwrap();
        assert_eq!(ask[38..42], gateway.octets());

        // and an address that another interface takes is no longer a neighbor
        let other = stack.add_interface(CONFIG).unwrap();
        stack.add_address(other, gateway, 24).unwrap();
        let neighbor = Ipv4Addr::new(10, 88, 0, 3);
        let mut packet = ipv4::Packet::new(&mut ping[ethernet::HEADER_LEN..]).unwrap();
        packet.set_source(neighbor);
        packet.fill_checksum();
        receive(&mut stack, interface, &ping);
        let ask = transmit(&mut stack, interface).unwrap();
        assert_eq!(ask[38..42], neighbor.octets());
    }

    #[test]
    fn networks_of_any_size() {
        let next = Ipv4Addr::new(10, 77, 0, 3);
        let far = Ipv4Addr::new(192, 0, 2, 1);
        let (mut stack, interface) = new_stack(CONFIG);
        for (prefix_len, ip, is_neighbor) in [
            (24, far, false),
            (31, next, true), // both addresses are of hosts (RFC 3021)
            (32, next, false),
        ] {
            stack.add_address(interface, IP, prefix_len).unwrap();
            let received = receive(&mut stack, interface, &ping_from(ip));
            let expected = if is_neighbor {
                Received::Handled
            } else {
                Received::Dropped(DropReason::NoRoute)
            };
            assert_eq!(received, expected, "/{prefix_len}");
            let sent = transmit(&mut stack, interface);
            assert_eq!(sent.is_some(), is_neighbor, "/{prefix_len}");
        }

        for prefix_len in [0, 33] {
            assert_eq!(
                stack.add_address(interface, IP, prefix_len),
                Err(Error::InvalidPrefix),
                "/{prefix_len}"
            );
        }
        for (ip, prefix_len) in [
            (Ipv4Addr::UNSPECIFIED, 24),
            (Ipv4Addr::new(0, 0, 0, 1), 24),
            (Ipv4Addr::BROADCAST, 32),
            (Ipv4Addr::new(224, 0, 0, 1), 24),
            (Ipv4Addr::LOCALHOST, 8),
            (Ipv4Addr::new(10, 77, 0, 0), 24),
            (Ipv4Addr::new(10, 77, 0, 255), 24),
        ] {
            assert_eq!(
                stack.add_address(interface, ip, prefix_len),
                Err(Error::InvalidAddress),
                "{ip}/{prefix_len}"
            );
        }
        for (network, prefix_len) in [
            (Ipv4Addr::new(0, 0, 0, 0), 33),
            (far, 24), // with bits past the prefix
        ] {
            let added = stack.add_route(interface, network, prefix_len, Some(PEER_IP));
            assert_eq!(added, Err(Error::InvalidPrefix), "{network}/{prefix_len}");
            let removed = stack.remove_route(interface, network, prefix_len);
            assert_eq!(removed, Err(Error::InvalidPrefix), "{network}/{prefix_len}");
        }
    }

    #[test]
    fn the_most_specific_network_wins() {
        let (mut stack, interface) = new_stack(CONFIG);
        let inner = Ipv4Addr::new(10, 77, 0, 130);
        stack.add_address(interface, inner, 25).unwrap(); // inside the /24 of IP
        receive(&mut stack, interface, &ping_from(Ipv4Addr::new(10, 77, 0, 129)));
        assert_eq!(transmit(&mut stack, interface).unwrap()[28..32], inner.octets()); // ARP sender

        // without the /25, its first address is a host again, and the last one,
        // also the last of the /24, stays reserved
        stack.remove_address(interface, inner).unwrap();
        let ping = |stack: &mut Stack, n| receive(stack, interface, &ping_from(Ipv4Addr::new(10, 77, 0, n)));
        assert_eq!(ping(&mut stack, 128), Received::Handled);
        assert_eq!(ping(&mut stack, 255), Received::Dropped(DropReason::BadSource));
    }

    #[test]
    fn a_network_stays_while_it_has_an_address() {
        use core::net::SocketAddrV4;

        let other = Ipv4Addr::new(10, 77, 0, 3);
        let mut stack = Stack::new([0; 16]);
        let interface = stack.add_interface(CONFIG).unwrap();
        stack.add_address(interface, other, 24).unwrap(); // the network is reached from it
        stack.add_address(interface, Ipv4Addr::new(10, 77, 0, 130), 32).unwrap(); // inside, but its own network
        stack.add_address(interface, IP, 24).unwrap();
        stack.add_address(interface, other, 24).unwrap(); // already there: nothing changes
        // A send bound to IP keeps its route when the ARP sender changes
        let socket = stack.udp_bind(SocketAddrV4::new(IP, 8080)).unwrap();
        stack
            .udp_send_to(socket, SocketAddrV4::new(PEER_IP, 9000), b"waiting")
            .unwrap();
        assert_eq!(transmit(&mut stack, interface).unwrap()[28..32], other.octets()); // ARP sender

        stack.remove_address(interface, other).unwrap();
        assert_eq!(transmit_at(SECOND, &mut stack, interface).unwrap(), ASK); // asked again, now from IP
    }

    #[test]
    fn an_own_address_hides_a_reserved_one() {
        let (mut stack, interface) = new_stack(CONFIG);
        let broadcast = Ipv4Addr::new(10, 77, 0, 255);
        let request = arp(Operation::REQUEST, PEER_MAC, PEER_IP, broadcast);
        stack.add_address(interface, broadcast, 32).unwrap();
        receive(&mut stack, interface, &request);
        assert!(transmit(&mut stack, interface).is_some());

        // reserved again without the own one
        stack.remove_address(interface, broadcast).unwrap();
        let received = receive(&mut stack, interface, &ping_from(broadcast));
        assert_eq!(received, Received::Dropped(DropReason::BadSource));

        // own before its network, and after it
        stack.remove_address(interface, IP).unwrap();
        stack.add_address(interface, broadcast, 32).unwrap();
        stack.add_address(interface, IP, 24).unwrap();
        stack.remove_address(interface, IP).unwrap();
        receive(&mut stack, interface, &request);
        assert!(transmit(&mut stack, interface).is_some());
    }

    #[test]
    fn sends_to_other_networks_through_gateways() {
        let anywhere = Ipv4Addr::new(0, 0, 0, 0);
        let far = Ipv4Addr::new(192, 0, 2, 1);
        let (mut stack, interface) = stack_with_peer(CONFIG);
        let ping = |stack: &mut Stack, ip| {
            let mut frame = ping_from(ip);
            frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x0f]); // not the gateway's MAC
            receive(stack, interface, &frame)
        };
        let no_route = Received::Dropped(DropReason::NoRoute);

        // without a route, only the network is reached
        assert_eq!(ping(&mut stack, far), no_route);
        assert_eq!(transmit(&mut stack, interface), None);

        // through the peer
        stack.add_route(interface, anywhere, 0, Some(PEER_IP)).unwrap();
        assert_eq!(ping(&mut stack, far), Received::Handled);
        let reply = transmit(&mut stack, interface).unwrap();
        assert_eq!(reply[..6], PEER_MAC.0);
        assert_eq!(reply[30..34], far.octets());

        // another default route replaces it, and a gateway that it does not know yet is
        // asked for
        let gateway = Ipv4Addr::new(10, 77, 0, 254);
        stack.add_route(interface, anywhere, 0, Some(gateway)).unwrap();
        assert_eq!(ping(&mut stack, far), Received::Handled);
        assert_eq!(transmit(&mut stack, interface).unwrap()[38..42], gateway.octets());
        // and a neighbor is still answered directly
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ECHO_REPLY);

        // a gateway that cannot be a neighbor is no way out
        for gateway in [
            Ipv4Addr::new(192, 0, 2, 254), // in another network
            IP,                            // the stack's own address
            Ipv4Addr::new(10, 77, 0, 255), // the broadcast address
        ] {
            stack.add_route(interface, anywhere, 0, Some(gateway)).unwrap();
            assert_eq!(ping(&mut stack, far), no_route, "{gateway}");
            assert_eq!(transmit(&mut stack, interface), None, "{gateway}");
        }

        stack.remove_route(interface, anywhere, 0).unwrap();
        assert_eq!(ping(&mut stack, far), no_route);

        // a route added before the address of its gateway's network is used once
        // it is added
        stack.remove_address(interface, IP).unwrap();
        stack.add_route(interface, anywhere, 0, Some(PEER_IP)).unwrap();
        stack.add_address(interface, IP, 24).unwrap();
        assert_eq!(ping(&mut stack, far), Received::Handled);
        assert_eq!(transmit(&mut stack, interface).unwrap()[38..42], PEER_IP.octets());
        receive(&mut stack, interface, &arp(Operation::REPLY, PEER_MAC, PEER_IP, IP));
        assert_eq!(transmit(&mut stack, interface).unwrap()[..6], PEER_MAC.0);

        // a longer prefix wins over the default route
        let network = Ipv4Addr::new(192, 0, 2, 0);
        let other = Ipv4Addr::new(10, 77, 0, 253);
        stack.add_route(interface, network, 24, Some(other)).unwrap();
        assert_eq!(ping(&mut stack, far), Received::Handled);
        assert_eq!(transmit(&mut stack, interface).unwrap()[38..42], other.octets());
        stack.remove_route(interface, network, 24).unwrap();
        assert_eq!(ping(&mut stack, far), Received::Handled);
    }

    #[test]
    fn reaches_a_gateway_outside_its_networks() {
        // an address alone in its network, as clouds give, and a route on the link
        // to the gateway
        let host = Ipv4Addr::new(203, 0, 113, 10);
        let gateway = Ipv4Addr::new(169, 254, 1, 1);
        let gateway_mac = MacAddress([0x02, 0, 0, 0, 0, 0x10]);
        let mut stack = Stack::new([0; 16]);
        let interface = stack.add_interface(CONFIG).unwrap();
        stack.add_address(interface, host, 32).unwrap();
        let newer = Ipv4Addr::new(198, 51, 100, 7);
        stack.add_address(interface, newer, 32).unwrap(); // the route is from the oldest
        stack.add_route(interface, gateway, 32, None).unwrap();
        let anywhere = Ipv4Addr::new(0, 0, 0, 0);
        stack.add_route(interface, anywhere, 0, Some(gateway)).unwrap();

        // a ping for the address, from another network
        let mut ping = ping_from(Ipv4Addr::new(192, 0, 2, 1));
        let mut packet = ipv4::Packet::new(&mut ping[ethernet::HEADER_LEN..]).unwrap();
        packet.set_destination(host);
        packet.fill_checksum();

        // it asks for the gateway, from the address
        let received = receive(&mut stack, interface, &ping);
        assert_eq!(received, Received::Handled);
        let ask = transmit(&mut stack, interface).unwrap();
        assert_eq!(ask[28..32], host.octets()); // ARP sender
        assert_eq!(ask[38..42], gateway.octets()); // ARP target

        // and answers through it, once it knows it
        receive(
            &mut stack,
            interface,
            &arp(Operation::REPLY, gateway_mac, gateway, host),
        );
        assert_eq!(transmit(&mut stack, interface).unwrap()[..6], gateway_mac.0);
    }

    #[test]
    fn addresses_and_routes_coexist() {
        let network = Ipv4Addr::new(10, 77, 0, 0);
        let broadcast = Ipv4Addr::new(10, 77, 0, 255);
        let gateway = Ipv4Addr::new(10, 77, 0, 254);
        let (mut stack, interface) = stack_with_peer(CONFIG);

        // a route can have the prefix of a network, of an own address or of a
        // reserved one
        for (route, prefix_len) in [(network, 24), (IP, 32), (broadcast, 32)] {
            stack.add_route(interface, route, prefix_len, Some(gateway)).unwrap();
        }
        // but the network wins, and those addresses are still not a source
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ECHO_REPLY);
        for source in [IP, broadcast] {
            let received = receive(&mut stack, interface, &ping_from(source));
            assert_eq!(received, Received::Dropped(DropReason::BadSource), "{source}");
        }
        // and removing the route leaves the network
        stack.remove_route(interface, network, 24).unwrap();
        receive(&mut stack, interface, &ECHO_REQUEST);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ECHO_REPLY);

        // an address can be added over the routes of its prefixes
        let other_network = Ipv4Addr::new(10, 88, 0, 0);
        let other_ip = Ipv4Addr::new(10, 88, 0, 1);
        let other_broadcast = Ipv4Addr::new(10, 88, 0, 255);
        for (route, prefix_len) in [(other_network, 24), (other_ip, 32), (other_broadcast, 32)] {
            stack.add_route(interface, route, prefix_len, Some(PEER_IP)).unwrap();
        }
        stack.add_address(interface, other_ip, 24).unwrap();

        // its network reaches a neighbor directly while it is there
        let neighbor = Ipv4Addr::new(10, 88, 0, 2);
        let received = receive(&mut stack, interface, &ping_from(neighbor));
        assert_eq!(received, Received::Handled);
        let ask = transmit(&mut stack, interface).unwrap();
        assert_eq!(ask[38..42], neighbor.octets()); // ARP target

        // and the route, once it is removed
        stack.remove_address(interface, other_ip).unwrap();
        receive(&mut stack, interface, &ping_from(neighbor));
        assert_eq!(transmit(&mut stack, interface).unwrap()[..6], PEER_MAC.0);
    }

    #[test]
    fn an_mtu_that_overflows_the_frame_length_is_refused() {
        let config = InterfaceConfig {
            mtu: usize::MAX,
            ..CONFIG
        };
        assert_eq!(Stack::new([0; 16]).add_interface(config), Err(Error::OutOfMemory));
    }

    #[test]
    fn unknown_interface_is_not_a_panic() {
        let (mut other, _) = new_stack(CONFIG);
        let unknown = other.add_interface(CONFIG).unwrap();
        let (mut stack, _) = new_stack(CONFIG);
        assert_eq!(stack.add_address(unknown, IP, 24), Err(Error::UnknownInterface));
        assert_eq!(
            stack.add_route(unknown, Ipv4Addr::new(0, 0, 0, 0), 0, Some(PEER_IP)),
            Err(Error::UnknownInterface)
        );
        let received = stack.receive(Duration::ZERO, unknown, &ARP_REQUEST);
        assert_eq!(received, Err(Error::UnknownInterface));
        assert_eq!(
            stack.transmit(Duration::ZERO, unknown, &mut []),
            Err(Error::UnknownInterface)
        );
    }
}
