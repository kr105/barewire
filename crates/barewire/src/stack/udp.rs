//! UDP sockets of one stack

use core::hash::BuildHasher;
use core::net::{Ipv4Addr, SocketAddrV4};

use barewire_packet::{ipv4, udp};
use hashbrown::HashMap;

use super::{InterfaceId, Stack};
use crate::neighbors::InsertError;
use crate::routes::Ipv4Route;
use crate::{DropReason, Error, Seed};

mod queue;

pub use queue::UdpDatagram;
use queue::{Buffers, Queue, QueueError};

/// Dynamic ports run from 49152 through 65535 (RFC 6335, section 6)
const FIRST_EPHEMERAL: u16 = 49152;
const EPHEMERAL_COUNT: u16 = u16::MAX - FIRST_EPHEMERAL + 1;

/// A UDP socket of the [`Stack`] that returned it from [`Stack::udp_bind`]
///
/// Use this handle only with its own stack. Copies refer to the same
/// socket. Closing it invalidates all of them, even if another socket
/// binds the same address and port
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSocketId {
    local: SocketAddrV4,
    generation: u64,
}

struct Socket {
    generation: u64,
    peer: Option<SocketAddrV4>,
    incoming: Queue,
    outgoing: Queue,
}

type Bindings = HashMap<SocketAddrV4, Socket, Seed>;

pub(super) struct Sockets {
    bound: Bindings,
    /// How many sockets use each port, so binding a wildcard never has to
    /// visit every socket
    per_port: HashMap<u16, usize, Seed>,
    last_generation: u64,
    max: usize,
    buffers: Buffers,
}

impl Stack {
    /// Sets the maximum number of open UDP sockets, initially 65 535
    ///
    /// Lowering the limit leaves existing sockets open
    pub fn set_max_udp_sockets(&mut self, max: usize) {
        self.udp.max = max;
    }

    /// Opens a UDP socket and binds it to a local address and port
    ///
    /// `0.0.0.0` reserves the port on all local addresses, including ones
    /// added later. Distinct local IPs can share a port. Removing an IP
    /// leaves its binding in place until [`udp_close`](Self::udp_close)
    ///
    /// Port zero asks for an available ephemeral port in 49152..=65535
    /// (RFC 6335, section 6). Read it with [`udp_local_addr`](Self::udp_local_addr)
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidAddress`] for a specific IP the stack does not own,
    /// [`Error::AddressInUse`] if the port is taken or no ephemeral port
    /// is available, [`Error::SocketLimitReached`] if the socket limit is
    /// reached, and [`Error::OutOfMemory`] if the tables cannot grow. Nothing
    /// is bound on error
    pub fn udp_bind(&mut self, local: SocketAddrV4) -> Result<UdpSocketId, Error> {
        if !local.ip().is_unspecified() && !self.routes.is_local(*local.ip()) {
            return Err(Error::InvalidAddress);
        }
        self.udp.bind(local)
    }

    /// Sets or replaces the peer of a UDP socket without sending a packet
    ///
    /// Only new datagrams from this IP and port will be accepted, and
    /// [`udp_send`](Self::udp_send) will use it as the destination. The
    /// binding and both queues stay unchanged. No route is looked up
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket or
    /// [`Error::InvalidAddress`] for port zero or an IP that cannot be a
    /// remote host. On error the previous peer is kept
    pub fn udp_connect(&mut self, id: UdpSocketId, peer: SocketAddrV4) -> Result<(), Error> {
        let socket = id.get_mut(&mut self.udp.bound)?;
        if peer.port() == 0 || !self.routes.can_be_remote(*peer.ip()) {
            return Err(Error::InvalidAddress);
        }
        socket.peer = Some(peer);
        Ok(())
    }

    /// Clears the default destination and accepts datagrams from any peer
    /// again, keeping the binding and both queues
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_disconnect(&mut self, id: UdpSocketId) -> Result<(), Error> {
        id.get_mut(&mut self.udp.bound)?.peer = None;
        Ok(())
    }

    /// Returns the local binding, including `0.0.0.0` for a wildcard socket
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_local_addr(&self, id: UdpSocketId) -> Result<SocketAddrV4, Error> {
        id.get(&self.udp.bound)?;
        Ok(id.local)
    }

    /// Returns the socket's peer, or `None` if it is unconnected
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_peer_addr(&self, id: UdpSocketId) -> Result<Option<SocketAddrV4>, Error> {
        Ok(id.get(&self.udp.bound)?.peer)
    }

    /// Sets how many incoming datagrams can wait on this socket, initially 32
    ///
    /// Empty datagrams count too. Lowering the limit keeps queued datagrams
    /// and drops new arrivals until there is room. Zero disables reception
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_set_receive_limit(&mut self, id: UdpSocketId, datagrams: usize) -> Result<(), Error> {
        id.get_mut(&mut self.udp.bound)?.incoming.limit = datagrams;
        Ok(())
    }

    /// Takes the oldest datagram from the socket, or returns `Ok(None)`
    /// if its queue is empty
    ///
    /// The payload borrows the stack's buffer. Finish reading it before
    /// calling the stack again
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_recv(&mut self, id: UdpSocketId) -> Result<Option<UdpDatagram<'_>>, Error> {
        let socket = id.get_mut(&mut self.udp.bound)?;
        Ok(socket.incoming.pop(&mut self.udp.buffers))
    }

    /// Sets how many outgoing datagrams can wait on this socket, initially 32
    ///
    /// Empty datagrams count too. Lowering the limit keeps queued datagrams
    /// and refuses new sends until there is room. Zero disables new sends
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_set_send_limit(&mut self, id: UdpSocketId, datagrams: usize) -> Result<(), Error> {
        id.get_mut(&mut self.udp.bound)?.outgoing.limit = datagrams;
        Ok(())
    }

    /// Queues a complete datagram for the peer set by [`udp_connect`](Self::udp_connect)
    ///
    /// As with [`udp_send_to`](Self::udp_send_to), success means that the
    /// stack copied the payload. [`Stack::transmit`] does not yet emit UDP frames
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotConnected`] if the socket has no peer, or the
    /// same errors as [`udp_send_to`](Self::udp_send_to)
    pub fn udp_send(&mut self, id: UdpSocketId, payload: &[u8]) -> Result<(), Error> {
        self.queue_udp(id, None, payload)
    }

    /// Queues a complete datagram for `destination` without changing the peer
    ///
    /// A wildcard socket takes its source address from the route. The stack
    /// copies the payload, which may be empty, and starts ARP if necessary
    /// using the last time supplied to the stack. After an idle period,
    /// call [`Stack::advance_time`] before sending. Changing peers keeps
    /// queued sends. [`Stack::transmit`] does not yet emit UDP frames
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket, [`Error::InvalidAddress`]
    /// for a removed local address, port zero or an invalid remote IP,
    /// [`Error::NoRoute`] if no route can reach the destination from this socket,
    /// [`Error::DatagramTooLong`] if the packet exceeds the outgoing MTU or the
    /// IPv4 length limit, [`Error::SendQueueFull`] at the socket's send limit,
    /// [`Error::NeighborTableFull`] if ARP cannot start another lookup,
    /// or [`Error::OutOfMemory`] if storage cannot grow. Nothing is queued on error
    pub fn udp_send_to(&mut self, id: UdpSocketId, destination: SocketAddrV4, payload: &[u8]) -> Result<(), Error> {
        self.queue_udp(id, Some(destination), payload)
    }

    /// Selects the endpoints and checks the route and packet length before
    /// committing a datagram to the socket's send queue
    fn queue_udp(&mut self, id: UdpSocketId, destination: Option<SocketAddrV4>, payload: &[u8]) -> Result<(), Error> {
        let socket = id.get_mut(&mut self.udp.bound)?;
        let destination = destination.or(socket.peer).ok_or(Error::NotConnected)?;
        if destination.port() == 0 {
            return Err(Error::InvalidAddress);
        }
        let local = *id.local.ip();
        let remote = *destination.ip();
        let Some(route) = self.routes.lookup(local, remote, None) else {
            // A binding and peer can outlive the addresses that made them valid
            let missing_source = !local.is_unspecified() && !self.routes.is_local(local);
            if missing_source || !self.routes.can_be_remote(remote) {
                return Err(Error::InvalidAddress);
            }
            return Err(Error::NoRoute);
        };

        // The IPv4 total length includes both headers (RFC 791, section 3.1)
        let interface = &mut self.interfaces[route.interface.0];
        let max_packet = interface.mtu().min(usize::from(u16::MAX));
        if payload.len() > max_packet - ipv4::MIN_HEADER_LEN - udp::HEADER_LEN {
            return Err(Error::DatagramTooLong);
        }

        let datagram = UdpDatagram {
            interface: route.interface,
            source: SocketAddrV4::new(route.source, id.local.port()),
            destination,
            payload,
        };
        // Reserve the payload before starting ARP so a failed send cannot
        // evict a neighbor or leave a new request behind
        let index = socket
            .outgoing
            .prepare_send(&mut self.udp.buffers, datagram, route.next_hop)
            .map_err(|err| match err {
                QueueError::Full => Error::SendQueueFull,
                QueueError::OutOfMemory => Error::OutOfMemory,
            })?;
        if let Err(err) = interface.resolve_neighbor(self.now, route.next_hop) {
            self.udp.buffers.release(index);
            return Err(match err {
                InsertError::Full => Error::NeighborTableFull,
                InsertError::OutOfMemory => Error::OutOfMemory,
            });
        }
        socket.outgoing.append(&mut self.udp.buffers, index);
        Ok(())
    }

    /// Closes a UDP socket, discards both queues and releases its binding
    /// and any ARP lookups that no other packet needs
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_close(&mut self, id: UdpSocketId) -> Result<(), Error> {
        self.udp.close(id, |route, last| {
            if last {
                self.interfaces[route.interface.0].cancel_unused_lookup(route.next_hop);
            }
        })
    }
}

impl UdpSocketId {
    fn get(self, bound: &Bindings) -> Result<&Socket, Error> {
        bound
            .get(&self.local)
            .filter(|socket| socket.generation == self.generation)
            .ok_or(Error::UnknownSocket)
    }

    fn get_mut(self, bound: &mut Bindings) -> Result<&mut Socket, Error> {
        bound
            .get_mut(&self.local)
            .filter(|socket| socket.generation == self.generation)
            .ok_or(Error::UnknownSocket)
    }
}

impl Sockets {
    pub(super) const fn new(seed: Seed) -> Self {
        Self {
            bound: HashMap::with_hasher(seed),
            per_port: HashMap::with_hasher(seed),
            last_generation: 0,
            max: u16::MAX as usize,
            buffers: Buffers::new(seed),
        }
    }

    /// Finds the unique binding for a local endpoint in either direction
    fn bound_socket(bound: &mut Bindings, local: SocketAddrV4) -> Option<&mut Socket> {
        if bound.contains_key(&local) {
            return bound.get_mut(&local);
        }
        let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local.port());
        bound.get_mut(&wildcard)
    }

    /// Delivers a validated datagram to the socket bound to its destination
    pub(super) fn receive(&mut self, datagram: UdpDatagram<'_>) -> Result<(), DropReason> {
        let socket = Self::bound_socket(&mut self.bound, datagram.destination).ok_or(DropReason::NoUdpSocket)?;
        if socket.peer.is_some_and(|peer| peer != datagram.source) {
            return Err(DropReason::WrongUdpPeer);
        }
        socket
            .incoming
            .receive(&mut self.buffers, datagram)
            .map_err(|err| match err {
                QueueError::Full => DropReason::UdpQueueFull,
                QueueError::OutOfMemory => DropReason::OutOfMemory,
            })
    }

    /// Releases only datagrams for the expired neighbor on this link
    pub(super) fn expire(&mut self, id: InterfaceId, ip: Ipv4Addr) -> usize {
        let mut dropped = 0;
        while let Some((index, source)) = self.buffers.first_send(id, ip) {
            let Some(socket) = Self::bound_socket(&mut self.bound, source) else {
                break;
            };
            socket.outgoing.remove(&mut self.buffers, index);
            dropped += 1;
        }
        dropped
    }

    /// Checks whether any socket has a datagram queued for this hop
    pub(super) fn has_sends(&self, id: InterfaceId, ip: Ipv4Addr) -> bool {
        self.buffers.first_send(id, ip).is_some()
    }

    /// Removes sends selected by their binding, original route and destination,
    /// reporting each removal and whether it was the last send for its hop
    pub(super) fn discard_sends(
        &mut self,
        mut discard: impl FnMut(Ipv4Addr, Ipv4Route, Ipv4Addr) -> bool,
        mut discarded: impl FnMut(Ipv4Route, bool),
    ) {
        for (local, socket) in &mut self.bound {
            socket.outgoing.discard_sends(
                &mut self.buffers,
                |route, destination| discard(*local.ip(), route, destination),
                &mut discarded,
            );
        }
    }

    /// Takes the oldest queued send for inspection by the socket tests
    #[cfg(test)]
    pub(super) fn pop_outgoing(&mut self, id: UdpSocketId) -> Option<UdpDatagram<'_>> {
        let socket = id.get_mut(&mut self.bound).unwrap();
        socket.outgoing.pop(&mut self.buffers)
    }

    fn bind(&mut self, mut local: SocketAddrV4) -> Result<UdpSocketId, Error> {
        if self.bound.len() >= self.max {
            return Err(Error::SocketLimitReached);
        }
        let generation = self.last_generation + 1;
        if local.port() == 0 {
            local.set_port(self.ephemeral_port(*local.ip(), generation)?);
        } else if !self.available(*local.ip(), local.port()) {
            return Err(Error::AddressInUse);
        }

        self.bound.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        self.per_port.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        *self.per_port.entry(local.port()).or_default() += 1;
        let socket = Socket {
            generation,
            peer: None,
            incoming: Queue::new(),
            outgoing: Queue::new(),
        };
        self.bound.insert(local, socket);
        self.last_generation = generation;
        Ok(UdpSocketId { local, generation })
    }

    fn close(&mut self, id: UdpSocketId, discarded: impl FnMut(Ipv4Route, bool)) -> Result<(), Error> {
        let socket = id.get_mut(&mut self.bound)?;
        socket.incoming.clear_received(&mut self.buffers);
        socket.outgoing.discard_sends(&mut self.buffers, |_, _| true, discarded);
        self.bound.remove(&id.local);
        let port = id.local.port();
        if let Some(count) = self.per_port.get_mut(&port) {
            *count -= 1;
            if *count == 0 {
                self.per_port.remove(&port);
            }
        }
        Ok(())
    }

    fn available(&self, ip: Ipv4Addr, port: u16) -> bool {
        if ip.is_unspecified() {
            return !self.per_port.contains_key(&port);
        }
        [Ipv4Addr::UNSPECIFIED, ip]
            .into_iter()
            .all(|ip| !self.bound.contains_key(&SocketAddrV4::new(ip, port)))
    }

    /// Start at a port chosen with the stack's secret seed, then try each
    /// port at most once, wrapping at the end (RFC 6056, section 3.3.1)
    fn ephemeral_port(&self, ip: Ipv4Addr, generation: u64) -> Result<u16, Error> {
        let hash = self.bound.hasher().hash_one((b"udp", generation));
        let [high, low, ..] = hash.to_be_bytes();
        let start = FIRST_EPHEMERAL + u16::from_be_bytes([high, low]) % EPHEMERAL_COUNT;
        (start..=u16::MAX)
            .chain(FIRST_EPHEMERAL..start)
            .find(|&port| self.available(ip, port))
            .ok_or(Error::AddressInUse)
    }
}
