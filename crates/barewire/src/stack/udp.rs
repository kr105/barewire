//! UDP sockets of one stack

use core::hash::BuildHasher;
use core::net::{Ipv4Addr, SocketAddrV4};

use hashbrown::HashMap;

use super::Stack;
use crate::{Error, Seed};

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
}

pub(super) struct Sockets {
    bound: HashMap<SocketAddrV4, Socket, Seed>,
    /// How many sockets use each port, so binding a wildcard never has to
    /// visit every socket
    per_port: HashMap<u16, usize, Seed>,
    last_generation: u64,
    max: usize,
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
    /// This leaves the binding unchanged and does not look up a route
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket or
    /// [`Error::InvalidAddress`] for port zero or an IP that cannot be a
    /// remote host. On error the previous peer is kept
    pub fn udp_connect(&mut self, id: UdpSocketId, peer: SocketAddrV4) -> Result<(), Error> {
        let socket = self.udp.get_mut(id)?;
        if peer.port() == 0 || !self.routes.can_be_remote(*peer.ip()) {
            return Err(Error::InvalidAddress);
        }
        socket.peer = Some(peer);
        Ok(())
    }

    /// Clears the peer, if any, leaving the socket bound
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_disconnect(&mut self, id: UdpSocketId) -> Result<(), Error> {
        self.udp.get_mut(id)?.peer = None;
        Ok(())
    }

    /// Returns the local binding, including `0.0.0.0` for a wildcard socket
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_local_addr(&self, id: UdpSocketId) -> Result<SocketAddrV4, Error> {
        self.udp.get(id)?;
        Ok(id.local)
    }

    /// Returns the socket's peer, or `None` if it is unconnected
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_peer_addr(&self, id: UdpSocketId) -> Result<Option<SocketAddrV4>, Error> {
        Ok(self.udp.get(id)?.peer)
    }

    /// Closes a UDP socket and releases its local binding
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_close(&mut self, id: UdpSocketId) -> Result<(), Error> {
        self.udp.close(id)
    }
}

impl Sockets {
    pub(super) const fn new(seed: Seed) -> Self {
        Self {
            bound: HashMap::with_hasher(seed),
            per_port: HashMap::with_hasher(seed),
            last_generation: 0,
            max: u16::MAX as usize,
        }
    }

    fn get(&self, id: UdpSocketId) -> Result<&Socket, Error> {
        self.bound
            .get(&id.local)
            .filter(|socket| socket.generation == id.generation)
            .ok_or(Error::UnknownSocket)
    }

    fn get_mut(&mut self, id: UdpSocketId) -> Result<&mut Socket, Error> {
        self.bound
            .get_mut(&id.local)
            .filter(|socket| socket.generation == id.generation)
            .ok_or(Error::UnknownSocket)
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
        self.bound.insert(local, Socket { generation, peer: None });
        self.last_generation = generation;
        Ok(UdpSocketId { local, generation })
    }

    fn close(&mut self, id: UdpSocketId) -> Result<(), Error> {
        self.get(id)?;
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
