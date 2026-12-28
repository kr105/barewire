//! Allocation failures during a complete request and reply between two stacks

use std::net::SocketAddrV4;

use barewire::packet::ethernet::{EtherType, Frame};
use barewire::{DropReason, Drops, Error, Received, UdpDatagram, UdpSocketId};

use super::allocator;
use super::host::{Host, IP, PEER};

struct Endpoint {
    host: Host,
    socket: UdpSocketId,
    local: SocketAddrV4,
}

impl Endpoint {
    fn new(local: SocketAddrV4, peer: SocketAddrV4) -> Self {
        let mut host = Host::on_link(*local.ip());
        let socket = host.stack.udp_bind(local).unwrap();
        host.stack.udp_connect(socket, peer).unwrap();
        host.stack.set_udp_buffer_limits(1, 1472);
        Self { host, socket, local }
    }

    /// Delivers the next datagram, exchanging ARP frames if the sender needs a MAC
    fn deliver(&mut self, to: &mut Self) -> Received {
        let first = self.host.transmit().unwrap();
        if Frame::new(first).unwrap().ethertype() == EtherType::ARP {
            assert_eq!(to.host.receive(first), Received::Handled);
            assert_eq!(self.host.receive(to.host.transmit().unwrap()), Received::Handled);
            return to.host.receive(self.host.transmit().unwrap());
        }
        to.host.receive(first)
    }

    fn expect_idle(&mut self) {
        assert_eq!(self.host.stack.udp_next_event(), None);
        assert_eq!(self.host.stack.udp_recv(self.socket), Ok(None));
        assert_eq!(self.host.stack.next_deadline(), None);
        assert_eq!(self.host.transmit(), None);
    }

    /// Delivers one payload with application retries and counts allocation failures
    fn transfer(&mut self, to: &mut Self, payload: &[u8]) -> u64 {
        let first_send = self.host.stack.udp_send(self.socket, payload);
        if let Err(error) = first_send {
            assert_eq!(error, Error::OutOfMemory);
            self.expect_idle();
            self.host.stack.udp_send(self.socket, payload).unwrap();
        }
        let received = self.deliver(to);
        let dropped = received == Received::Dropped(DropReason::OutOfMemory);
        if dropped {
            to.expect_idle();
            // UDP cannot know about a drop on the other host. Only the application retries
            self.expect_idle();
            self.host.stack.udp_send(self.socket, payload).unwrap();
            assert_eq!(self.deliver(to), Received::Handled);
        } else {
            assert_eq!(received, Received::Handled);
        }

        let (socket, state) = to.host.stack.udp_next_event().unwrap();
        assert_eq!(socket, to.socket);
        assert!(state.readable);
        assert_eq!(state.send_capacity, None);
        let datagram = to.host.stack.udp_recv(socket).unwrap().unwrap();
        assert_eq!(
            datagram,
            UdpDatagram {
                interface: to.host.id,
                source: self.local,
                destination: to.local,
                payload,
            }
        );
        self.expect_idle();
        to.expect_idle();

        let counters = to.host.stack.counters(to.host.id).unwrap();
        assert_eq!(
            counters.drops,
            Drops {
                out_of_memory: u64::from(dropped),
                ..Drops::default()
            }
        );
        u64::from(first_send.is_err()) + counters.drops.out_of_memory + counters.not_learned
    }
}

/// Sets up the endpoints outside the probe so only the exchange can fail
fn exchange() -> impl FnOnce() -> u64 {
    let client = SocketAddrV4::new(IP, 8080);
    let server = SocketAddrV4::new(PEER, 9000);
    let mut a = Endpoint::new(client, server);
    let mut b = Endpoint::new(server, client);
    move || {
        let request = a.transfer(&mut b, b"fetch");
        // The reply forces both stacks to grow a buffer just returned by the request
        let payload: [u8; 1472] = std::array::from_fn(|i| i.to_le_bytes()[0]);
        let reply = b.transfer(&mut a, &payload);
        request + reply
    }
}

#[test]
fn every_allocation_in_a_cold_udp_exchange_can_fail_and_recover() {
    let (calls, failures) = allocator::count(exchange());
    assert_eq!(failures, 0);
    assert!(calls > 0);
    for n in 1..=calls {
        let failures = allocator::fail_at(n, exchange());
        assert_eq!(failures, 1, "allocation {n} of {calls}");
    }
}
