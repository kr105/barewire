//! The ARP that an interface receives and sends

use core::net::Ipv4Addr;
use core::time::Duration;

use barewire_packet::arp::{self, Operation};
use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::{self as packet, MacAddress};

use super::{Interface, write_header};
use crate::counters::{BufferTooShort, DropReason};
use crate::neighbors::Confirmation;
use crate::routes::InterfaceRoutes;

impl Interface {
    /// Updates the sender's MAC, wakes waiting traffic and answers requests for
    /// this interface as in Packet Reception (RFC 826). A failed attempt to learn
    /// the sender still allows a reply using the MAC in the request
    ///
    /// A reply from a neighbor outside the table is dropped as unsolicited
    pub(super) fn handle_arp(
        &mut self,
        now: Duration,
        routes: InterfaceRoutes<'_>,
        frame: &Frame<&[u8]>,
        has_sends: impl FnOnce(Ipv4Addr) -> bool,
    ) -> Result<(), DropReason> {
        if frame.destination() != self.config.mac && !frame.destination().is_broadcast() {
            return Err(DropReason::NotForUs);
        }
        let packet = arp::Packet::new(frame.payload())?;
        let operation = packet.operation();
        if !packet.is_ethernet_ipv4() || !matches!(operation, Operation::REQUEST | Operation::REPLY) {
            return Err(DropReason::Unsupported);
        }
        let (sender_mac, sender_ip) = (packet.sender_mac(), packet.sender_ip());
        if sender_mac.is_multicast() {
            return Err(DropReason::BadSource);
        }

        let is_neighbor = routes.is_neighbor(sender_ip);
        let change = if is_neighbor {
            self.neighbors.confirm(now, sender_ip, sender_mac)
        } else {
            Confirmation::Missing
        };
        // Even a request for another host can complete our lookup (RFC 826)
        if change == Confirmation::Resolved {
            if has_sends(sender_ip) {
                self.neighbors.schedule_udp(sender_ip);
            }
            if let Some(reply) = self.replies.resolve(sender_ip) {
                write_header(reply, sender_mac, self.config.mac, EtherType::IPV4)?;
            }
        }
        let is_known = change != Confirmation::Missing;
        let target_ip = packet.target_ip();
        if !routes.is_own(target_ip) {
            return if is_known { Ok(()) } else { Err(DropReason::NotForUs) };
        }
        if operation == Operation::REPLY {
            return if !is_neighbor {
                Err(DropReason::BadSource)
            } else if is_known {
                Ok(())
            } else {
                Err(DropReason::Unsolicited)
            };
        }
        if is_neighbor && !is_known {
            let result = self.neighbors.learn(now, sender_ip, sender_mac);
            if result.is_err() {
                self.counters.not_learned += 1;
            }
        }

        let sender = (self.config.mac, target_ip);
        let payload = self.add_reply(sender_mac, EtherType::ARP, arp::LEN)?;
        write_arp(payload, Operation::REPLY, sender, (sender_mac, sender_ip))?;
        Ok(())
    }

    /// Writes the next due ARP request, if any
    pub(super) fn send_arp_request(
        &mut self,
        now: Duration,
        routes: InterfaceRoutes<'_>,
        buffer: &mut [u8],
    ) -> Option<Result<usize, BufferTooShort>> {
        loop {
            let (ip, mac) = self.neighbors.next_ask(now)?;
            let Some(address) = routes.address_for(ip) else {
                self.neighbors.forget(ip);
                continue;
            };
            let destination = mac.unwrap_or(MacAddress::BROADCAST);
            return Some(self.write_arp_request(buffer, destination, address, ip));
        }
    }

    /// Writes an ARP request from `address` for `ip` at the start of `buffer`,
    /// and returns its length
    fn write_arp_request(
        &self,
        buffer: &mut [u8],
        destination: MacAddress,
        address: Ipv4Addr,
        ip: Ipv4Addr,
    ) -> Result<usize, BufferTooShort> {
        let len = ethernet::HEADER_LEN + arp::LEN;
        let frame = buffer.get_mut(..len).ok_or(BufferTooShort)?;
        write_header(frame, destination, self.config.mac, EtherType::ARP)?;
        let sender = (self.config.mac, address);
        let target = (MacAddress([0; 6]), ip); // its MAC is what the request asks for
        let payload = &mut frame[ethernet::HEADER_LEN..];
        write_arp(payload, Operation::REQUEST, sender, target)?;
        Ok(len)
    }
}

/// Writes an ARP packet, whole
fn write_arp(
    packet: &mut [u8],
    operation: Operation,
    (sender_mac, sender_ip): (MacAddress, Ipv4Addr),
    (target_mac, target_ip): (MacAddress, Ipv4Addr),
) -> Result<(), packet::Error> {
    let mut packet = arp::Packet::new(packet)?;
    packet.set_ethernet_ipv4();
    packet.set_operation(operation);
    packet.set_sender_mac(sender_mac);
    packet.set_sender_ip(sender_ip);
    packet.set_target_mac(target_mac);
    packet.set_target_ip(target_ip);
    Ok(())
}
