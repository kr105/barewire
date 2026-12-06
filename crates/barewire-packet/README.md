# barewire-packet

Zero-copy parsing and emission of Ethernet, ARP, IPv4 and ICMP packets

```rust
use barewire_packet::MacAddress;
use barewire_packet::ethernet::{EtherType, Frame};

fn main() -> Result<(), barewire_packet::Error> {
    // Write: fill in a zeroed buffer through a mutable view
    let mut buf = [0u8; 60];
    let mut frame = Frame::new(&mut buf[..])?;
    frame.set_destination(MacAddress::BROADCAST);
    frame.set_source(MacAddress([0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c]));
    frame.set_ethertype(EtherType::ARP);

    // Read: fields come straight from the buffer
    let frame = Frame::new(&buf[..])?;
    assert_eq!(frame.ethertype(), EtherType::ARP);
    println!("{frame}"); // 00:1B:21:3A:4F:5C -> FF:FF:FF:FF:FF:FF, ARP, 46 bytes
    Ok(())
}
```

Layers nest: the ARP packet is a view over the frame's payload, written in
place

```rust
use core::net::Ipv4Addr;

use barewire_packet::MacAddress;
use barewire_packet::arp::{self, Operation};
use barewire_packet::ethernet::{EtherType, Frame};

fn main() -> Result<(), barewire_packet::Error> {
    let mac = MacAddress([0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c]);
    let mut buf = [0u8; 60];
    let mut frame = Frame::new(&mut buf[..])?;
    frame.set_destination(MacAddress::BROADCAST);
    frame.set_source(mac);
    frame.set_ethertype(EtherType::ARP);

    let mut request = arp::Packet::new(frame.payload_mut())?;
    request.set_ethernet_ipv4();
    request.set_operation(Operation::REQUEST);
    request.set_sender_mac(mac);
    request.set_sender_ip(Ipv4Addr::new(192, 168, 1, 10));
    request.set_target_ip(Ipv4Addr::new(192, 168, 1, 1));

    let frame = Frame::new(&buf[..])?;
    let request = arp::Packet::new(frame.payload())?;
    println!("{request}"); // who-has 192.168.1.1 tell 192.168.1.10
    Ok(())
}
```
