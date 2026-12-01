# barewire-packet

Zero-copy parsing and emission of Ethernet packets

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
