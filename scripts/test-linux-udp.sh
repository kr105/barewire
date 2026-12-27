#!/usr/bin/env bash
# Run the Linux UDP tests with private TAP devices and no external network
set -euo pipefail
cd "$(dirname "$0")/.."

# Fetch and build dependencies before entering the isolated network
cargo test --locked --release -p barewire-host --test linux_udp --no-run

exec unshare --user --map-root-user --net --mount --propagation private bash -eu <<'EOF'
# TapDevice reads the MTU through sysfs, which must see this network namespace
mount -t sysfs sysfs /sys
ip link set lo up
ip address add 192.0.2.1/32 dev lo

for link in {1..10}; do
    case "$link" in
        1) mtu=68 ;;
        2) mtu=576 ;;
        4) mtu=9000 ;;
        5) mtu=65521 ;;
        *) mtu=1500 ;;
    esac
    name=bwudp$link
    ip tuntap add dev "$name" mode tap
    if [[ -e /proc/sys/net/ipv6/conf/$name/disable_ipv6 ]]; then
        echo 1 > "/proc/sys/net/ipv6/conf/$name/disable_ipv6"
    fi
    ip link set dev "$name" mtu "$mtu" up
    ip address add "10.77.$link.1/24" dev "$name"
done

cargo test --offline --locked --release -p barewire-host --test linux_udp -- --ignored --nocapture
EOF
