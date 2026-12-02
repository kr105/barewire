#!/usr/bin/env bash
# Bring up a TAP device for barewire on WSL2 (NAT networking mode), routed
# and masqueraded through the uplink so the stack reaches Windows and the
# internet:
#
#   barewire 10.77.0.x -> tap0 10.77.0.1 -> forward + MASQUERADE -> eth0 -> Windows -> internet
#
# Idempotent: every step checks the current state and changes only what
# differs, so it can run any number of times. Nothing here survives
# `wsl --shutdown`; run it again after WSL restarts.
#
# Settings, as environment variables:
#   TAP_DEV   device name                          (default: tap0)
#   TAP_ADDR  host side address of the TAP, CIDR   (default: 10.77.0.1/24)
#   TAP_USER  user allowed to open the device      (default: the invoking user, also under sudo)
#   UPLINK    interface toward Windows             (default: device of the default route)
#   TAP_MTU   MTU of the TAP                       (default: MTU of the uplink)

set -euo pipefail

die() {
    echo "tap-up: $*" >&2
    exit 1
}

# Dotted netmask for a prefix length, e.g. 24 -> 255.255.255.0
prefix_to_mask() {
    local bits=$1 octets=() i
    for i in 1 2 3 4; do
        if ((bits >= 8)); then
            octets+=(255)
            bits=$((bits - 8))
        else
            octets+=($((256 - (1 << (8 - bits)))))
            bits=0
        fi
    done
    local IFS=.
    echo "${octets[*]}"
}

# The subnet of a device's kernel route, e.g. 10.77.0.0/24
link_subnet() {
    ip -4 -o route show dev "$1" proto kernel scope link | awk '{ print $1; exit }'
}

# Insert a rule at the top of a chain unless it is already there
ensure_rule() {
    local table=$1 chain=$2
    shift 2
    if ! $SUDO iptables -t "$table" -C "$chain" "$@" 2>/dev/null; then
        $SUDO iptables -t "$table" -I "$chain" "$@"
        echo "added iptables rule: -t $table -I $chain $*"
    fi
}

TAP_DEV=${TAP_DEV:-tap0}
TAP_ADDR=${TAP_ADDR:-10.77.0.1/24}
TAP_USER=${TAP_USER:-${SUDO_USER:-$(id -un)}}
UPLINK=${UPLINK:-$(ip -4 route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')}

[[ $TAP_ADDR == */* ]] || die "TAP_ADDR must include a prefix length, e.g. 10.77.0.1/24"
[[ -n $UPLINK ]] || die "no default route; set UPLINK"
[[ -e /sys/class/net/$UPLINK ]] || die "uplink $UPLINK does not exist"
TAP_MTU=${TAP_MTU:-$(</sys/class/net/"$UPLINK"/mtu)}
TAP_UID=$(id -u "$TAP_USER" 2>/dev/null) || die "unknown user $TAP_USER"

SUDO=
((EUID == 0)) || SUDO=sudo

# Device: create it persistent and owned by TAP_USER, so barewire opens it without root
sys=/sys/class/net/$TAP_DEV
if [[ ! -e $sys ]]; then
    $SUDO ip tuntap add dev "$TAP_DEV" mode tap user "$TAP_USER"
    echo "created $TAP_DEV, owned by $TAP_USER"
else
    [[ -r $sys/tun_flags ]] || die "$TAP_DEV exists and is not a TUN/TAP device"
    (($(<"$sys/tun_flags") & 0x0002)) ||
        die "$TAP_DEV is a TUN device, not TAP; remove it with: sudo ip tuntap del dev $TAP_DEV mode tun"
    owner=$(<"$sys/owner")
    [[ $owner == "$TAP_UID" ]] ||
        die "$TAP_DEV is owned by uid $owner, not $TAP_USER; remove it with: sudo ip tuntap del dev $TAP_DEV mode tap"
fi

# Address: replace whatever is there if it is not exactly TAP_ADDR
current=$(ip -4 -o addr show dev "$TAP_DEV" | awk '{ print $4 }' | paste -sd ' ')
if [[ $current != "$TAP_ADDR" ]]; then
    $SUDO ip -4 addr flush dev "$TAP_DEV"
    $SUDO ip addr add "$TAP_ADDR" dev "$TAP_DEV"
    echo "set $TAP_DEV address to $TAP_ADDR"
fi

if [[ $(<"$sys/mtu") != "$TAP_MTU" ]]; then
    $SUDO ip link set dev "$TAP_DEV" mtu "$TAP_MTU"
    echo "set $TAP_DEV MTU to $TAP_MTU"
fi
if ! ip -o link show dev "$TAP_DEV" | grep -q '[<,]UP[,>]'; then
    $SUDO ip link set dev "$TAP_DEV" up
    echo "brought $TAP_DEV up"
fi

if [[ $(</proc/sys/net/ipv4/ip_forward) != 1 ]]; then
    $SUDO sysctl -qw net.ipv4.ip_forward=1
    echo "enabled IPv4 forwarding"
fi

TAP_NET=$(link_subnet "$TAP_DEV")
UPLINK_NET=$(link_subnet "$UPLINK")
UPLINK_IP=$(ip -4 -o addr show dev "$UPLINK" | awk '{ split($4, a, "/"); print a[1]; exit }')
[[ -n $TAP_NET && -n $UPLINK_NET && -n $UPLINK_IP ]] || die "could not read the subnets of $TAP_DEV and $UPLINK"

# Forwarding. Docker sets the FORWARD policy to DROP and wants local rules in DOCKER-USER
fwd_chain=FORWARD
if $SUDO iptables -S DOCKER-USER >/dev/null 2>&1; then
    fwd_chain=DOCKER-USER
fi
ensure_rule filter "$fwd_chain" -i "$TAP_DEV" -j ACCEPT
ensure_rule filter "$fwd_chain" -o "$TAP_DEV" -j ACCEPT

# Windows only translates its WSL subnet, so the TAP subnet leaves as the uplink address.
# Traffic to Windows itself keeps its real source
ensure_rule nat POSTROUTING -s "$TAP_NET" ! -d "$UPLINK_NET" -o "$UPLINK" -j MASQUERADE

# Keep TCP segments within the path MTU, in case barewire advertises a larger MSS
ensure_rule mangle FORWARD -i "$TAP_DEV" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ensure_rule mangle FORWARD -o "$TAP_DEV" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

cat <<EOF
$TAP_DEV ready: $TAP_ADDR, MTU $TAP_MTU, owned by $TAP_USER, NAT through $UPLINK ($UPLINK_IP)
barewire: an address in $TAP_NET, gateway ${TAP_ADDR%/*}, MTU $TAP_MTU

To reach $TAP_NET from Windows, run in an elevated PowerShell (the WSL address changes on every restart):
  route delete ${TAP_NET%/*} | Out-Null; route add ${TAP_NET%/*} mask $(prefix_to_mask "${TAP_NET#*/}") $UPLINK_IP
EOF
