package proxy

import (
	"fmt"
	"net/netip"
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Always-blocked ranges (loopback, link-local/IMDS, multicast, unspecified, reserved, and
// 168.63.129.16, the Azure platform endpoint).
var alwaysBlockedRanges = mustPrefixes(
	"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fe80::/10", "fd00:ec2::254/128", "ff00::/8",
	"192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"2001:db8::/32", "3fff::/20", "5f00::/16", "100::/64", "fec0::/10", "192.88.99.0/24",
	"168.63.129.16/32",
)

// Private LAN ranges allowed only when a grant explicitly sets allow_private: true.
var privateLANRanges = mustPrefixes(
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
)

var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	teredo         = netip.MustParsePrefix("2001::/32")
	siitTranslated = netip.MustParsePrefix("::ffff:0:0:0/96")
	v4Compatible   = netip.MustParsePrefix("::/96")
)

func checkPublicAddr(addr netip.Addr) error {
	return checkAddr(addr, false)
}

func checkAddr(addr netip.Addr, allowPrivate bool) error {
	a := addr.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return fmt.Errorf("invalid IP address %q", addr)
	}
	if inAnyPrefix(alwaysBlockedRanges, a) {
		return fmt.Errorf("destination resolves to blocked address %s", a)
	}
	if !allowPrivate && inAnyPrefix(privateLANRanges, a) {
		return fmt.Errorf("destination resolves to non-public address %s", a)
	}
	if nat64Local.Contains(a) && !allowPrivate {
		return fmt.Errorf("destination resolves to local NAT64 address %s", a)
	}
	for _, emb := range embeddedIPv4(a) {
		if inAnyPrefix(alwaysBlockedRanges, emb) {
			return fmt.Errorf("destination resolves to translated blocked address %s (%s)", a, emb)
		}
		if !allowPrivate && inAnyPrefix(privateLANRanges, emb) {
			return fmt.Errorf("destination resolves to translated non-public address %s (%s)", a, emb)
		}
	}
	return nil
}

func inAnyPrefix(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func embeddedIPv4(a netip.Addr) []netip.Addr {
	if !a.Is6() || a.Is4In6() {
		return nil
	}
	b := a.As16()
	v4 := func(off int, invert bool) netip.Addr {
		var x [4]byte
		copy(x[:], b[off:off+4])
		if invert {
			for i := range x {
				x[i] ^= 0xff
			}
		}
		return netip.AddrFrom4(x)
	}
	switch {
	case nat64WellKnown.Contains(a), nat64Local.Contains(a), siitTranslated.Contains(a), v4Compatible.Contains(a):
		return []netip.Addr{v4(12, false)}
	case sixToFour.Contains(a):
		return []netip.Addr{v4(2, false)}
	case teredo.Contains(a):
		return []netip.Addr{v4(4, false), v4(12, true)}
	}
	return nil
}
