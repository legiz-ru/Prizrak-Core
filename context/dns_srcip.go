package context

import (
	"context"
	"net/netip"
)

// Part of fakeip_src (Medium1992/mihomo-proxy-ros core_patches/fakeip_src):
// the address of the client that asked a DNS question travels in the
// context, so that it reaches the fake-ip-filter rules without changing
// DNSContext.

type dnsSrcAddrKey struct{}

// WithDNSSrcAddr carries the address of the client that asked the question.
func WithDNSSrcAddr(ctx context.Context, addr netip.Addr) context.Context {
	return context.WithValue(ctx, dnsSrcAddrKey{}, addr)
}

// DNSSrcAddrFrom returns an invalid Addr for queries made inside the core
// (TUN hijack, resolving the proxies themselves): those keep the old behaviour.
func DNSSrcAddrFrom(ctx context.Context) netip.Addr {
	if ctx == nil {
		return netip.Addr{}
	}
	addr, _ := ctx.Value(dnsSrcAddrKey{}).(netip.Addr)
	return addr
}
