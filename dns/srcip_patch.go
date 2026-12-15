package dns

import (
	"context"
	"net/netip"

	"github.com/metacubex/mihomo/component/fakeip"
	icontext "github.com/metacubex/mihomo/context"

	D "github.com/miekg/dns"
)

// The two calls of fakeip_src (Medium1992/mihomo-proxy-ros
// core_patches/fakeip_src) from dns/server.go and dns/middleware.go.

// ctxWithSrc pulls the client address out of the DNS ResponseWriter.
func ctxWithSrc(w D.ResponseWriter) context.Context {
	ctx := context.Background()
	if w == nil {
		return ctx
	}
	addr := w.RemoteAddr()
	if addr == nil {
		return ctx
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return icontext.WithDNSSrcAddr(ctx, ap.Addr().Unmap())
	}
	return ctx
}

func shouldSkippedCtx(ctx context.Context, skipper *fakeip.Skipper, host string) bool {
	return skipper.ShouldSkippedSrc(host, icontext.DNSSrcAddrFrom(ctx))
}
