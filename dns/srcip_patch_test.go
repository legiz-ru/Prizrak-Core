package dns

import (
	"net"
	"net/netip"
	"testing"

	icontext "github.com/metacubex/mihomo/context"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type srcTestWriter struct {
	D.ResponseWriter
	remote net.Addr
}

func (w srcTestWriter) RemoteAddr() net.Addr { return w.remote }

// The client address of a DNS query reaches the fake-ip-filter rules,
// IPv4-mapped addresses unmapped (core_patches/fakeip_src).
func TestCtxWithSrc(t *testing.T) {
	ctx := ctxWithSrc(srcTestWriter{remote: &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 5353}})
	require.Equal(t, netip.MustParseAddr("192.168.1.50"), icontext.DNSSrcAddrFrom(ctx))

	ctx = ctxWithSrc(srcTestWriter{remote: &net.TCPAddr{IP: net.ParseIP("::ffff:10.0.0.2"), Port: 53}})
	require.Equal(t, netip.MustParseAddr("10.0.0.2"), icontext.DNSSrcAddrFrom(ctx))

	require.False(t, icontext.DNSSrcAddrFrom(ctxWithSrc(nil)).IsValid())
	require.False(t, icontext.DNSSrcAddrFrom(ctxWithSrc(srcTestWriter{})).IsValid())
}
