package fakeip_test

import (
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"
	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules"

	"github.com/stretchr/testify/require"
)

// SRC-IP-CIDR in fake-ip-filter matches the client that asked; a query with
// no client address (made inside the core) falls through to the next rules.
func TestSkipperShouldSkippedSrc(t *testing.T) {
	parse := func(tp, payload, target string) C.Rule {
		rule, err := R.ParseRule(tp, payload, target, nil, nil)
		require.NoError(t, err)
		return rule
	}
	skipper := &fakeip.Skipper{Rules: []C.Rule{
		parse("SRC-IP-CIDR", "192.168.1.50/32", fakeip.UseRealIP),
		parse("DOMAIN", "real.example", fakeip.UseRealIP),
		parse("MATCH", "", fakeip.UseFakeIP),
	}}
	tv := netip.MustParseAddr("192.168.1.50")
	other := netip.MustParseAddr("192.168.1.51")

	require.True(t, skipper.ShouldSkippedSrc("fake.example", tv))
	require.False(t, skipper.ShouldSkippedSrc("fake.example", other))
	require.False(t, skipper.ShouldSkippedSrc("fake.example", netip.Addr{}))
	require.True(t, skipper.ShouldSkippedSrc("real.example", other))
	require.False(t, skipper.ShouldSkipped("fake.example"))
}
