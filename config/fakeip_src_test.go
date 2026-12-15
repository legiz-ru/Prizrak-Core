package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// fake-ip-filter in rule mode takes SRC-IP-CIDR (Medium1992/mihomo-proxy-ros
// core_patches/fakeip_src); other IP rules stay refused.
func TestParseFakeIPRulesSrcIPCIDR(t *testing.T) {
	rules, err := parseFakeIPRules([]string{
		"SRC-IP-CIDR,192.168.1.50/32,real-ip",
		"DOMAIN-SUFFIX,example.com,real-ip",
		"MATCH,fake-ip",
	}, nil)
	require.NoError(t, err)
	require.Len(t, rules, 3)

	_, err = parseFakeIPRules([]string{"IP-CIDR,192.168.1.0/24,real-ip"}, nil)
	require.ErrorContains(t, err, "only domain-based rules and SRC-IP-CIDR allowed")
}
