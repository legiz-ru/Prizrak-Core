package fakeip

import (
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
)

// ShouldSkippedSrc is ShouldSkipped with the client address available to the
// fake-ip-filter rules, so a SRC-IP-CIDR rule matches the client that asked
// (Medium1992/mihomo-proxy-ros core_patches/fakeip_src). ShouldSkipped stays
// for the callers that have no source.
func (p *Skipper) ShouldSkippedSrc(domain string, src netip.Addr) bool {
	if len(p.Rules) > 0 {
		metadata := &C.Metadata{Host: domain, SrcIP: src}
		for _, rule := range p.Rules {
			if matched, action := rule.Match(metadata, C.RuleMatchHelper{}); matched {
				return action == UseRealIP
			}
		}
		return false
	}
	return p.ShouldSkipped(domain)
}
