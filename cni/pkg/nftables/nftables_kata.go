// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nftables

import (
	"fmt"

	"sigs.k8s.io/knftables"

	"istio.io/istio/cni/pkg/config"
	"istio.io/istio/cni/pkg/iptables"
	istiolog "istio.io/istio/pkg/log"
	"istio.io/istio/tools/istio-nftables/pkg/builder"
)

// createInpodRulesKata is the kata-mode counterpart to CreateInpodRules. It runs inside
// the pod netns and is the nftables equivalent of iptables.createInpodRulesKata.
func (cfg *NftablesConfigurator) createInpodRulesKata(log *istiolog.Scope, podOverrides config.PodLevelOverrides) error {
	kataCfg, err := iptables.PrepareKataInpod(log, podOverrides)
	if err != nil {
		return err
	}

	ipv4Configurator := cfg.ipv4Only()

	// Add the routing first, since the rules mark traffic that depends on it.
	if err := ipv4Configurator.addLoopbackRoute(); err != nil {
		return err
	}
	if err := ipv4Configurator.addInpodMarkIPRule(); err != nil {
		return err
	}

	log.Info("native nftables enabled, using nft rules for inpod traffic redirection (kata mode)")

	rules, err := ipv4Configurator.appendInpodRulesKata(podOverrides, kataCfg)
	if err != nil {
		return err
	}
	builder.LogNftRules(rules)
	return nil
}

// ipv4Only returns a copy of cfg with IPv6 disabled, which kata mode does not support.
func (cfg *NftablesConfigurator) ipv4Only() *NftablesConfigurator {
	ipv4Config := *cfg.cfg
	ipv4Config.EnableIPv6 = false
	ipv4Configurator := *cfg
	ipv4Configurator.cfg = &ipv4Config
	return &ipv4Configurator
}

// appendInpodRulesKata builds and applies the complete in-pod rule set for a kata pod.
//
// The workload's traffic is forwarded through the pod netns instead of originating in it:
// it enters on the tap device, so it is redirected in prerouting rather than in output.
func (cfg *NftablesConfigurator) appendInpodRulesKata(
	podOverrides config.PodLevelOverrides,
	kataCfg iptables.KataInpodConfig,
) (*knftables.Transaction, error) {
	rb := builder.NewNftablesRuleBuilder(config.GetConfig(cfg.cfg))

	var redirectDNS bool
	switch podOverrides.DNSProxy {
	case config.PodDNSUnset:
		redirectDNS = cfg.cfg.RedirectDNS
	case config.PodDNSEnabled:
		redirectDNS = true
	case config.PodDNSDisabled:
		redirectDNS = false
	}

	quote := func(iface string) string { return `"` + iface + `"` }
	tap := quote(iptables.KataTapIface)
	podInterface := quote(kataCfg.PodInterface)
	probeIP := cfg.cfg.HostProbeSNATAddress.String()
	// Packets with this mark use table 100, which delivers everything locally.
	localMark := fmt.Sprintf("0x%x", config.InpodTProxyMark)
	ztunnelMark := fmt.Sprintf("0x%x", config.InpodMark)
	setLocalMark := "meta mark set meta mark & 0xfffff000 | " + localMark

	rb.AppendRule(PreroutingChain, AmbientMangleTable, "jump", IstioPreroutingChain)
	rb.AppendRule(OutputChain, AmbientMangleTable, "jump", IstioOutputChain)
	if redirectDNS {
		rb.AppendRule(PreroutingChain, AmbientRawTable, "jump", IstioPreroutingChain)
		rb.AppendRule(OutputChain, AmbientRawTable, "jump", IstioOutputChain)
	}
	rb.AppendRule(PreroutingChain, AmbientNatTable, "jump", IstioPreroutingChain)

	// The connmark cannot identify packets that conntrack considers invalid. Drop them, so
	// that they are not forwarded out of the pod without passing through ztunnel.
	rb.AppendRule(IstioPreroutingChain, AmbientMangleTable,
		"iifname", tap, "meta l4proto tcp", "ct state invalid", Counter, "drop")

	// Kubelet probes carry the fixed source address set by the host-side rules. They must
	// continue to the guest, so exclude them from the local delivery mark below.
	rb.AppendRule(IstioPreroutingChain, AmbientMangleTable,
		"meta l4proto tcp", "ip saddr", probeIP, Counter, "accept")

	// Deliver all other TCP traffic entering the pod to ztunnel.
	rb.AppendRule(IstioPreroutingChain, AmbientMangleTable,
		"iifname", podInterface, "meta l4proto tcp", Counter, setLocalMark)

	// ztunnel connects to the guest from the original client's address, so the guest's
	// replies are not addressed to the pod netns. Remember ztunnel's connections in the
	// connmark and deliver their replies locally.
	//
	// The iptables rules use "-m socket" for this. "socket wildcard 0" is the closest
	// nftables match, but it skips sockets in TIME_WAIT and orphaned FIN_WAIT2, so
	// late packets of a connection that ztunnel closed first would leave the pod.
	rb.AppendRule(IstioOutputChain, AmbientMangleTable,
		"meta l4proto tcp", "meta mark & 0xfff ==", ztunnelMark, Counter,
		"ct mark set ct mark & 0xfffff000 |", localMark)
	rb.AppendRule(IstioPreroutingChain, AmbientMangleTable,
		"meta l4proto tcp", "ct mark & 0xfff ==", localMark, Counter, setLocalMark)

	// ztunnel may connect to this pod's own HBONE listener through the pod IP, which is
	// otherwise routed to the guest.
	for _, ip := range kataCfg.PodIPv4 {
		rb.AppendRule(IstioOutputChain, AmbientMangleTable,
			"ip daddr", ip.String(), "tcp dport", fmt.Sprint(config.ZtunnelInboundPort), Counter, setLocalMark)
	}

	if redirectDNS {
		// Send the guest's DNS queries to ztunnel's DNS proxy, which only listens on
		// localhost. This depends on route_localnet, set by PrepareKataInpod.
		for _, proto := range []string{"udp", "tcp"} {
			rb.AppendRule(IstioPreroutingChain, AmbientNatTable,
				"iifname", tap, proto, "dport 53", Counter,
				"dnat ip to", fmt.Sprintf("127.0.0.1:%d", config.DNSCapturePort))
		}
		// Replies from the upstream DNS server belong to ztunnel, not to the guest.
		rb.AppendRule(IstioPreroutingChain, AmbientMangleTable,
			"iifname", podInterface, "udp sport 53", Counter, setLocalMark)

		// Give traffic between the proxy and upstream DNS servers its own conntrack zone.
		// See https://github.com/istio/istio/issues/33469
		rb.AppendRule(IstioOutputChain, AmbientRawTable,
			"udp dport 53", "meta mark & 0xfff ==", ztunnelMark, Counter, "ct zone set 1")
		rb.AppendRule(IstioPreroutingChain, AmbientRawTable,
			"udp sport 53", "meta mark & 0xfff !=", ztunnelMark, Counter, "ct zone set 1")
	}

	// Send the guest's outbound TCP traffic to ztunnel.
	rb.AppendRule(IstioPreroutingChain, AmbientNatTable,
		"iifname", tap, "meta l4proto tcp", Counter,
		"redirect to", ":"+fmt.Sprint(config.ZtunnelOutboundPort))

	if !podOverrides.IngressMode {
		// Do not redirect kubelet probes.
		rb.AppendRule(IstioPreroutingChain, AmbientNatTable,
			"meta l4proto tcp", "ip saddr", probeIP, Counter, "accept")
		// Send all other inbound TCP traffic to ztunnel's plaintext port. Port 15008 reaches
		// ztunnel's HBONE listener without a redirect.
		rb.AppendRule(IstioPreroutingChain, AmbientNatTable,
			"ip daddr != 127.0.0.1", "tcp dport !=", fmt.Sprint(config.ZtunnelInboundPort),
			"meta mark & 0xfff !=", ztunnelMark, Counter,
			"redirect to", ":"+fmt.Sprint(config.ZtunnelInboundPlaintextPort))
	}

	// Rewrite the source of kubelet probes to the guest's default gateway, so that the
	// guest can route the replies back.
	rb.AppendRule(PostroutingChain, AmbientNatTable,
		"oifname", tap, "meta l4proto tcp", "ip saddr", probeIP, Counter,
		"snat ip to", kataCfg.PodGatewayV4.String())

	return cfg.executeCommands(rb)
}
