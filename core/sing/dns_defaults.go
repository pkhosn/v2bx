package sing

import (
	"context"
	"fmt"
	"net"
	"os"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

// Connecting a UDP socket selects a route/source address without sending packets.
// This detects local IPv6 routing, not reachability of a particular remote site.
func hasIPv6Route() bool {
	c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 53})
	if err != nil {
		return false
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).IP
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

const defaultSingOptions = `{
  "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
  "outbounds": [{"type": "direct", "tag": "direct", "domain_resolver": {"server": "local-dns"}}],
  "route": {"final": "direct", "default_domain_resolver": {"server": "local-dns"}}
}`

func loadSingOptions(ctx context.Context, path string, ipv6 bool) (option.Options, error) {
	data := []byte(defaultSingOptions)
	if path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return option.Options{}, fmt.Errorf("read original config error: %w", err)
		}
	}
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		return options, fmt.Errorf("unmarshal original config error: %w", err)
	}
	// Inspect field presence separately: explicit "as_is" also has the zero value.
	raw, err := json.UnmarshalExtendedContext[map[string]any](ctx, data)
	if err != nil {
		return options, err
	}
	strategy := option.DomainStrategy(C.DomainStrategyIPv4Only)
	if ipv6 {
		strategy = option.DomainStrategy(C.DomainStrategyPreferIPv4)
	}
	if options.DNS != nil {
		if hasJSONField(raw["dns"], "strategy") {
			strategy = options.DNS.Strategy
		} else {
			options.DNS.Strategy = strategy
		}
	}
	if options.Route != nil && options.Route.DefaultDomainResolver != nil {
		route, _ := raw["route"].(map[string]any)
		if !hasJSONField(route["default_domain_resolver"], "strategy") {
			options.Route.DefaultDomainResolver.Strategy = strategy
		}
	}
	outbounds, _ := raw["outbounds"].([]any)
	for i := range options.Outbounds {
		direct, ok := options.Outbounds[i].Options.(*option.DirectOutboundOptions)
		if !ok || direct.DomainResolver == nil || i >= len(outbounds) {
			continue
		}
		outbound, _ := outbounds[i].(map[string]any)
		if !hasJSONField(outbound["domain_resolver"], "strategy") {
			direct.DomainResolver.Strategy = strategy
		}
	}
	return options, nil
}

func hasJSONField(value any, key string) bool {
	object, _ := value.(map[string]any)
	_, exists := object[key]
	return exists
}
