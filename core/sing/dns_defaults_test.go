package sing

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/pkhosn/v2bx/conf"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func dnsTestContext() context.Context {
	return box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
}

func TestDefaultDNSStrategy(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		opts, err := loadSingOptions(dnsTestContext(), "", ipv6)
		if err != nil {
			t.Fatal(err)
		}
		want := "ipv4_only"
		if ipv6 {
			want = "prefer_ipv4"
		}
		out := opts.Outbounds[0].Options.(*option.DirectOutboundOptions)
		for _, got := range []option.DomainStrategy{opts.DNS.Strategy, opts.Route.DefaultDomainResolver.Strategy, out.DomainResolver.Strategy} {
			if got.String() != want {
				t.Fatalf("IPv6=%v: got %s want %s", ipv6, got.String(), want)
			}
		}
	}
	if _, err := loadSingOptions(dnsTestContext(), filepath.Join(t.TempDir(), "missing.json"), false); err == nil {
		t.Fatal("explicit missing file silently ignored")
	}
}

func TestExplicitDNSConfigurationPreserved(t *testing.T) {
	// An omitted strategy inherits the explicitly configured DNS strategy; even
	// as_is (whose Go value is zero) must not be changed by automatic detection.
	for _, strategy := range []string{"as_is", "prefer_ipv6", "prefer_ipv4", "ipv4_only", "ipv6_only"} {
		body := fmt.Sprintf(`{
 "dns":{"servers":[{"type":"udp","tag":"unlock","server":"4.4.4.4"}],"strategy":%q},
 "route":{"default_domain_resolver":{"server":"unlock"},"final":"custom"},
 "outbounds":[{"type":"direct","tag":"custom","domain_resolver":{"server":"unlock"}},
 {"type":"direct","tag":"explicit","domain_resolver":{"server":"unlock","strategy":"ipv4_only"}}]
}`, strategy)
		path := filepath.Join(t.TempDir(), "custom.json")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		opts, err := loadSingOptions(dnsTestContext(), path, false)
		if err != nil {
			t.Fatal(err)
		}
		out := opts.Outbounds[0].Options.(*option.DirectOutboundOptions)
		want := strategy
		if strategy == "as_is" {
			want = ""
		}
		if opts.DNS.Strategy.String() != want || out.DomainResolver.Strategy.String() != want || opts.Route.DefaultDomainResolver.Strategy.String() != want {
			t.Fatalf("explicit %s changed", strategy)
		}
		if opts.Route.Final != "custom" || out.DomainResolver.Server != "unlock" || opts.Outbounds[1].Options.(*option.DirectOutboundOptions).DomainResolver.Strategy.String() != "ipv4_only" {
			t.Fatal("custom routing/resolver changed")
		}
		after, _ := os.ReadFile(path)
		if string(after) != body {
			t.Fatal("custom file rewritten")
		}
	}
}

func TestDNSOriginTemplates(t *testing.T) {
	for _, name := range []string{"sing_origin.json", "sing_origin.dns-unlock.json"} {
		path := filepath.Join("..", "..", "example", name)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		opts, err := loadSingOptions(dnsTestContext(), path, false)
		if err != nil {
			t.Fatal(err)
		}
		want := "ipv4_only"
		if name == "sing_origin.dns-unlock.json" {
			want = "prefer_ipv4" // Explicit unlock template is preserved.
			if len(opts.DNS.Rules) == 0 || opts.DNS.Final != "cf" || len(opts.Route.RuleSet) == 0 {
				t.Fatal("unlock rules lost")
			}
		}
		if opts.DNS.Strategy.String() != want {
			t.Fatalf("%s: %s", name, opts.DNS.Strategy.String())
		}
		after, _ := os.ReadFile(path)
		if string(before) != string(after) {
			t.Fatal("template changed by loader")
		}
	}
}

// Verify the generated resolver with a real sing-box outbound, local DNS server
// and HTTP server. The DNS fixture offers an unreachable IPv6 address as well
// as a working IPv4 address, matching an IPv4-only host's failure scenario.
func TestAutoDNSIPv4Outbound(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			var answer dns.RR
			if q.Qtype == dns.TypeA {
				answer, _ = dns.NewRR(q.Name + " 60 IN A 127.0.0.1")
			} else if q.Qtype == dns.TypeAAAA {
				answer, _ = dns.NewRR(q.Name + " 60 IN AAAA 2001:db8::1")
			}
			if answer != nil {
				m.Answer = append(m.Answer, answer)
			}
		}
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	body := fmt.Sprintf(`{"dns":{"servers":[{"type":"udp","tag":"test-dns","server":"127.0.0.1","server_port":%d}]},"outbounds":[{"type":"direct","tag":"direct","domain_resolver":{"server":"test-dns"}}],"route":{"default_domain_resolver":{"server":"test-dns"}}}`, udp.LocalAddr().(*net.UDPAddr).Port)
	p := filepath.Join(t.TempDir(), "origin.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	opts, err := loadSingOptions(dnsTestContext(), p, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Context: dnsTestContext(), Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	out, found := b.Outbound().Outbound("direct")
	if !found {
		t.Fatal("direct outbound missing")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ipv4-ok") }))
	defer target.Close()
	port := target.Listener.Addr().(*net.TCPAddr).Port
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return out.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://ipv4-test.example:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || string(data) != "ipv4-ok" {
		t.Fatalf("HTTP result %q: %v", data, err)
	}
	// Also exercise the actual V2bX constructor with no OriginalPath.
	core, err := New(&conf.CoreConfig{Type: "sing", SingConfig: conf.NewSingConfig()})
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
}
