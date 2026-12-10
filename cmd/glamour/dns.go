package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/getlantern/glamour"
)

// dnsCmd runs `glamour dns probe` and `glamour dns select` (§17.6).
func dnsCmd(args []string) {
	if len(args) == 0 {
		dnsUsage()
	}
	switch args[0] {
	case "probe":
		dnsProbe(args[1:])
	case "select":
		dnsSelect(args[1:])
	default:
		dnsUsage()
	}
}

func dnsUsage() {
	fmt.Fprint(os.Stderr, `usage:
  glamour dns probe --resolvers FILE[,FILE] --names NAME[,NAME] [--strategies FILE]
                    [--trusted URL] [--proxy URL] [--country CC] [--qtype A|AAAA]
                    [--wait 2s] [--parallel 16] [--no-tls]          > report.json
  glamour dns select [--max-resolvers 8] [--timeout D] report.json > profile.json

probe, run in-country, sends every name under every strategy (and unshaped)
to every resolver, and judges each answer against --trusted, a DoH URL
reached through --proxy (socks5:// or http://), out of the country; the
TLS checks of addresses go through it too, and without it none run, so
no address can be rejected. An interrupt writes
the report so far, marked incomplete, which select refuses.
Resolver files hold an address per line, # comments, as Soar's lists do.
--strategies is a JSON array of specs with dns.query rules.
select's --timeout is the client's attempt the profile is chosen for and
records: 2s, or the probe's --wait if shorter, by default, and never
longer than the --wait.
`)
	os.Exit(2)
}

func dnsProbe(args []string) {
	fs := flag.NewFlagSet("dns probe", flag.ExitOnError)
	fs.Usage = dnsUsage
	resolvers := fs.String("resolvers", "", "")
	names := fs.String("names", "", "")
	strategies := fs.String("strategies", "", "")
	trusted := fs.String("trusted", "https://dns.quad9.net/dns-query", "")
	proxy := fs.String("proxy", "", "")
	country := fs.String("country", "", "")
	qtype := fs.String("qtype", "A", "")
	wait := fs.Duration("wait", 2*time.Second, "")
	parallel := fs.Int("parallel", 16, "")
	noTLS := fs.Bool("no-tls", false, "")
	fs.Parse(args)
	if *resolvers == "" || *names == "" || fs.NArg() != 0 {
		dnsUsage()
	}
	cfg := glamour.DNSProbeConfig{Country: strings.ToUpper(*country), Wait: *wait, Parallel: *parallel}
	seen := map[netip.AddrPort]bool{}
	for _, f := range strings.Split(*resolvers, ",") {
		rs, err := readResolvers(f)
		if err != nil {
			fail(err)
		}
		for _, r := range rs {
			if !seen[r] {
				seen[r] = true
				cfg.Resolvers = append(cfg.Resolvers, r)
			}
		}
	}
	for _, n := range strings.Split(*names, ",") {
		if n = strings.TrimSpace(n); n != "" {
			cfg.Names = append(cfg.Names, n)
		}
	}
	if *strategies != "" {
		b, err := os.ReadFile(*strategies)
		if err != nil {
			fail(err)
		}
		if err := json.Unmarshal(b, &cfg.Strategies); err != nil {
			fail(fmt.Errorf("%s: %w", *strategies, err))
		}
	}
	hasNull := false
	for _, s := range cfg.Strategies {
		hasNull = hasNull || string(s) == "null"
	}
	if !hasNull {
		cfg.Strategies = append(cfg.Strategies, json.RawMessage("null")) // the baseline
	}
	switch strings.ToUpper(*qtype) {
	case "A":
		cfg.QType = 1
	case "AAAA":
		cfg.QType = 28
	default:
		dnsUsage()
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if *proxy != "" {
		u, err := url.Parse(*proxy)
		if err != nil {
			fail(err)
		}
		client.Transport = &http.Transport{Proxy: http.ProxyURL(u)}
	}
	cfg.Trusted = &glamour.DoHResolver{URL: *trusted, Client: client}
	switch {
	case *noTLS:
	case *proxy == "":
		// From in-country a blocked name's real server can look as dead
		// as a forged address, so checks run only out of the country.
		fmt.Fprintln(os.Stderr, "probe: no --proxy, so no TLS checks: suspects can't be rejected")
	case strings.HasPrefix(strings.ToLower(*proxy), "https://"):
		// The check would verify the proxy's certificate against each name.
		fmt.Fprintln(os.Stderr, "probe: an https --proxy, so no TLS checks: suspects can't be rejected")
	default:
		cfg.TLSCheck = glamour.DNSTLSCheck(client, 10*time.Second)
	}
	last := -1
	cfg.Progress = func(done, total int) {
		if pct := done * 100 / total; pct/5 != last/5 || done == total {
			last = pct
			fmt.Fprintf(os.Stderr, "\rprobe: %d/%d queries (%d%%)", done, total, pct)
			if done == total {
				fmt.Fprintln(os.Stderr)
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	rep, err := glamour.ProbeDNS(ctx, cfg)
	if rep != nil {
		writeJSON(rep) // on an interrupt too: marked incomplete
	}
	if err != nil {
		fmt.Fprintln(os.Stderr)
		fail(err)
	}
}

func dnsSelect(args []string) {
	fs := flag.NewFlagSet("dns select", flag.ExitOnError)
	fs.Usage = dnsUsage
	maxResolvers := fs.Int("max-resolvers", 8, "")
	timeout := fs.Duration("timeout", 0, "")
	fs.Parse(args)
	if fs.NArg() != 1 {
		dnsUsage()
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fail(err)
	}
	var rep glamour.DNSProbeReport
	if err := json.Unmarshal(b, &rep); err != nil {
		fail(fmt.Errorf("%s: %w", fs.Arg(0), err))
	}
	p, err := glamour.SelectDNSProfile(&rep, glamour.DNSSelectOptions{MaxResolvers: *maxResolvers, Timeout: *timeout})
	if err != nil {
		fail(err)
	}
	writeJSON(p)
}

// readResolvers reads an address (or address:port) per line, skipping
// blank lines and # comments.
func readResolvers(path string) ([]netip.AddrPort, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseResolvers(f, path)
}

func parseResolvers(r io.Reader, path string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		s, _, _ := strings.Cut(sc.Text(), "#")
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := (&glamour.DNSProfile{Resolvers: []string{s}}).ClientConfig()
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		out = append(out, p.Resolvers[0])
	}
	return out, sc.Err()
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fail(err)
	}
}
