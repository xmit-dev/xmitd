package shared

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	OurTeam            = "0"
	SupportTeam        uint64
	OurDomain          = "xmit.co"
	FreeForAllSuffixes = []string{".xmit.dev", ".madethis.site"}
	ZeroPWDomain       = "0pw.me"
	FoundDomain        = "found.as"
	BeFoundDomain      = "be.found.as"
	FastDNSDomain      = "libk.org"
)

var AuthoritativeNameservers = [...]string{
	"i0.xmit.dev.",
	"i1.xmit.dev.",
	"i2.xmit.dev.",
}

func init() {
	if s, ok := os.LookupEnv("XMIT_TEAM"); ok {
		OurTeam = s
	}
	if s, ok := os.LookupEnv("SUPPORT_TEAM"); ok {
		if v, err := strconv.ParseUint(s, 10, 64); err == nil {
			SupportTeam = v
		}
	}
	if s, ok := os.LookupEnv("XMIT_DOMAIN"); ok {
		OurDomain = s
	}
	if s, ok := os.LookupEnv("ZEROPW_DOMAIN"); ok {
		ZeroPWDomain = s
	}
	if s, ok := os.LookupEnv("FOUND_DOMAIN"); ok {
		FoundDomain = s
	}
	if s, ok := os.LookupEnv("BE_FOUND_DOMAIN"); ok {
		BeFoundDomain = s
	}
	if s, ok := os.LookupEnv("FASTDNS_DOMAIN"); ok {
		FastDNSDomain = s
	}
}

// disallowedReachIP reports whether ip is in a range we refuse to probe, so a
// caller-supplied domain can't turn this into a scanner for loopback, private,
// link-local (incl. cloud metadata at 169.254.169.254), or CGNAT addresses.
func disallowedReachIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true // 100.64.0.0/10 (CGNAT)
	}
	return false
}

// reachClient is shared across calls so connections are reused. Its dialer
// rejects non-public destinations at connect time, after DNS resolution, which
// also defeats DNS-rebinding to an internal address.
var reachClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
			Control: func(network, address string, _ syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				if disallowedReachIP(net.ParseIP(host)) {
					return fmt.Errorf("refusing to connect to non-public address")
				}
				return nil
			},
		}).DialContext,
	},
}

// CheckDomainReachable verifies that a domain is pointed at us by checking
// if /.well-known/acme-challenge/xmit returns OurDomain. The probe honors ctx
// so a slow target can't pin the caller's goroutine past its deadline.
func CheckDomainReachable(ctx context.Context, domain string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://%s/.well-known/acme-challenge/xmit", domain), nil)
	if err != nil {
		return fmt.Errorf("invalid domain")
	}
	resp, err := reachClient.Do(req)
	if err != nil {
		return fmt.Errorf("domain not reachable")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("domain returned status %d", resp.StatusCode)
	}

	// Cap the read: we only compare against OurDomain, and the body is
	// attacker-influenced third-party content we must not echo back verbatim.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return fmt.Errorf("failed to read response")
	}

	if strings.TrimSpace(string(body)) != OurDomain {
		return fmt.Errorf("domain not pointed at us")
	}

	return nil
}
