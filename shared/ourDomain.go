package shared

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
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

// CheckDomainReachable verifies that a domain is pointed at us by checking
// if /.well-known/acme-challenge/xmit returns OurDomain
func CheckDomainReachable(domain string) error {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(fmt.Sprintf("http://%s/.well-known/acme-challenge/xmit", domain))
	if err != nil {
		return fmt.Errorf("domain not reachable: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("domain returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %v", err)
	}

	if strings.TrimSpace(string(body)) != OurDomain {
		return fmt.Errorf("domain not pointed at us (got %q)", string(body))
	}

	return nil
}
