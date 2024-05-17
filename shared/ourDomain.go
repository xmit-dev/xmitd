package shared

import (
	"os"
)

var (
	OurTeam            = "0"
	OurDomain          = "xmit.co"
	FreeForAllSuffixes = []string{".xmit.dev", ".madethis.site"}
	ZeroPWDomain       = "0pw.me"
	FoundDomain        = "found.as"
	BeFoundDomain      = "be.found.as"
	SignalingDomain    = "signali.ng"
)

func init() {
	if s, ok := os.LookupEnv("XMIT_TEAM"); ok {
		OurTeam = s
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
	if s, ok := os.LookupEnv("SIGNALING_DOMAIN"); ok {
		SignalingDomain = s
	}
}
