package shared

import (
	"os"
)

var (
	OurDomain = "xmit.co"
	OurTeam   = "0"
)

func init() {
	if s, ok := os.LookupEnv("XMIT_DOMAIN"); ok {
		OurDomain = s
	}
	if s, ok := os.LookupEnv("XMIT_TEAM"); ok {
		OurTeam = s
	}
}
