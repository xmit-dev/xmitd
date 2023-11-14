package shared

import (
	"os"
)

var (
	OurDomain = "xmit.co"
)

func init() {
	if s, ok := os.LookupEnv("XMIT_DOMAIN"); ok {
		OurDomain = s
	}
}
