package shared

import (
	"os"
	"strings"
)

var (
	EtcdEndpoints = []string{"https://xmit0i.srv.us:2379", "https://xmit1i.srv.us:2379", "https://xmit2i.srv.us:2379"}
)

func init() {
	if s, ok := os.LookupEnv("XMIT_ETCD"); ok {
		EtcdEndpoints = strings.Split(s, ",")
	}
}
