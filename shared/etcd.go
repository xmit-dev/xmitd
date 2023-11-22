package shared

import (
	"os"
	"strings"
)

var (
	EtcdEndpoints = []string{"https://127.0.0.1:2379"}
)

func init() {
	if s, ok := os.LookupEnv("XMIT_ETCD"); ok {
		EtcdEndpoints = strings.Split(s, ",")
	}
}
