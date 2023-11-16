package shared

import (
	"os"
	"time"
)

const (
	EtcdLeaseTtl  = 15
	DnsTtl        = 15
	ShutdownDelay = 30 * time.Second
)

var (
	SafeShutdown = true
)

func init() {
	if _, ok := os.LookupEnv("UNSAFE_SHUTDOWN"); ok {
		SafeShutdown = false
	}
}
