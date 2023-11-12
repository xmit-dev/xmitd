package shared

import "time"

const (
	ETCD_LEASE_TTL = 15
	DNS_TTL        = 15
	SHUTDOWN_DELAY = 30 * time.Second
)
