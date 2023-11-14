package shared

import "time"

const (
	EtcdLeaseTtl  = 15
	DnsTtl        = 15
	ShutdownDelay = 30 * time.Second
)
