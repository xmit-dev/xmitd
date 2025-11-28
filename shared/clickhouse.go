package shared

import (
	"os"
	"strings"
)

var (
	ClickHouseAddrs    = []string{"127.0.0.1:9000"}
	ClickHouseDatabase = "default"
	ClickHouseUsername = "default"
	ClickHousePassword = ""
	ClickHouseCluster  = "default"
)

func init() {
	if s, ok := os.LookupEnv("CLICKHOUSE_ADDRS"); ok {
		ClickHouseAddrs = strings.Split(s, ",")
	}
	if s, ok := os.LookupEnv("CLICKHOUSE_DATABASE"); ok {
		ClickHouseDatabase = s
	}
	if s, ok := os.LookupEnv("CLICKHOUSE_USERNAME"); ok {
		ClickHouseUsername = s
	}
	if s, ok := os.LookupEnv("CLICKHOUSE_PASSWORD"); ok {
		ClickHousePassword = s
	}
	if s, ok := os.LookupEnv("CLICKHOUSE_CLUSTER"); ok {
		ClickHouseCluster = s
	}
}
