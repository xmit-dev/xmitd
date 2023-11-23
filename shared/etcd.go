package shared

import (
	"crypto/tls"
	"crypto/x509"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"os"
	"strings"
	"time"
)

var (
	EtcdEndpoints = []string{"xmit0i.srv.us:2379", "xmit1i.srv.us:2379", "xmit2i.srv.us:2379"}
	EtcdConfig    etcdc.Config
)

func init() {
	if s, ok := os.LookupEnv("XMIT_ETCD"); ok {
		EtcdEndpoints = strings.Split(s, ",")
	}
	logCfg := zap.NewDevelopmentConfig()

	certPEM, err := os.ReadFile("/etc/ssl/etcd/cert.pem")
	if err != nil {
		panic(err)
	}
	keyPEM, err := os.ReadFile("/etc/ssl/etcd/key.pem")
	if err != nil {
		panic(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		panic(err)
	}
	ca := x509.NewCertPool()
	caPEM, err := os.ReadFile("/etc/ssl/etcd/ca.pem")
	if err != nil {
		panic(err)
	}
	if ok := ca.AppendCertsFromPEM(caPEM); !ok {
		panic("failed to append certs")
	}

	EtcdConfig = etcdc.Config{
		Endpoints:        EtcdEndpoints,
		AutoSyncInterval: 10 * time.Second,
		TLS: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      ca,
		},
		DialTimeout: 5 * time.Second,
		LogConfig:   &logCfg,
		DialOptions: []grpc.DialOption{
			grpc.WithStatsHandler(otelgrpc.NewClientHandler()),
		},
	}
}
