package shared

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"strings"
	"time"

	etcdc "go.etcd.io/etcd/client/v3"
)

var (
	EtcdEndpoints = []string{"x0i.xmit.dev:2379", "x1i.xmit.dev:2379", "x2i.xmit.dev:2379"}
	EtcdConfig    etcdc.Config
)

func init() {
	if s, ok := os.LookupEnv("XMIT_ETCD"); ok {
		EtcdEndpoints = strings.Split(s, ",")
	}

	EtcdConfig = etcdc.Config{
		Endpoints:   EtcdEndpoints,
		DialTimeout: 5 * time.Second,
		Logger:      Logger,
	}

	certPEM, err := os.ReadFile("/etc/ssl/etcd/cert.pem")
	if err != nil {
		// No client certificates (dev machines, tests): connect without TLS.
		// Production machines always carry them.
		return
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
	EtcdConfig.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      ca,
	}
}
