package shared

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"time"

	etcdc "go.etcd.io/etcd/client/v3"
)

var (
	EtcdEndpoints = []string{
		"https://10.77.0.1:12379",
		"https://10.77.0.2:12379",
		"https://10.77.0.3:12379",
	}
	EtcdConfig etcdc.Config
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

	tlsDir, requireTLS := os.LookupEnv("XMIT_ETCD_TLS_DIR")
	if !requireTLS {
		tlsDir = "/etc/ssl/etcd"
	}
	certPEM, err := os.ReadFile(filepath.Join(tlsDir, "cert.pem"))
	if err != nil {
		if requireTLS {
			panic(err)
		}
		// No client certificates (dev machines, tests): connect without TLS.
		// Production machines always carry them.
		return
	}
	keyPEM, err := os.ReadFile(filepath.Join(tlsDir, "key.pem"))
	if err != nil {
		panic(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		panic(err)
	}
	ca := x509.NewCertPool()
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.pem"))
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
