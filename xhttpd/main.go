package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"github.com/dgrr/http2"
	"github.com/fxamacker/cbor/v2"
	"github.com/valyala/fasthttp"
	"github.com/xmit-co/xmit.co/shared"
	clientv3 "go.etcd.io/etcd/client/v3"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	httpPort  = flag.Int("http-port", 80, "Port for HTTP to bind to")
	httpsPort = flag.Int("https-port", 443, "Port for HTTPS to bind to")
)

func myIP(protocol int) (string, error) {
	resp, err := http.Get(fmt.Sprintf("https://%d.ident.me", protocol))
	if err != nil {
		return "", err
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func main() {
	sig := make(chan os.Signal)

	flag.Parse()

	etcd, err := clientv3.New(clientv3.Config{
		Endpoints:   shared.ETCD_ENDPOINTS,
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	httpListener, err := net.Listen("tcp", ":"+strconv.Itoa(*httpPort))
	if err != nil {
		log.Fatalf("Could not listen for HTTP: %v", err)
	}

	httpsListener, err := net.Listen("tcp", ":"+strconv.Itoa(*httpsPort))
	if err != nil {
		log.Fatalf("Could not listen for HTTPS: %v", err)
	}

	defer func() {
		err := httpsListener.Close()
		if err != nil {
			log.Printf("Could not close HTTPS listener (%v)", err)
		}
	}()

	httpServer := &fasthttp.Server{
		Handler: func(ctx *fasthttp.RequestCtx) {
			path := string(ctx.Path())
			if strings.HasPrefix(path, "/.well-known/acme-challenge/") {
				token := strings.TrimPrefix(path, "/.well-known/acme-challenge/")
				resp, err := etcd.Get(ctx, "/challenges/"+string(ctx.Host())+"/"+token)
				if err != nil {
					log.Printf("Could not get challenge (%v)", err)
					ctx.SetStatusCode(fasthttp.StatusInternalServerError)
					return
				}
				kvs := resp.Kvs
				if len(kvs) == 0 {
					log.Printf("No challenge found")
					ctx.SetStatusCode(fasthttp.StatusNotFound)
					return
				}
				ctx.SetStatusCode(fasthttp.StatusOK)
				ctx.SetBody(kvs[0].Value)
				return
			}
			ctx.SetStatusCode(fasthttp.StatusPermanentRedirect)
			ctx.URI().SetScheme("https")
			ctx.Response.Header.Set("Location", ctx.URI().String())
		},
	}

	httpsServer := &fasthttp.Server{
		Handler: func(ctx *fasthttp.RequestCtx) {
			ctx.SetStatusCode(fasthttp.StatusPermanentRedirect)
			ctx.Response.Header.Set("Location", "https://pcarrier.com/xmit.co"+string(ctx.Path()))
		},
	}
	http2.ConfigureServer(httpsServer)
	defer func() {
		err := httpsServer.Shutdown()
		if err != nil {
			log.Printf("Could not shutdown server (%v)", err)
		}
	}()

	lease, err := etcd.Grant(context.Background(), shared.ETCD_LEASE_TTL)
	if err != nil {
		log.Fatalf("Failed to grant lease (%s)", err)
	}

	defer func() {
		_, err := etcd.Revoke(context.Background(), lease.ID)
		if err != nil {
			log.Printf("Failed to revoke lease (%s)", err)
		}
		time.Sleep(shared.SHUTDOWN_DELAY)
	}()

	go func() {
		ch, err := etcd.KeepAlive(context.Background(), lease.ID)
		if err != nil {
			log.Printf("Could not keepalive lease (%v)", err)
			sig <- syscall.SIGKILL
		}
		for range ch {
		}
		log.Print("Lease ended")
		sig <- syscall.SIGTERM
	}()

	ipv4, err := myIP(4)
	if err == nil {
		_, err := etcd.Put(context.Background(), "/servers/v4/"+ipv4, ipv4, clientv3.WithLease(lease.ID))
		if err != nil {
			log.Fatalf("Failed to register IPv4 (%s)", err)
		}
		log.Printf("Registered IPv4: %s", ipv4)
	} else {
		log.Printf("Could not determine IPv4 (%v)", err)
		sig <- syscall.SIGKILL
	}
	ipv6, err := myIP(6)
	if err == nil {
		_, err := etcd.Put(context.Background(), "/servers/v6/"+ipv6, ipv6, clientv3.WithLease(lease.ID))
		if err != nil {
			log.Fatalf("Failed to register IPv6 (%s)", err)
		}
		log.Printf("Registered IPv6: %s", ipv6)
	} else {
		log.Printf("Could not determine IPv6 (%v)", err)
		sig <- syscall.SIGKILL
	}

	c := &tls.Config{
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			resp, err := etcd.Get(info.Context(), "/certs/"+info.ServerName)
			if err != nil {
				return nil, err
			}
			kvs := resp.Kvs
			if len(kvs) == 0 {
				return nil, fmt.Errorf("no certificate found for %s", info.ServerName)
			}
			t := shared.CertPair{}
			err = cbor.Unmarshal(kvs[0].Value, &t)
			if err != nil {
				return nil, err
			}
			pair, err := tls.X509KeyPair(t.Cert, t.Key)
			if err != nil {
				return nil, err
			}
			return &pair, nil
		},
		NextProtos: []string{
			"h2",
			"http/1.1",
		},
	}

	tlsListener := tls.NewListener(httpsListener, c)

	defer func() {
		err := tlsListener.Close()
		if err != nil {
			log.Printf("Could not close TLS listener (%v)", err)
		}
	}()

	go func() {
		err := httpServer.Serve(httpListener)
		if err != nil {
			log.Printf("Could not serve HTTP (%v)", err)
			sig <- syscall.SIGKILL
		}
	}()

	go func() {
		err := httpsServer.Serve(tlsListener)
		if err != nil {
			log.Printf("Could not serve HTTPS (%v)", err)
			sig <- syscall.SIGKILL
		}
	}()

	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL)
	s := <-sig
	log.Printf("Received signal %s", s)
	if s == syscall.SIGKILL {
		os.Exit(1)
	}
}
