package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"github.com/dgrr/http2"
	"github.com/valyala/fasthttp"
	clientv3 "go.etcd.io/etcd/client/v3"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

var (
	port      = flag.Int("https-port", 443, "Port for HTTPS to bind to")
	chainPath = flag.String("chain-path", "/etc/letsencrypt/live/xmit.co/fullchain.pem", "Path to the certificate chain")
	keyPath   = flag.String("key-path", "/etc/letsencrypt/live/xmit.co/privkey.pem", "Path to the private key")
)

var (
	server *fasthttp.Server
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

	listener, err := net.Listen("tcp", ":"+strconv.Itoa(*port))
	if err != nil {
		log.Fatalf("Could not listen: %v", err)
	}

	defer func() {
		err := listener.Close()
		if err != nil {
			log.Printf("Could not close HTTPS listener (%v)", err)
		}
	}()

	server := &fasthttp.Server{
		Handler: func(ctx *fasthttp.RequestCtx) {
			ctx.SetStatusCode(fasthttp.StatusPermanentRedirect)
			ctx.Response.Header.Set("Location", "https://pcarrier.com/xmit.co"+string(ctx.Path()))
		},
	}
	http2.ConfigureServer(server)
	defer func() {
		err := server.Shutdown()
		if err != nil {
			log.Printf("Could not shutdown server (%v)", err)
		}
	}()

	etcd, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{"https://xmit0i.srv.us:2379", "https://xmit1i.srv.us:2379", "https://xmit2i.srv.us:2379"},
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	lease, err := etcd.Grant(context.Background(), 30)
	if err != nil {
		log.Fatalf("Failed to grant lease (%s)", err)
	}

	defer func() {
		_, err := etcd.Revoke(context.Background(), lease.ID)
		if err != nil {
			log.Printf("Failed to revoke lease (%s)", err)
		}
		time.Sleep(30 * time.Second)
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

	cert, err := tls.LoadX509KeyPair(*chainPath, *keyPath)
	if err != nil {
		log.Fatalf("Could not load certificates (%v)", err)
	}

	c := &tls.Config{
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			log.Printf("Received connection for %s", info.ServerName)
			return &cert, nil
		},
		NextProtos: []string{
			"h2",
			"http/1.1",
		},
	}

	tlsListener := tls.NewListener(listener, c)

	defer func() {
		err := tlsListener.Close()
		if err != nil {
			log.Printf("Could not close TLS listener (%v)", err)
		}
	}()

	go func() {
		err := server.Serve(tlsListener)
		if err != nil {
			log.Printf("Could not serve (%v)", err)
			sig <- syscall.SIGTERM
		}
	}()

	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL)
	s := <-sig
	log.Printf("Received signal %s", s)
	if s == syscall.SIGKILL {
		os.Exit(1)
	}
}
