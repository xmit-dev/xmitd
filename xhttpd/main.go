package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit.co/storage"
	etcdc "go.etcd.io/etcd/client/v3"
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

type server struct {
	etcd  *etcdc.Client
	cache *memcache.Client
	store storage.Storage
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	w.Header().Add("X-Frame-Options", "SAMEORIGIN")
	w.Header().Add("X-Content-Type-Options", "nosniff")
	w.Header().Add("Referrer-Policy", "no-referrer")
	if r.Host == shared.OurDomain || strings.HasSuffix(r.Host, ".0."+shared.OurDomain) {
		if strings.HasPrefix(r.URL.Path, "/api/cli/") {
			s.serveCLI(w, r)
			return
		}
		var session []byte
		if sessionCookie, err := r.Cookie("s"); err == nil {
			session, err = base64.RawURLEncoding.DecodeString(sessionCookie.Value)
			if err != nil {
				log.Printf("Could not decode session: %v", err)
			}
		}
		if len(session) == 0 {
			session = make([]byte, 32)
			if _, err := io.ReadFull(rand.Reader, session[:]); err != nil {
				log.Printf("Could not generate session: %v", err)
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "s",
				Value:    base64.RawURLEncoding.EncodeToString(session),
				Domain:   shared.OurDomain,
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
		}
		if strings.HasPrefix(r.URL.Path, "/api/web/") {
			log.Print("Got web API request")
			s.serveWebAPI(w, r, session)
			return
		}
	}
	s.serveSite(w, r)
}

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

type httpHandler struct {
	etcd *etcdc.Client
}

func (h httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		token := strings.TrimPrefix(path, "/.well-known/acme-challenge/")
		resp, err := h.etcd.Get(r.Context(), "/A/"+string(r.Host)+"/"+token)
		if err != nil {
			log.Printf("Could not get challenge: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		kvs := resp.Kvs
		if len(kvs) == 0 {
			log.Printf("No challenge found")
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(kvs[0].Value); err != nil {
			log.Printf("Could not write challenge: %v", err)
		}
		return
	}
	w.Header().Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	r.URL.Scheme = "https"
	r.URL.Host = r.Host
	w.Header().Add("Location", r.URL.String())
	w.WriteHeader(http.StatusPermanentRedirect)
}

func main() {
	sig := make(chan os.Signal, 1)
	ctx := context.Background()

	flag.Parse()

	e, err := etcdc.New(etcdc.Config{
		Endpoints:   shared.EtcdEndpoints,
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = e.Close()
	}()

	cache := memcache.New("127.0.0.1:11211")
	store, err := storage.New(cache)
	if err != nil {
		log.Fatalf("Failed to create storage (%s)", err)
	}

	srv := server{
		etcd:  e,
		cache: cache,
		store: store,
	}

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
			log.Printf("Could not close HTTPS listener: %v", err)
		}
	}()

	httpServer := &http.Server{
		Handler: httpHandler{etcd: e},
	}

	httpsServer := &http.Server{
		Handler: srv,
	}

	defer func() {
		err := httpsServer.Shutdown(ctx)
		if err != nil {
			log.Printf("Could not shutdown server: %v", err)
		}
	}()

	lease, err := e.Grant(ctx, shared.EtcdLeaseTtl)
	if err != nil {
		log.Fatalf("Failed to grant lease (%s)", err)
	}

	defer func() {
		_, err := e.Revoke(ctx, lease.ID)
		if err != nil {
			log.Printf("Failed to revoke lease (%s)", err)
		}
		if shared.SafeShutdown {
			time.Sleep(shared.ShutdownDelay)
		}
	}()

	go func() {
		ch, err := e.KeepAlive(ctx, lease.ID)
		if err != nil {
			log.Printf("Could not keepalive lease: %v", err)
			sig <- syscall.SIGTERM
		}
		for range ch {
		}
		log.Print("Lease ended")
		sig <- syscall.SIGTERM
	}()

	ipv4, err := myIP(4)
	if err == nil {
		_, err := e.Put(ctx, "/servers/v4/"+ipv4, ipv4, etcdc.WithLease(lease.ID))
		if err != nil {
			log.Fatalf("Failed to register IPv4 (%s)", err)
		}
		log.Printf("Registered IPv4: %s", ipv4)
	} else {
		log.Printf("Could not determine IPv4: %v", err)
		sig <- syscall.SIGTERM
	}
	ipv6, err := myIP(6)
	if err == nil {
		_, err := e.Put(ctx, "/servers/v6/"+ipv6, ipv6, etcdc.WithLease(lease.ID))
		if err != nil {
			log.Fatalf("Failed to register IPv6 (%s)", err)
		}
		log.Printf("Registered IPv6: %s", ipv6)
	} else {
		log.Printf("Could not determine IPv6: %v", err)
		sig <- syscall.SIGTERM
	}

	c := &tls.Config{
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if info.ServerName == "" {
				return nil, errors.New("no server name provided")
			}
			resp, err := e.Get(info.Context(), "/c/"+info.ServerName)
			if err != nil {
				return nil, err
			}
			kvs := resp.Kvs
			if len(kvs) == 0 {
				return nil, fmt.Errorf("no certificate found for %s", info.ServerName)
			}
			t := shared.CertPair{}
			if err = cbor.Unmarshal(kvs[0].Value, &t); err != nil {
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
			log.Printf("Could not close TLS listener: %v", err)
		}
	}()

	go func() {
		if err := httpServer.Serve(httpListener); err != nil {
			log.Printf("Could not serve HTTP: %v", err)
			sig <- syscall.SIGTERM
		}
	}()

	go func() {
		if err := httpsServer.Serve(tlsListener); err != nil {
			log.Printf("Could not serve HTTPS: %v", err)
			sig <- syscall.SIGTERM
		}
	}()

	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	s := <-sig
	log.Printf("Received signal %s", s)
}
