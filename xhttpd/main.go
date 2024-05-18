package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/fxamacker/cbor/v2"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"github.com/likexian/doh-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmit.co/certs"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit.co/storage"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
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
	store  storage.Storage
	etcd   *etcdc.Client
	redis  *redis.Client
	cache  *memcache.Client
	solver *doh.DoH
	lego   *lego.Client
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	span := trace.SpanFromContext(r.Context())
	path := r.URL.Path
	span.SetAttributes(
		attribute.KeyValue{Key: "url.path", Value: attribute.StringValue(path)},
	)

	header := w.Header()
	header.Add("Server", "xmit")
	header.Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	header.Add("X-Frame-Options", "SAMEORIGIN")
	header.Add("X-Content-Type-Options", "nosniff")
	header.Add("Referrer-Policy", "no-referrer")
	header.Add("Alt-Svc", "h3=\":443\"; ma=3600")
	header.Add("Accept-Ranges", "bytes")
	hostname := strings.SplitN(r.Host, ":", 2)[0]
	if hostname == shared.OurDomain || strings.HasSuffix(hostname, "."+shared.OurTeam+"."+shared.OurDomain) {
		if strings.HasPrefix(r.URL.Path, "/api/cli/") {
			s.serveCLI(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/web/") {
			s.serveWebAPI(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/recover/") {
			key := strings.TrimPrefix(r.URL.Path, "/recover/")
			http.SetCookie(w, &http.Cookie{
				Name:     "xmit",
				Value:    key,
				Domain:   r.Host,
				Path:     "/",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
	}
	if hostname == shared.SignalingDomain && r.Header.Get("Upgrade") == "websocket" {
		s.serveSignaling(w, r)
		return
	}
	if hostname == shared.ZeroPWDomain && r.Method == "POST" {
		s.serveZeroPW(w, r)
		return
	}
	if hostname == shared.BeFoundDomain && r.Method == "POST" && r.URL.Path == "/api" {
		s.serveBeFound(w, r)
		return
	}
	if hostname == shared.FoundDomain {
		s.serveFound(w, r)
		return
	}
	s.serveSite(w, r)
}

func myIP(protocol int) (string, error) {
	resp, err := http.Get(fmt.Sprintf("https://%d.ident.me", protocol))
	if err != nil {
		resp, err = http.Get(fmt.Sprintf("https://%d.tnedi.me", protocol))
	}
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
	span := trace.SpanFromContext(r.Context())
	path := r.URL.Path
	span.SetAttributes(
		attribute.KeyValue{Key: "url.path", Value: attribute.StringValue(path)},
	)

	if strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		token := strings.TrimPrefix(path, "/.well-known/acme-challenge/")
		resp, err := h.etcd.Get(r.Context(), "/A/"+string(r.Host)+"/"+token, etcdc.WithSerializable())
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
	w.Header().Add("Alt-Svc", "h3=\":443\"; ma=3600")
	r.URL.Scheme = "https"
	r.URL.Host = r.Host
	w.Header().Add("Location", r.URL.String())
	w.WriteHeader(http.StatusPermanentRedirect)
}

func main() {
	sig := make(chan os.Signal, 1)
	ctx := context.Background()

	flag.Parse()

	otelShutdown, err := shared.SetupOTelSDK(ctx, "xhttpd")
	if err != nil {
		log.Fatalf("Failed to setup OTel (%s)", err)
	}
	defer func() {
		if err := otelShutdown(ctx); err != nil {
			log.Printf("Failed to shutdown OTel: %v", err)
		}
	}()

	e, err := etcdc.New(shared.EtcdConfig)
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

	solver := doh.Use(doh.CloudflareProvider, doh.GoogleProvider)

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		shared.Logger.Fatal("Failed to generate key", zap.Error(err))
	}

	user := certs.User{
		Key: privateKey,
	}

	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(cfg)
	if err != nil {
		shared.Logger.Fatal("Failed to create lego client", zap.Error(err))
	}

	err = client.Challenge.SetHTTP01Provider(&certs.EtcdProvider{Client: e})
	if err != nil {
		shared.Logger.Fatal("Failed to set HTTP01 provider", zap.Error(err))
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		shared.Logger.Fatal("Failed to register", zap.Error(err))
	}
	user.Registration = reg

	srv := server{
		store:  store,
		etcd:   e,
		redis:  redis.NewClient(&redis.Options{}),
		cache:  cache,
		solver: solver,
		lego:   client,
	}

	httpListener, err := net.Listen("tcp", ":"+strconv.Itoa(*httpPort))
	if err != nil {
		log.Fatalf("Could not listen for HTTP: %v", err)
	}

	httpsListener, err := net.Listen("tcp", ":"+strconv.Itoa(*httpsPort))
	if err != nil {
		log.Fatalf("Could not listen for HTTPS: %v", err)
	}

	udpListener, err := net.ListenPacket("udp", ":"+strconv.Itoa(*httpsPort))
	if err != nil {
		log.Fatalf("Could not listen for QUIC: %v", err)
	}

	defer func() {
		err := httpsListener.Close()
		if err != nil {
			log.Printf("Could not close HTTPS listener: %v", err)
		}
	}()

	httpHandler := otelhttp.NewHandler(httpHandler{etcd: e}, "http", otelhttp.WithPublicEndpoint(), otelhttp.WithMessageEvents(otelhttp.ReadEvents, otelhttp.WriteEvents))
	httpServer := &http.Server{
		Handler: httpHandler,
	}

	httpsHandler := otelhttp.NewHandler(srv, "https", otelhttp.WithPublicEndpoint(), otelhttp.WithMessageEvents(otelhttp.ReadEvents, otelhttp.WriteEvents))
	httpsServer := &http.Server{
		Handler: httpsHandler,
	}

	http3Server := &http3.Server{
		Handler: httpsHandler,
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
	if err != nil {
		log.Printf("Could not determine IPv4: %v", err)
	}
	ipv6, err := myIP(6)
	if err != nil {
		log.Printf("Could not determine IPv6: %v", err)
	}

	c := &tls.Config{
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certName := info.ServerName
			if certName == "" {
				return nil, errors.New("no server name provided")
			}
			resp, err := e.Get(info.Context(), "/c/"+certName, etcdc.WithSerializable())
			if err != nil {
				return nil, err
			}
			if len(resp.Kvs) == 0 && strings.HasPrefix(certName, "www.") {
				certName = certName[4:]
				resp, err = e.Get(info.Context(), "/c/"+certName, etcdc.WithSerializable())
				if err != nil {
					return nil, err
				}
			}
			if len(resp.Kvs) == 0 {
				return nil, fmt.Errorf("no certificate found for %s", certName)
			}
			t := shared.CertPair{}
			if err = cbor.Unmarshal(resp.Kvs[0].Value, &t); err != nil {
				return nil, err
			}
			pair, err := tls.X509KeyPair(t.Cert, t.Key)
			if err != nil {
				return nil, err
			}
			return &pair, nil
		},
		NextProtos: []string{
			"h3",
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

	quicListener, err := quic.Listen(udpListener, c, &quic.Config{})
	if err != nil {
		log.Fatalf("Could not listen for QUIC: %v", err)
	}

	go func() {
		for {
			ln, err := quicListener.Accept(ctx)
			if err != nil {
				log.Printf("Could not accept QUIC: %v", err)
				sig <- syscall.SIGTERM
			}
			go func() {
				if err := http3Server.ServeQUICConn(ln); err != nil {
					log.Printf("Could not serve QUIC: %v", err)
				}
			}()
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

	if ipv4 != "" {
		if _, err = e.Put(ctx, "/servers/v4/"+ipv4, ipv4, etcdc.WithLease(lease.ID)); err != nil {
			log.Fatalf("Failed to register IPv4 (%s)", err)
		}
		log.Printf("Registered IPv4: %s", ipv4)
	}
	if ipv6 != "" {
		if _, err = e.Put(ctx, "/servers/v6/"+ipv6, ipv6, etcdc.WithLease(lease.ID)); err != nil {
			log.Fatalf("Failed to register IPv6 (%s)", err)
		}
		log.Printf("Registered IPv6: %s", ipv6)
	}

	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	s := <-sig
	log.Printf("Received signal %s", s)
}
