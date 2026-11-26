package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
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

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/fxamacker/cbor/v2"
	"github.com/go-acme/lego/v4/lego"
	"github.com/likexian/doh-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/redis/go-redis/v9"
	"github.com/xmit-co/xmitd/certs"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
)

var (
	listenAddress  = flag.String("listen-address", "", "IP address for HTTP, HTTPS, and QUIC listeners")
	registerServer = flag.Bool("register-server", true, "Register public IPs in the DNS serving pool")
	httpPort       = flag.Int("http-port", 80, "Port for HTTP to bind to")
	httpsPort      = flag.Int("https-port", 443, "Port for HTTPS to bind to")
)

type httpRequestLog struct {
	time         time.Time
	site         uint64
	domain       string
	path         string
	userAgent    string
	referer      string
	deviceType   string
	status       uint16
	contentType  string
	responseSize uint64
}

type server struct {
	store        storage.Storage
	etcd         *etcdc.Client
	redis        *redis.Client
	cache        *memcache.Client
	clickhouse   driver.Conn // may be nil if ClickHouse unavailable
	httpLogs     chan httpRequestLog
	solver       *doh.DoH
	lego         *lego.Client
	cliSemaphore chan struct{}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Add("Server", "xmit")
	header.Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	header.Add("X-Frame-Options", "SAMEORIGIN")
	header.Add("X-Content-Type-Options", "nosniff")
	header.Add("Referrer-Policy", "no-referrer")
	header.Add("Alt-Svc", "h3=\":443\"; ma=3600")
	header.Add("Accept-Ranges", "bytes")
	if serveACMEChallenge(w, r, s.etcd) {
		return
	}
	hostname := strings.SplitN(r.Host, ":", 2)[0]
	if hostname == shared.OurDomain {
		if r.URL.Path == "/.well-known/web-publication-protocol" {
			header.Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			response := fmt.Sprintf(`{"protocols":["xmit/0"],"url":"https://%s","apiKeyManagementUrl":"https://%s/admin/user"}`, shared.OurDomain, shared.OurDomain)
			if _, err := w.Write([]byte(response)); err != nil {
				log.Printf("Could not write web-publication-protocol response: %v", err)
			}
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/.well-known/oauth-authorization-server":
			s.serveXmitIndieAuthMetadata(w, r)
			return
		case r.Method == "POST" && r.URL.Path == "/indieauth":
			s.serveXmitIndieAuthVerify(w, r)
			return
		case r.Method == "POST" && r.URL.Path == "/indieauth/token":
			s.serveXmitIndieAuthToken(w, r)
			return
		case r.Method == "GET" && r.URL.Path == "/indieauth/token":
			s.serveIndieAuthTokenInfo(w, r)
			return
		case r.Method == "OPTIONS" && (r.URL.Path == "/indieauth" || r.URL.Path == "/indieauth/token" || r.URL.Path == "/.well-known/oauth-authorization-server"):
			serveIndieAuthPreflight(w)
			return
		}
		// GET /indieauth falls through to the site handler, which serves the
		// xmit.co SPA; it renders the IndieAuth consent screen.
		if strings.HasPrefix(r.URL.Path, "/api/web/") {
			s.serveWebAPI(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/unpause/") {
			s.serveUnpause(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/await-key/") {
			requestID := strings.TrimPrefix(r.URL.Path, "/api/await-key/")
			s.serveAwaitKey(w, r, requestID)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.serveClientAPI(w, r)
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
	if hostname == shared.ZeroPWDomain && r.Method == "POST" {
		s.serveZeroPW(w, r)
		return
	}
	if hostname == shared.BeFoundDomain {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api":
			s.serveBeFound(w, r)
			return
		case r.Method == "GET" && r.URL.Path == "/.well-known/oauth-authorization-server":
			s.serveIndieAuthMetadata(w, r)
			return
		case r.Method == "GET" && r.URL.Path == "/indieauth/resolve":
			s.serveIndieAuthResolve(w, r)
			return
		case r.Method == "POST" && r.URL.Path == "/indieauth":
			s.serveIndieAuthVerify(w, r)
			return
		case r.Method == "POST" && r.URL.Path == "/indieauth/token":
			s.serveIndieAuthToken(w, r)
			return
		case r.Method == "GET" && r.URL.Path == "/indieauth/token":
			s.serveIndieAuthTokenInfo(w, r)
			return
		case r.Method == "OPTIONS" && (r.URL.Path == "/indieauth" || r.URL.Path == "/indieauth/token" || r.URL.Path == "/.well-known/oauth-authorization-server"):
			serveIndieAuthPreflight(w)
			return
		}
		// Any other be.found.as request (incl. GET /indieauth, which the SPA
		// renders as the consent screen) falls through to the site handler.
	}
	if hostname == shared.FoundDomain {
		s.serveFound(w, r)
		return
	}
	if hostname == shared.FastDNSDomain {
		s.serveFastDNS(w, r)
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

func serveACMEChallenge(w http.ResponseWriter, r *http.Request, etcd *etcdc.Client) bool {
	if !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	if token == "xmit" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(shared.OurDomain))
		return true
	}
	host := strings.SplitN(r.Host, ":", 2)[0]
	resp, err := etcd.Get(r.Context(), "/A/"+host+"/"+token)
	if err != nil {
		log.Printf("Could not get challenge: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return true
	}
	if len(resp.Kvs) == 0 {
		log.Printf("No challenge found")
		http.NotFound(w, r)
		return true
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp.Kvs[0].Value)
	return true
}

func (h httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if serveACMEChallenge(w, r, h.etcd) {
		return
	}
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

	legoClient, err := certs.Launch(e)
	if err != nil {
		shared.Logger.Fatal("Failed to launch lego", zap.Error(err))
	}

	srv := &server{
		store:        store,
		etcd:         e,
		redis:        redis.NewClient(&redis.Options{}),
		cache:        cache,
		httpLogs:     make(chan httpRequestLog, 10000),
		solver:       solver,
		lego:         legoClient,
		cliSemaphore: make(chan struct{}, 64),
	}

	// Connect to ClickHouse asynchronously
	go func() {
		ch, err := clickhouse.Open(&clickhouse.Options{
			Addr: shared.ClickHouseAddrs,
			Auth: clickhouse.Auth{
				Database: shared.ClickHouseDatabase,
				Username: shared.ClickHouseUsername,
				Password: shared.ClickHousePassword,
			},
		})
		if err != nil {
			shared.Logger.Error("Failed to connect to ClickHouse", zap.Error(err))
			return
		}

		if err := ch.Exec(ctx, fmt.Sprintf(`
			CREATE TABLE IF NOT EXISTS http_requests ON CLUSTER '%s'
			(
				time          DateTime,
				site          UInt64,
				domain        String,
				path          String,
				user_agent    String,
				referer       String,
				type          LowCardinality(String),
				status        UInt16,
				content_type  LowCardinality(String),
				response_size UInt64 DEFAULT 0
			)
			ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/http_requests', '{replica}')
			PARTITION BY toDate(time)
			ORDER BY (time, site, domain)
		`, shared.ClickHouseCluster)); err != nil {
			shared.Logger.Error("Failed to create http_requests table", zap.Error(err))
		}

		srv.clickhouse = ch
		flushHTTPLogs(ctx, ch, srv.httpLogs)
	}()

	httpListener, err := net.Listen("tcp", net.JoinHostPort(*listenAddress, strconv.Itoa(*httpPort)))
	if err != nil {
		log.Fatalf("Could not listen for HTTP: %v", err)
	}

	httpsListener, err := net.Listen("tcp", net.JoinHostPort(*listenAddress, strconv.Itoa(*httpsPort)))
	if err != nil {
		log.Fatalf("Could not listen for HTTPS: %v", err)
	}

	udpListener, err := net.ListenPacket("udp", net.JoinHostPort(*listenAddress, strconv.Itoa(*httpsPort)))
	if err != nil {
		log.Fatalf("Could not listen for QUIC: %v", err)
	}

	defer func() {
		err := httpsListener.Close()
		if err != nil {
			log.Printf("Could not close HTTPS listener: %v", err)
		}
	}()

	httpServer := &http.Server{
		Handler:           httpHandler{etcd: e},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	httpsServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	http3Server := &http3.Server{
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

	var ipv4, ipv6 string
	if *registerServer {
		listenerIP := net.ParseIP(*listenAddress)
		switch {
		case listenerIP != nil && !listenerIP.IsUnspecified():
			if listenerIP.To4() != nil {
				ipv4 = listenerIP.String()
			} else {
				ipv6 = listenerIP.String()
			}
		default:
			ipv4, err = myIP(4)
			if err != nil {
				log.Printf("Could not determine IPv4: %v", err)
			}
			ipv6, err = myIP(6)
			if err != nil {
				log.Printf("Could not determine IPv6: %v", err)
			}
		}
	}

	c := &tls.Config{
		MinVersion: tls.VersionTLS12,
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
				noWwwName := certName[4:]
				resp, err = e.Get(info.Context(), "/c/"+noWwwName, etcdc.WithSerializable())
				if err != nil {
					return nil, err
				}
			}
			if len(resp.Kvs) == 0 || resp.Kvs[0].Value == nil {
				// Subscribe to redis before checking domain to avoid race condition
				sub := srv.redis.Subscribe(info.Context(), "/c/"+certName)
				defer sub.Close()
				// Check if domain exists before waiting for certificate
				domain, _, err := model.GetDomain(info.Context(), e, certName)
				if err != nil {
					return nil, err
				}
				if domain == nil {
					return nil, fmt.Errorf("domain %s does not exist", certName)
				}
				select {
				case <-sub.Channel():
					resp, err = e.Get(info.Context(), "/c/"+certName, etcdc.WithSerializable())
					if err != nil {
						return nil, err
					}
				case <-info.Context().Done():
					return nil, info.Context().Err()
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
