package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"
	"github.com/xmit-co/xmit.co/shared"
	"github.com/xmit-co/xmit.co/storage"
	"github.com/xmit-co/xmit/protocol"
	"github.com/zeebo/blake3"
	clientv3 "go.etcd.io/etcd/client/v3"
	"golang.org/x/net/idna"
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
	httpPort      = flag.Int("http-port", 80, "Port for HTTP to bind to")
	httpsPort     = flag.Int("https-port", 443, "Port for HTTPS to bind to")
	domain        = flag.String("domain", "xmit.co", "Main domain")
	cannedSuccess = protocol.Response{
		Success:  true,
		Errors:   nil,
		Warnings: []string{"Super early preview!"},
	}
)

type server struct {
	etcd  *clientv3.Client
	store storage.Storage
}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Host == *domain {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.serveAPI(w, r)
		} else {
			w.Header().Add("Location", "https://pcarrier.com/xmit.co"+r.URL.Path)
			w.WriteHeader(http.StatusPermanentRedirect)
		}
	}
}

func respondCBORZ(w http.ResponseWriter, v interface{}) error {
	w.Header().Add("Content-Type", "application/cbor+zstd")
	w.Header().Add("Cache-Control", "no-cache")
	z, err := zstd.NewWriter(w)
	defer func() {
		_ = z.Close()
	}()
	if err != nil {
		return err
	}
	return cbor.NewEncoder(z).Encode(v)
}

func (s server) serveAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dec, err := zstd.NewReader(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer dec.Close()
	switch r.URL.Path {
	case "/api/cli/0/suggest":
		var req protocol.BundleSuggestRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
				Present: false,
				Missing: nil,
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		p := dom + "/b/" + base64.RawURLEncoding.EncodeToString(req.ID[:])
		if !s.store.Has(ctx, p) {
			if err := respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: cannedSuccess,
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		missing, err := s.findMissingFromPath(ctx, p, dom)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleSuggestResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		if err = respondCBORZ(w, protocol.BundleSuggestResponse{
			Response: cannedSuccess,
			Present:  true,
			Missing:  missing,
		}); err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	case "/api/cli/0/bundle":
		var req protocol.BundleUploadRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		b := req.Bundle
		bh := protocol.Hash(blake3.Sum256(b))
		p := dom + "/b/" + base64.RawURLEncoding.EncodeToString(bh[:])
		log.Printf("Uploading bundle (%s)", p)
		if err = s.store.Put(ctx, p, b); err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		missing, err := s.findMissingFromBundle(ctx, b, dom)
		if err != nil {
			if err = respondCBORZ(w, protocol.BundleUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		if err = respondCBORZ(w, protocol.BundleUploadResponse{
			Response: cannedSuccess,
			ID:       bh,
			Missing:  missing,
		}); err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	case "/api/cli/0/missing":
		var req protocol.MissingUploadRequest
		if err := cbor.NewDecoder(dec).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dom, err := sanitize(req.Domain)
		if err != nil {
			if err = respondCBORZ(w, protocol.MissingUploadResponse{
				Response: protocol.Response{
					Errors: []string{err.Error()},
				},
			}); err != nil {
				log.Printf("Failed to respond (%v)", err)
			}
		}
		for h, b := range req.Parts {
			p := dom + "/p/" + base64.RawURLEncoding.EncodeToString(h[:])
			if err = s.store.Put(ctx, p, b); err != nil {
				if err = respondCBORZ(w, protocol.MissingUploadResponse{
					Response: protocol.Response{
						Errors: []string{err.Error()},
					},
				}); err != nil {
					log.Printf("Failed to respond (%v)", err)
				}
			}
		}
		if err = respondCBORZ(w, protocol.MissingUploadResponse{
			Response: cannedSuccess,
		}); err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	case "/api/cli/0/finalize":
		var req protocol.FinalizeUploadRequest
		err := cbor.NewDecoder(dec).Decode(&req)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// TODO
		err = respondCBORZ(w, protocol.FinalizeUploadResponse{
			Response: protocol.Response{
				Errors: []string{"Not implemented"},
			},
		})
		if err != nil {
			log.Printf("Failed to respond (%v)", err)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s server) findMissingFromPath(ctx context.Context, path string, domain string) ([]protocol.Hash, error) {
	b, err := s.store.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	return s.findMissingFromBundle(ctx, b, domain)
}

func (s server) findMissingFromBundle(ctx context.Context, bundle []byte, domain string) ([]protocol.Hash, error) {
	var n protocol.Node
	err := cbor.Unmarshal(bundle, &n)
	if err != nil {
		return nil, err
	}
	var missing []protocol.Hash
	missingTraversal(ctx, s, &n, &missing, domain)
	return missing, nil
}

func missingTraversal(ctx context.Context, s server, p *protocol.Node, res *[]protocol.Hash, domain string) {
	if p.Hash != nil {
		if !s.store.Has(ctx, domain+"/p/"+base64.RawURLEncoding.EncodeToString(p.Hash[:])) {
			*res = append(*res, *p.Hash)
		}
	}
	if p.Children != nil {
		for _, c := range p.Children {
			missingTraversal(ctx, s, c, res, domain)
		}
	}
}

func sanitize(domain string) (s string, e error) {
	s, e = idna.Lookup.ToASCII(domain)
	if e != nil {
		e = fmt.Errorf("invalid domain %s (%v)", domain, e)
	}
	return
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
	etcd *clientv3.Client
}

func (h httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		token := strings.TrimPrefix(path, "/.well-known/acme-challenge/")
		resp, err := h.etcd.Get(r.Context(), "/challenges/"+string(r.Host)+"/"+token)
		if err != nil {
			log.Printf("Could not get challenge (%v)", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		kvs := resp.Kvs
		if len(kvs) == 0 {
			log.Printf("No challenge found")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(kvs[0].Value); err != nil {
			log.Printf("Could not write challenge (%v)", err)
		}
		return
	}
	r.URL.Scheme = "https"
	w.Header().Add("Location", r.URL.String())
	w.WriteHeader(http.StatusPermanentRedirect)
}

func main() {
	sig := make(chan os.Signal)
	ctx := context.Background()

	flag.Parse()

	etcd, err := clientv3.New(clientv3.Config{
		Endpoints:   shared.EtcdEndpoints,
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	store, err := storage.New()
	if err != nil {
		log.Fatalf("Failed to create storage (%s)", err)
	}

	srv := server{
		etcd:  etcd,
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
			log.Printf("Could not close HTTPS listener (%v)", err)
		}
	}()

	httpServer := &http.Server{
		Handler: httpHandler{etcd: etcd},
	}

	httpsServer := &http.Server{
		Handler: srv,
	}

	defer func() {
		err := httpsServer.Shutdown(ctx)
		if err != nil {
			log.Printf("Could not shutdown server (%v)", err)
		}
	}()

	lease, err := etcd.Grant(ctx, shared.EtcdLeaseTtl)
	if err != nil {
		log.Fatalf("Failed to grant lease (%s)", err)
	}

	defer func() {
		_, err := etcd.Revoke(ctx, lease.ID)
		if err != nil {
			log.Printf("Failed to revoke lease (%s)", err)
		}
		time.Sleep(shared.ShutdownDelay)
	}()

	go func() {
		ch, err := etcd.KeepAlive(ctx, lease.ID)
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
		_, err := etcd.Put(ctx, "/servers/v4/"+ipv4, ipv4, clientv3.WithLease(lease.ID))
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
		_, err := etcd.Put(ctx, "/servers/v6/"+ipv6, ipv6, clientv3.WithLease(lease.ID))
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
			if info.ServerName == "" {
				return nil, errors.New("no server name provided")
			}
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
