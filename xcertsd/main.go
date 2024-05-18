package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"github.com/fxamacker/cbor/v2"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"github.com/xmit-co/xmit.co/certs"
	"github.com/xmit-co/xmit.co/encoding"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
	"go.uber.org/zap"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type server struct {
	sync.RWMutex
	ctx     context.Context
	lego    *lego.Client
	etcd    *etcdc.Client
	stopChs map[string]chan struct{}
}

func (s *server) react(events []*etcdc.Event) {
	s.Lock()
	defer s.Unlock()
	shared.Logger.Info("Reacting to events", zap.Int("count", len(events)))
	for _, ev := range events {
		key := string(ev.Kv.Key)
		if ev.Type == etcdc.EventTypeDelete {
			if ch, ok := s.stopChs[key]; ok {
				close(ch)
				delete(s.stopChs, key)
			}
		} else {
			if _, ok := s.stopChs[key]; !ok {
				ch := make(chan struct{})
				s.stopChs[key] = ch
				go s.handle(strings.TrimPrefix(key, "/c/"), ch)
			}
		}
	}
}

func (s *server) handle(domain string, ch chan struct{}) {
	sleep := 0 * time.Second
	for {
		select {
		case <-ch:
			return
		case <-time.After(sleep):
			sleep = 1 * time.Hour
			kvs, err := s.etcd.Get(s.ctx, "/c/"+domain)
			if err != nil {
				shared.Logger.Error("Failed to get certs", zap.String("domain", domain), zap.Error(err))
				continue
			}
			if len(kvs.Kvs) == 0 || sleep < 0 {
				sleep, err = s.getCert(domain)
				if err != nil {
					shared.Logger.Warn("Failed to get cert", zap.String("domain", domain), zap.Error(err))
				}
			} else {
				v := kvs.Kvs[0].Value
				t := shared.CertPair{}
				err = cbor.Unmarshal(v, &t)
				if err != nil {
					shared.Logger.Error("Failed to unmarshal cert", zap.String("domain", domain), zap.Error(err))
				}
				pair, err := tls.X509KeyPair(t.Cert, t.Key)
				if err != nil {
					shared.Logger.Fatal("Failed to load cert", zap.String("domain", domain), zap.Error(err))
				}
				cert, err := x509.ParseCertificate(pair.Certificate[0])
				if err != nil {
					shared.Logger.Fatal("Failed to parse cert", zap.String("domain", domain), zap.Error(err))
				}
				sleep = time.Until(cert.NotAfter) - 168*time.Hour
			}
		}
	}
}

func (s *server) getCert(domain string) (time.Duration, error) {
	var domains []string
	if strings.HasPrefix(domain, "www.") {
		domains = []string{domain}
	} else {
		domains = []string{domain, "www." + domain}
	}
	res, err := s.lego.Certificate.Obtain(certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	})
	if err != nil {
		return 1 * time.Minute, err
	}
	pair := shared.CertPair{
		Cert: res.Certificate,
		Key:  res.PrivateKey,
	}
	bytes, err := encoding.Mode.Marshal(pair)
	if err != nil {
		shared.Logger.Fatal("Failed to marshal cert", zap.String("domain", domain), zap.Error(err))
	}
	_, err = s.etcd.Put(s.ctx, "/c/"+domain, string(bytes))
	if err != nil {
		return 1 * time.Minute, err
	}
	block, _ := pem.Decode(pair.Cert)
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 1 * time.Minute, err
	}
	return time.Until(crt.NotAfter) - 168*time.Hour, nil
}

func main() {
	ctx := context.Background()

	hostname, err := os.Hostname()
	if err != nil {
		shared.Logger.Fatal("Failed to get hostname", zap.Error(err))
	}

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		shared.Logger.Fatal("Failed to dial etcd", zap.Error(err))
	}
	defer func() {
		_ = etcd.Close()
	}()

	s, err := concurrency.NewSession(etcd)
	if err != nil {
		shared.Logger.Fatal("Failed to create concurrency session", zap.Error(err))
	}
	defer func() {
		_ = s.Close()
	}()

	e := concurrency.NewElection(s, "/xcertsd")
	if err := e.Campaign(ctx, hostname); err != nil {
		shared.Logger.Fatal("Failed to campaign for election", zap.Error(err))
	}

	shared.Logger.Info("Elected leader")

	defer func() {
		_ = e.Resign(ctx)
	}()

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

	err = client.Challenge.SetHTTP01Provider(&certs.EtcdProvider{Client: etcd})
	if err != nil {
		shared.Logger.Fatal("Failed to set HTTP01 provider", zap.Error(err))
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		shared.Logger.Fatal("Failed to register", zap.Error(err))
	}
	user.Registration = reg

	srv := &server{
		ctx:     ctx,
		etcd:    etcd,
		lego:    client,
		stopChs: make(map[string]chan struct{}),
	}

	kvs, err := etcd.Get(ctx, "/c/", etcdc.WithPrefix(), etcdc.WithKeysOnly(), etcdc.WithSerializable())
	if err != nil {
		shared.Logger.Fatal("Initial get failed", zap.Error(err))
	}
	var evs []*etcdc.Event
	for kv := range kvs.Kvs {
		evs = append(evs, &etcdc.Event{Type: etcdc.EventTypePut, Kv: kvs.Kvs[kv]})
	}
	srv.react(evs)

	go func() {
		ch := etcd.Watch(ctx, "/c/",
			etcdc.WithPrefix(),
			etcdc.WithKeysOnly(),
			etcdc.WithRev(kvs.Header.Revision))
		for ev := range ch {
			if ev.Canceled {
				shared.Logger.Fatal("Watch canceled", zap.Error(ev.Err()))
			}
			srv.react(ev.Events)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	si := <-sig
	shared.Logger.Info("Received signal", zap.String("signal", si.String()))
}
