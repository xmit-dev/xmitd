package main

import (
	"context"
	"crypto"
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
	mode    cbor.EncMode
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
				go s.handle(strings.TrimPrefix(key, "/d/"), ch)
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
	bytes, err := s.mode.Marshal(pair)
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

type User struct {
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u User) GetEmail() string {
	return "letsencrypt@xmit.co"
}

func (u User) GetRegistration() *registration.Resource {
	return u.Registration
}

func (u User) GetPrivateKey() crypto.PrivateKey {
	return u.key
}

type EtcdProvider struct {
	client *etcdc.Client
}

func (e *EtcdProvider) Present(domain, token, keyAuth string) error {
	_, err := e.client.Put(context.Background(), "/A/"+domain+"/"+token, keyAuth)
	return err
}

func (e *EtcdProvider) CleanUp(domain, token, _ string) error {
	_, err := e.client.Delete(context.Background(), "/A/"+domain+"/"+token)
	return err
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

	user := User{
		key: privateKey,
	}

	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(cfg)
	if err != nil {
		shared.Logger.Fatal("Failed to create lego client", zap.Error(err))
	}

	err = client.Challenge.SetHTTP01Provider(&EtcdProvider{etcd})
	if err != nil {
		shared.Logger.Fatal("Failed to set HTTP01 provider", zap.Error(err))
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		shared.Logger.Fatal("Failed to register", zap.Error(err))
	}
	user.Registration = reg

	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		shared.Logger.Fatal("Failed to create enc mode", zap.Error(err))
	}

	srv := &server{
		mode:    mode,
		ctx:     ctx,
		etcd:    etcd,
		lego:    client,
		stopChs: make(map[string]chan struct{}),
	}

	watchCanStart := make(chan struct{})

	go func() {
		ch := etcd.Watch(ctx, "/d/",
			etcdc.WithPrefix(),
			etcdc.WithKeysOnly(),
			etcdc.WithCreatedNotify())
		<-watchCanStart
		for ev := range ch {
			if ev.Canceled {
				shared.Logger.Fatal("Watch canceled", zap.Error(ev.Err()))
			}
			srv.react(ev.Events)
		}
	}()

	kvs, err := etcd.Get(ctx, "/d/", etcdc.WithPrefix())
	if err != nil {
		shared.Logger.Fatal("Initial get failed", zap.Error(err))
	}
	for kv := range kvs.Kvs {
		srv.react([]*etcdc.Event{{Type: etcdc.EventTypePut, Kv: kvs.Kvs[kv]}})
	}
	watchCanStart <- struct{}{}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	si := <-sig
	shared.Logger.Info("Received signal", zap.String("signal", si.String()))
}
