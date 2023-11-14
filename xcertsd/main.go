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
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
	"log"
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
	etcd    *clientv3.Client
	stopChs map[string]chan struct{}
}

func (s *server) react(events []*clientv3.Event) {
	s.Lock()
	defer s.Unlock()
	for _, ev := range events {
		if ev.Type == clientv3.EventTypeDelete {
			if ch, ok := s.stopChs[string(ev.Kv.Key)]; ok {
				close(ch)
				delete(s.stopChs, string(ev.Kv.Key))
			}
		} else {
			if _, ok := s.stopChs[string(ev.Kv.Key)]; !ok {
				s.stopChs[string(ev.Kv.Key)] = make(chan struct{})
				go s.handle(strings.TrimPrefix(string(ev.Kv.Key), "/domains/"))
			}
		}
	}
}

func (s *server) handle(domain string) {
	sleep := 0 * time.Second
	for {
		select {
		case <-s.stopChs[domain]:
			return
		case <-time.After(sleep):
			sleep = 1 * time.Hour
			kvs, err := s.etcd.Get(s.ctx, "/certs/"+domain)
			if err != nil {
				log.Printf("Failed to get certs for %s (%v)", domain, err)
			}
			if len(kvs.Kvs) == 0 {
				sleep, err = s.getCert(domain)
				if err != nil {
					log.Printf("Failed to get cert for %s (%v)", domain, err)
				}
			} else {
				v := kvs.Kvs[0].Value
				t := shared.CertPair{}
				err = cbor.Unmarshal(v, &t)
				if err != nil {
					log.Printf("Failed to unmarshal cert for %s (%v)", domain, err)
				}
				pair, err := tls.X509KeyPair(t.Cert, t.Key)
				if err != nil {
					log.Fatalf("Failed to load cert for %s (%v)", domain, err)
				}
				cert, err := x509.ParseCertificate(pair.Certificate[0])
				if err != nil {
					log.Fatalf("Failed to parse cert for %s (%v)", domain, err)
				}
				sleep = time.Until(cert.NotAfter) - 168*time.Hour
			}
		}
	}
}

func (s *server) getCert(domain string) (time.Duration, error) {
	res, err := s.lego.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{domain},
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
		log.Fatalf("Failed to marshal cert for %s (%v)", domain, err)
	}
	_, err = s.etcd.Put(s.ctx, "/certs/"+domain, string(bytes))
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
	client *clientv3.Client
}

func (e *EtcdProvider) Present(domain, token, keyAuth string) error {
	_, err := e.client.Put(context.Background(), "/challenges/"+domain+"/"+token, keyAuth)
	return err
}

func (e *EtcdProvider) CleanUp(domain, token, _ string) error {
	_, err := e.client.Delete(context.Background(), "/challenges/"+domain+"/"+token)
	return err
}

func main() {
	ctx := context.Background()

	hostname, err := os.Hostname()
	if err != nil {
		log.Fatalf("Failed to get hostname (%s)", err)
	}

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

	s, err := concurrency.NewSession(etcd)
	if err != nil {
		log.Fatalf("Failed to create concurrency session (%s)", err)
	}
	defer func() {
		_ = s.Close()
	}()

	e := concurrency.NewElection(s, "/xcertsd")
	if err := e.Campaign(ctx, hostname); err != nil {
		log.Fatalf("Failed to campaign for election (%s)", err)
	}

	defer func() {
		_ = e.Resign(ctx)
	}()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	user := User{
		key: privateKey,
	}

	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(cfg)
	if err != nil {
		log.Fatal(err)
	}

	err = client.Challenge.SetHTTP01Provider(&EtcdProvider{etcd})
	if err != nil {
		log.Fatal(err)
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		log.Fatal(err)
	}
	user.Registration = reg

	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		log.Fatalf("Failed to create enc mode (%s)", err)
	}

	srv := &server{
		mode:    mode,
		ctx:     ctx,
		etcd:    etcd,
		lego:    client,
		stopChs: make(map[string]chan struct{}),
	}

	watchCanStart := make(chan struct{})
	watchStarted := make(chan struct{})

	go func() {
		ch := etcd.Watch(ctx, "/domains/",
			clientv3.WithPrefix(),
			clientv3.WithKeysOnly(),
			clientv3.WithCreatedNotify())
		<-watchCanStart
		for ev := range ch {
			if ev.Canceled {
				log.Fatalf("Watch canceled (%v)", ev.Err())
			}
			srv.react(ev.Events)
			if ev.Created {
				watchStarted <- struct{}{}
			}
		}
	}()

	kvs, err := etcd.Get(ctx, "/domains/", clientv3.WithPrefix())
	if err != nil {
		log.Fatalf("Get failed (%v)", err)
	}
	for kv := range kvs.Kvs {
		srv.react([]*clientv3.Event{{Type: clientv3.EventTypePut, Kv: kvs.Kvs[kv]}})
	}
	watchCanStart <- struct{}{}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	si := <-sig
	log.Printf("Received signal %v", si)
}
