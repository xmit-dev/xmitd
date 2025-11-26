package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/xmit-co/xmitd/certs"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
	"go.uber.org/zap"
)

const maxCertFailures = 10

type server struct {
	sync.RWMutex
	ctx      context.Context
	lego     *lego.Client
	etcd     *etcdc.Client
	stopChs  map[string]chan struct{}
	wakeChs  map[string]chan struct{}
	throttle <-chan time.Time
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
				delete(s.wakeChs, key)
			}
		} else {
			if _, ok := s.stopChs[key]; !ok {
				stopCh := make(chan struct{})
				wakeCh := make(chan struct{}, 1)
				s.stopChs[key] = stopCh
				s.wakeChs[key] = wakeCh
				go s.handle(strings.TrimPrefix(key, "/c/"), stopCh, wakeCh)
			}
		}
	}
}

func (s *server) reactDomain(events []*etcdc.Event) {
	s.RLock()
	defer s.RUnlock()
	for _, ev := range events {
		if ev.Type == etcdc.EventTypeDelete {
			continue
		}
		domain := strings.TrimPrefix(string(ev.Kv.Key), "/d/")
		certKey := "/c/" + domain
		if wakeCh, ok := s.wakeChs[certKey]; ok {
			select {
			case wakeCh <- struct{}{}:
				shared.Logger.Info("Waking cert handler after domain change", zap.String("domain", domain))
			default:
				// Already has a wake pending
			}
		}
	}
}

func (s *server) handle(domain string, stopCh, wakeCh chan struct{}) {
	sleep := 0 * time.Second
	for {
		select {
		case <-stopCh:
			return
		case <-wakeCh:
			sleep = 0
			continue
		case <-time.After(sleep):
			// Check if cert issuance is paused for this domain
			domRecord, _, err := model.GetDomain(s.ctx, s.etcd, domain)
			if err != nil {
				shared.Logger.Error("Failed to get domain", zap.String("domain", domain), zap.Error(err))
			}
			if domRecord != nil && domRecord.Cert != nil && domRecord.Cert.Paused {
				shared.Logger.Info("Cert issuance paused, skipping", zap.String("domain", domain))
				sleep = 1 * time.Hour // Check again in an hour in case it's unpaused
				continue
			}

			kvs, err := s.etcd.Get(s.ctx, "/c/"+domain)
			if err != nil {
				shared.Logger.Error("Failed to get current cert", zap.String("domain", domain), zap.Error(err))
				continue
			}
			if len(kvs.Kvs) == 0 {
				sleep, err = s.getCert(domain)
				if err != nil {
					shared.Logger.Warn("Failed to acquire cert", zap.String("domain", domain), zap.Error(err))
				}
			} else {
				v := kvs.Kvs[0].Value
				if len(v) == 0 {
					// Empty value means cert was requested but not yet obtained
					sleep, err = s.getCert(domain)
					if err != nil {
						shared.Logger.Warn("Failed to acquire cert", zap.String("domain", domain), zap.Error(err))
					}
					continue
				}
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
				s.clearCertFailures(domain)
			}
		}
	}
}

func (s *server) getCert(domain string) (time.Duration, error) {
	<-s.throttle // Rate limit cert issuance

	// Check domain is reachable before attempting cert issuance
	if err := shared.CheckDomainReachable(domain); err != nil {
		return s.handleCertFailure(domain, err)
	}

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
		return s.handleCertFailure(domain, err)
	}

	// Success - clear any failure status
	s.clearCertFailures(domain)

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

func (s *server) clearCertFailures(domain string) {
	for {
		domRecord, modRev, err := model.GetDomain(s.ctx, s.etcd, domain)
		if err != nil {
			shared.Logger.Error("Failed to get domain", zap.String("domain", domain), zap.Error(err))
			return
		}
		if domRecord == nil || domRecord.Cert == nil {
			return
		}

		domRecord.Cert = nil

		ok, setErr := model.UpdateDomain(s.ctx, s.etcd, domRecord, modRev)
		if setErr != nil {
			shared.Logger.Error("Failed to update domain", zap.String("domain", domain), zap.Error(setErr))
			return
		}
		if ok {
			return
		}
		// CAS failed, retry
	}
}

func (s *server) handleCertFailure(domain string, certErr error) (time.Duration, error) {
	var paused bool
	for {
		domRecord, modRev, err := model.GetDomain(s.ctx, s.etcd, domain)
		if err != nil {
			shared.Logger.Error("Failed to get domain", zap.String("domain", domain), zap.Error(err))
			return 1 * time.Minute, certErr
		}

		if domRecord == nil {
			shared.Logger.Warn("Domain not found", zap.String("domain", domain))
			return 1 * time.Minute, certErr
		}

		if domRecord.Cert == nil {
			domRecord.Cert = &model.CertStatus{}
		}

		domRecord.Cert.Failures++
		domRecord.Cert.LastFail = time.Now()
		domRecord.Cert.LastErr = certErr.Error()

		if domRecord.Cert.Failures >= maxCertFailures && !domRecord.Cert.Paused {
			domRecord.Cert.Paused = true
			shared.Logger.Warn("Pausing cert issuance after repeated failures",
				zap.String("domain", domain),
				zap.Int("failures", domRecord.Cert.Failures))

			// Send Discord notification
			msg := shared.CertPausedNotification(domain, domRecord.Cert.Failures, domRecord.Cert.LastErr)
			if notifyErr := shared.SendDiscordNotification(msg); notifyErr != nil {
				shared.Logger.Error("Failed to send Discord notification", zap.Error(notifyErr))
			}
		}

		paused = domRecord.Cert.Paused

		ok, setErr := model.UpdateDomain(s.ctx, s.etcd, domRecord, modRev)
		if setErr != nil {
			shared.Logger.Error("Failed to update domain", zap.String("domain", domain), zap.Error(setErr))
			return 1 * time.Minute, certErr
		}
		if ok {
			break
		}
		// CAS failed, retry
	}

	if paused {
		return 1 * time.Hour, certErr // Long sleep when paused
	}
	return 1 * time.Minute, certErr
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

	legoClient, err := certs.Launch(etcd)
	if err != nil {
		shared.Logger.Fatal("Failed to launch lego", zap.Error(err))
	}

	srv := &server{
		ctx:      ctx,
		etcd:     etcd,
		lego:     legoClient,
		stopChs:  make(map[string]chan struct{}),
		wakeChs:  make(map[string]chan struct{}),
		throttle: time.Tick(200 * time.Millisecond), // 5 certs per second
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

	// Watch domain records to react to unpause events
	go func() {
		ch := etcd.Watch(ctx, "/d/", etcdc.WithPrefix())
		for ev := range ch {
			if ev.Canceled {
				shared.Logger.Fatal("Domain watch canceled", zap.Error(ev.Err()))
			}
			srv.reactDomain(ev.Events)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	si := <-sig
	shared.Logger.Info("Received signal", zap.String("signal", si.String()))
}
