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
	sync.Mutex
	ctx      context.Context
	lego     *lego.Client
	etcd     *etcdc.Client
	stopChs  map[string]chan struct{}
	wakeChs  map[string]chan struct{}
	throttle <-chan time.Time
}

// startHandler starts a cert handler for domain if not already running. Must hold lock.
func (s *server) startHandler(domain string) {
	certKey := "/c/" + domain
	if _, ok := s.stopChs[certKey]; ok {
		return
	}
	stopCh := make(chan struct{})
	wakeCh := make(chan struct{}, 1)
	s.stopChs[certKey] = stopCh
	s.wakeChs[certKey] = wakeCh
	go s.handle(domain, stopCh, wakeCh)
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
			s.startHandler(strings.TrimPrefix(key, "/c/"))
		}
	}
}

func (s *server) reactDomain(events []*etcdc.Event) {
	s.Lock()
	defer s.Unlock()
	for _, ev := range events {
		if ev.Type == etcdc.EventTypeDelete {
			continue
		}
		domain := strings.TrimPrefix(string(ev.Kv.Key), "/d/")
		certKey := "/c/" + domain
		if _, ok := s.stopChs[certKey]; !ok {
			s.startHandler(domain)
			shared.Logger.Info("Started cert handler after domain change", zap.String("domain", domain))
		} else if wakeCh := s.wakeChs[certKey]; wakeCh != nil {
			select {
			case wakeCh <- struct{}{}:
				shared.Logger.Info("Waking cert handler after domain change", zap.String("domain", domain))
			default:
			}
		}
	}
}

func (s *server) handle(domain string, stopCh, wakeCh chan struct{}) {
	certKey := "/c/" + domain
	defer func() {
		s.Lock()
		delete(s.stopChs, certKey)
		delete(s.wakeChs, certKey)
		s.Unlock()
	}()

	var sleep time.Duration
	for {
		select {
		case <-stopCh:
			return
		case <-wakeCh:
			sleep = 0
		case <-time.After(sleep):
			sleep = s.checkCert(domain)
			if sleep < 0 {
				return // paused
			}
		}
	}
}

// checkCert checks and renews cert if needed. Returns sleep duration, or -1 if paused.
func (s *server) checkCert(domain string) time.Duration {
	domRecord, _, err := model.GetDomain(s.ctx, s.etcd, domain)
	if err != nil {
		shared.Logger.Error("Failed to get domain", zap.String("domain", domain), zap.Error(err))
		return time.Minute
	}
	if domRecord != nil && domRecord.Cert != nil && domRecord.Cert.Paused {
		shared.Logger.Info("Cert issuance paused, stopping handler", zap.String("domain", domain))
		return -1
	}

	kvs, err := s.etcd.Get(s.ctx, "/c/"+domain)
	if err != nil {
		shared.Logger.Error("Failed to get current cert", zap.String("domain", domain), zap.Error(err))
		return time.Minute
	}

	// found.as custom domains prove intent with a single name (CNAME/TXT to the
	// page label); there is no companion www., so a www. SAN would fail the whole
	// ACME order and eventually pause issuance.
	wantWWW := domRecord == nil || domRecord.Found == ""
	var certRevision int64
	if len(kvs.Kvs) > 0 {
		certRevision = kvs.Kvs[0].ModRevision
	} else if domRecord == nil {
		return -1
	}

	// No cert or empty value (requested but not obtained) - get one
	if len(kvs.Kvs) == 0 || len(kvs.Kvs[0].Value) == 0 {
		sleep, err := s.getCert(domain, wantWWW, certRevision, domRecord != nil)
		if err != nil {
			shared.Logger.Warn("Failed to acquire cert", zap.String("domain", domain), zap.Error(err))
		}
		return sleep
	}

	// Parse existing cert to determine renewal time
	var pair shared.CertPair
	if err := cbor.Unmarshal(kvs.Kvs[0].Value, &pair); err != nil {
		shared.Logger.Error("Failed to unmarshal cert", zap.String("domain", domain), zap.Error(err))
		return time.Minute
	}
	tlsPair, err := tls.X509KeyPair(pair.Cert, pair.Key)
	if err != nil {
		shared.Logger.Fatal("Failed to load cert", zap.String("domain", domain), zap.Error(err))
	}
	cert, err := x509.ParseCertificate(tlsPair.Certificate[0])
	if err != nil {
		shared.Logger.Fatal("Failed to parse cert", zap.String("domain", domain), zap.Error(err))
	}
	s.clearCertFailures(domain)

	// Renew if within 7 days of expiry
	renewalTime := time.Until(cert.NotAfter) - 168*time.Hour
	if renewalTime <= 0 {
		sleep, err := s.getCert(domain, wantWWW, certRevision, domRecord != nil)
		if err != nil {
			shared.Logger.Warn("Failed to renew cert", zap.String("domain", domain), zap.Error(err))
		}
		return sleep
	}
	return renewalTime
}

func (s *server) getCert(domain string, wantWWW bool, certRevision int64, hasDomain bool) (time.Duration, error) {
	<-s.throttle

	if err := shared.CheckDomainReachable(s.ctx, domain); err != nil {
		return s.handleCertFailure(domain, err)
	}

	domains := []string{domain}
	if wantWWW && !strings.HasPrefix(domain, "www.") {
		domains = append(domains, "www."+domain)
	}

	res, err := s.lego.Certificate.Obtain(certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	})
	if err != nil {
		return s.handleCertFailure(domain, err)
	}

	s.clearCertFailures(domain)

	pair := shared.CertPair{Cert: res.Certificate, Key: res.PrivateKey}
	data, err := encoding.Mode.Marshal(pair)
	if err != nil {
		shared.Logger.Fatal("Failed to marshal cert", zap.String("domain", domain), zap.Error(err))
	}
	// Issuance can finish after an upload and its preview have been removed.
	key := model.CertificateKey(domain)
	conditions := []etcdc.Cmp{etcdc.Compare(etcdc.ModRevision(key), "=", certRevision)}
	if hasDomain {
		conditions = append(conditions, etcdc.Compare(etcdc.Version(model.DomainKey(domain)), ">", 0))
	}
	tx, err := s.etcd.Txn(s.ctx).If(conditions...).Then(etcdc.OpPut(key, string(data))).Commit()
	if err != nil {
		return time.Minute, err
	}
	if !tx.Succeeded {
		return time.Minute, nil
	}

	block, _ := pem.Decode(pair.Cert)
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Minute, err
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
		ok, err := model.UpdateDomain(s.ctx, s.etcd, domRecord, modRev)
		if err != nil {
			shared.Logger.Error("Failed to update domain", zap.String("domain", domain), zap.Error(err))
			return
		}
		if ok {
			return
		}
	}
}

func (s *server) handleCertFailure(domain string, certErr error) (time.Duration, error) {
	for {
		domRecord, modRev, err := model.GetDomain(s.ctx, s.etcd, domain)
		if err != nil {
			shared.Logger.Error("Failed to get domain", zap.String("domain", domain), zap.Error(err))
			return time.Minute, certErr
		}
		if domRecord == nil {
			shared.Logger.Warn("Domain not found", zap.String("domain", domain))
			return time.Minute, certErr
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
			msg := shared.CertPausedNotification(domain, domRecord.Cert.Failures, domRecord.Cert.LastErr)
			if err := shared.SendNotification(msg); err != nil {
				shared.Logger.Error("Failed to send notification", zap.Error(err))
			}
		}

		ok, err := model.UpdateDomain(s.ctx, s.etcd, domRecord, modRev)
		if err != nil {
			shared.Logger.Error("Failed to update domain", zap.String("domain", domain), zap.Error(err))
			return time.Minute, certErr
		}
		if ok {
			return time.Minute, certErr
		}
	}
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
	defer etcd.Close()

	sess, err := concurrency.NewSession(etcd)
	if err != nil {
		shared.Logger.Fatal("Failed to create concurrency session", zap.Error(err))
	}
	defer sess.Close()

	election := concurrency.NewElection(sess, "/xcertsd")
	if err := election.Campaign(ctx, hostname); err != nil {
		shared.Logger.Fatal("Failed to campaign for election", zap.Error(err))
	}
	defer election.Resign(ctx)

	shared.Logger.Info("Elected leader")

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
		throttle: time.Tick(200 * time.Millisecond),
	}

	kvs, err := etcd.Get(ctx, "/c/", etcdc.WithPrefix(), etcdc.WithKeysOnly(), etcdc.WithSerializable())
	if err != nil {
		shared.Logger.Fatal("Initial get failed", zap.Error(err))
	}
	evs := make([]*etcdc.Event, len(kvs.Kvs))
	for i, kv := range kvs.Kvs {
		evs[i] = &etcdc.Event{Type: etcdc.EventTypePut, Kv: kv}
	}
	srv.react(evs)

	go func() {
		ch := etcd.Watch(ctx, "/c/", etcdc.WithPrefix(), etcdc.WithKeysOnly(), etcdc.WithRev(kvs.Header.Revision))
		for ev := range ch {
			if ev.Canceled {
				shared.Logger.Fatal("Watch canceled", zap.Error(ev.Err()))
			}
			srv.react(ev.Events)
		}
	}()

	go func() {
		for ev := range etcd.Watch(ctx, "/d/", etcdc.WithPrefix()) {
			if ev.Canceled {
				shared.Logger.Fatal("Domain watch canceled", zap.Error(ev.Err()))
			}
			srv.reactDomain(ev.Events)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	shared.Logger.Info("Received signal", zap.Stringer("signal", <-sig))
}
