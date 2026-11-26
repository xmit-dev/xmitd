package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/miekg/dns"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
	etcdc "go.etcd.io/etcd/client/v3"
)

type ServerPool struct {
	sync.RWMutex
	Servers map[string]struct{}
}

var (
	pool = &ServerPool{
		Servers: make(map[string]struct{}),
	}
	store      storage.Storage
	fastSuffix = shared.FastDNSDomain + "."
	fast4      = "4." + fastSuffix
	fast6      = "6." + fastSuffix
	fastWww    = "www." + fastSuffix
)

func ns(m *dns.Msg) {
	for _, server := range shared.AuthoritativeNameservers {
		m.Answer = append(m.Answer, &dns.NS{
			Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Ns:  server,
		})
	}
}

func extractName(r *dns.Msg) string {
	if len(r.Question) == 0 {
		return ""
	}
	return strings.ToLower(r.Question[0].Name)
}

func fast(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	name := extractName(r)
	m.Authoritative = true
	if r.RecursionDesired {
		m.RecursionAvailable = true
	}

	if r.Question[0].Qtype == dns.TypeSOA {
		m.Answer = append(m.Answer, &dns.SOA{
			Hdr:     dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Ns:      shared.AuthoritativeNameservers[0],
			Mbox:    "hostmaster.xmit.dev.",
			Serial:  uint32(time.Now().Unix()),
			Refresh: 600,
			Retry:   600,
			Expire:  600,
			Minttl:  600,
		})
	} else if r.Question[0].Qtype == dns.TypeNS {
		ns(m)
	} else if r.Question[0].Qtype == dns.TypeTXT {
		if name == fastSuffix {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: shared.DnsTtl},
				Txt: []string{"xmit=15"},
			})
		}
	} else if name == fastSuffix || name == fast4 || name == fast6 || name == fastWww {
		pool.RLock()
		m.Answer = make([]dns.RR, 0, len(pool.Servers)*2)
		for k := range pool.Servers {
			ip := net.ParseIP(k)
			if ip == nil {
				continue
			}
			if name != fast6 && ip.To4() != nil && (r.Question[0].Qtype == dns.TypeA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					A:   ip,
				})
			} else if name != fast4 && ip.To4() == nil && ip.To16() != nil && (r.Question[0].Qtype == dns.TypeAAAA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					AAAA: ip,
				})
			}
		}
		pool.RUnlock()
	} else if r.Question[0].Qtype == dns.TypeA || r.Question[0].Qtype == dns.TypeAAAA || r.Question[0].Qtype == dns.TypeANY {
		m.Answer = make([]dns.RR, 0, 1)
		d, err := store.Get(context.Background(), fmt.Sprintf("d/%s", name), true)
		if err != nil {
			if err != storage.ErrMissing {
				log.Printf("Error getting key %s: %v", r.Question[0].Name, err)
			}
			if err := w.WriteMsg(m); err != nil {
				log.Printf("Couldn't write response: %v", err)
			}
			return
		}
		var entry model.DNSStorageEntry
		if err := cbor.Unmarshal(d, &entry); err != nil {
			log.Printf("Error unmarshalling DNS entry for %s: %v", name, err)
			if err := w.WriteMsg(m); err != nil {
				log.Printf("Couldn't write response: %v", err)
			}
			return
		}
		for _, dest := range entry.Destinations {
			ip := net.ParseIP(dest)
			if ip == nil {
				continue
			}
			if ip.To4() != nil && (r.Question[0].Qtype == dns.TypeA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					A:   ip,
				})
			} else if ip.To4() == nil && ip.To16() != nil && (r.Question[0].Qtype == dns.TypeAAAA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					AAAA: ip,
				})
			}
		}
	}
	if err := w.WriteMsg(m); err != nil {
		log.Printf("Couldn't write response: %v", err)
	}
}

func xmit(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	name := extractName(r)
	m.Authoritative = true
	if r.RecursionDesired {
		m.RecursionAvailable = true
	}

	switch r.Question[0].Qtype {
	case dns.TypeTXT:
		switch name {
		case "_psl.xmit.co.":
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: shared.DnsTtl},
				Txt: []string{"https://github.com/publicsuffix/list/pull/1899"},
			})
		case "xmit.co.":
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: shared.DnsTtl},
				Txt: []string{"v=spf1 include:_spf.xmit.dev ~all"},
			})
		}
	case dns.TypeSOA:
		m.Answer = append(m.Answer, &dns.SOA{
			Hdr:     dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Ns:      shared.AuthoritativeNameservers[0],
			Mbox:    "hostmaster.xmit.dev.",
			Serial:  uint32(time.Now().Unix()),
			Refresh: 600,
			Retry:   600,
			Expire:  600,
			Minttl:  600,
		})
	case dns.TypeNS:
		ns(m)
	case dns.TypeHTTPS:
		m.Answer = append(m.Answer, &dns.HTTPS{
			SVCB: dns.SVCB{
				Hdr:      dns.RR_Header{Name: name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: shared.DnsTtl},
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBAlpn{Alpn: []string{"h3", "h2", "http/1.1"}},
				},
			},
		})
	case dns.TypeCAA:
		m.Answer = append(m.Answer, &dns.CAA{
			Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Flag:  0,
			Tag:   "issue",
			Value: "letsencrypt.org",
		})
	default:
		pool.RLock()
		for k := range pool.Servers {
			ip := net.ParseIP(k)
			if ip == nil {
				continue
			}
			if ip.To4() != nil && (r.Question[0].Qtype == dns.TypeA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					A:   ip,
				})
			} else if ip.To4() == nil && ip.To16() != nil && (r.Question[0].Qtype == dns.TypeAAAA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					AAAA: ip,
				})
			}
		}
		pool.RUnlock()
	}

	err := w.WriteMsg(m)
	if err != nil {
		log.Printf("Couldn't write response: %v", err)
	}
}

func main() {
	listenAddress := flag.String("listen-address", "", "IP address for TCP and UDP DNS listeners")
	port := flag.Int("port", 53, "Port for TCP and UDP DNS listeners")
	flag.Parse()
	address := net.JoinHostPort(*listenAddress, strconv.Itoa(*port))

	sig := make(chan os.Signal, 1)

	s, err := storage.New(nil)
	if err != nil {
		log.Fatalf("Failed to initialize storage: %v", err)
	}
	store = s

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	kvs, err := etcd.Get(context.Background(), "/servers/", etcdc.WithPrefix())
	if err != nil {
		log.Fatalf("Get failed: %v", err)
	}
	for kv := range kvs.Kvs {
		updatePool([]*etcdc.Event{{Type: etcdc.EventTypePut, Kv: kvs.Kvs[kv]}})
	}

	go func() {
		ch := etcd.Watch(context.Background(), "/servers/",
			etcdc.WithPrefix(),
			etcdc.WithPrevKV(),
			etcdc.WithRev(kvs.Header.Revision))
		for ev := range ch {
			if ev.Canceled {
				log.Printf("Watch canceled: %v", ev.Err())
				sig <- syscall.SIGTERM
			}
			updatePool(ev.Events)
		}
	}()

	dns.HandleFunc("libk.org.", fast)
	dns.HandleFunc(".", xmit)
	go func() {
		if err := (&dns.Server{Addr: address, Net: "udp", ReusePort: true}).ListenAndServe(); err != nil {
			log.Fatalf("Failed to listen on UDP (%s)", err)
		}
	}()
	go func() {
		if err := (&dns.Server{Addr: address, Net: "tcp", ReusePort: true}).ListenAndServe(); err != nil {
			log.Fatalf("Failed to listen on TCP (%s)", err)
		}
	}()
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func updatePool(events []*etcdc.Event) {
	pool.Lock()
	for _, evt := range events {
		if evt.Type == etcdc.EventTypeDelete {
			if evt.PrevKv != nil {
				delete(pool.Servers, string(evt.PrevKv.Value))
			}
		} else {
			pool.Servers[string(evt.Kv.Value)] = struct{}{}
		}
	}
	pool.Unlock()
	for _, evt := range events {
		if evt.Type == etcdc.EventTypeDelete {
			if evt.PrevKv != nil {
				log.Printf("- %s", string(evt.PrevKv.Value))
			}
		} else {
			log.Printf("+ %s", string(evt.Kv.Value))
		}
	}
}
