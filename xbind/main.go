package main

import (
	"context"
	"github.com/miekg/dns"
	"github.com/xmit-co/xmit.co/shared"
	etcdc "go.etcd.io/etcd/client/v3"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type ServerPool struct {
	sync.RWMutex
	Servers map[string]struct{}
}

var (
	pool = &ServerPool{
		Servers: make(map[string]struct{}),
	}
)

func handle(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	name := r.Question[0].Name
	m.Authoritative = true
	if r.RecursionDesired {
		m.RecursionAvailable = true
	}

	if r.Question[0].Qtype == dns.TypeTXT {
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Txt: []string{"xmit=" + shared.OurTeam},
		})
		if r.Question[0].Name == "_psl.xmit.co." {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: shared.DnsTtl},
				Txt: []string{"https://github.com/publicsuffix/list/pull/1899"},
			})
		}
	} else if r.Question[0].Qtype == dns.TypeSOA {
		m.Answer = append(m.Answer, &dns.SOA{
			Hdr:     dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Ns:      "x0.xmit.dev.",
			Mbox:    "hostmaster.xmit.dev.",
			Serial:  uint32(time.Now().Unix()),
			Refresh: 600,
			Retry:   600,
			Expire:  600,
			Minttl:  600,
		})
	} else if r.Question[0].Qtype == dns.TypeHTTPS {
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
	} else if r.Question[0].Qtype == dns.TypeCAA {
		m.Answer = append(m.Answer, &dns.CAA{
			Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
			Flag:  0,
			Tag:   "issue",
			Value: "letsencrypt.org",
		})
	} else {
		pool.RLock()
		for k := range pool.Servers {
			ip := net.ParseIP(k)
			if ip.To4() != nil && (r.Question[0].Qtype == dns.TypeA || r.Question[0].Qtype == dns.TypeANY) {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: shared.DnsTtl},
					A:   ip,
				})
			} else if ip.To16() != nil && (r.Question[0].Qtype == dns.TypeAAAA || r.Question[0].Qtype == dns.TypeANY) {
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
	sig := make(chan os.Signal, 1)

	etcd, err := etcdc.New(shared.EtcdConfig)
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = etcd.Close()
	}()

	watchCanStart := make(chan struct{})
	watchStarted := make(chan struct{})

	go func() {
		ch := etcd.Watch(context.Background(), "/servers/",
			etcdc.WithPrefix(),
			etcdc.WithPrevKV(),
			etcdc.WithCreatedNotify())
		<-watchCanStart
		for ev := range ch {
			if ev.Canceled {
				log.Printf("Watch canceled: %v", ev.Err())
				sig <- syscall.SIGTERM
			}
			updatePool(ev.Events)
			if ev.Created {
				watchStarted <- struct{}{}
			}
		}
	}()

	kvs, err := etcd.Get(context.Background(), "/servers/", etcdc.WithPrefix())
	if err != nil {
		log.Fatalf("Get failed: %v", err)
	}
	for kv := range kvs.Kvs {
		updatePool([]*etcdc.Event{{Type: etcdc.EventTypePut, Kv: kvs.Kvs[kv]}})
	}

	watchCanStart <- struct{}{}
	<-watchStarted

	dns.HandleFunc(".", handle)
	go func() {
		if err := (&dns.Server{Addr: ":53", Net: "udp", ReusePort: true}).ListenAndServe(); err != nil {
			log.Fatalf("Failed to listen on UDP (%s)", err)
		}
	}()
	go func() {
		if err := (&dns.Server{Addr: ":53", Net: "tcp", ReusePort: true}).ListenAndServe(); err != nil {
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
			delete(pool.Servers, string(evt.PrevKv.Value))
		} else {
			pool.Servers[string(evt.Kv.Value)] = struct{}{}
		}
	}
	pool.Unlock()
	for _, evt := range events {
		if evt.Type == etcdc.EventTypeDelete {
			log.Printf("- %s", string(evt.PrevKv.Value))
		} else {
			log.Printf("+ %s", string(evt.Kv.Value))
		}
	}
}
