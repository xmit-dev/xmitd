package main

import (
	"context"
	"github.com/miekg/dns"
	clientv3 "go.etcd.io/etcd/client/v3"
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
	pool = &ServerPool{}
)

func handle(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	name := r.Question[0].Name
	m.Authoritative = true
	if r.RecursionDesired {
		m.RecursionAvailable = true
	}

	pool.RLock()
	for k := range pool.Servers {
		ip := net.ParseIP(k)
		if ip.To4() != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   ip,
			})
		} else {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 30},
				AAAA: ip,
			})
		}
	}
	pool.RUnlock()

	err := w.WriteMsg(m)
	if err != nil {
		log.Printf("Couldn't write response: %v", err)
	}
}

func main() {
	client, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{"https://xmit0i.srv.us:2379", "https://xmit1i.srv.us:2379", "https://xmit2i.srv.us:2379"},
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		log.Fatalf("Failed to dial etcd (%s)", err)
	}
	defer func() {
		_ = client.Close()
	}()

	started := make(chan struct{})

	go func() {
		ch := client.Watch(context.Background(), "servers/", clientv3.WithPrefix(), clientv3.WithCreatedNotify())
		for ev := range ch {
			if ev.Canceled {
				log.Fatalf("Watch canceled: %v", ev.Err())
			}
			if ev.Created {
				started <- struct{}{}
			}
			updatePool(ev.Events)
		}
	}()

	<-started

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
	sig := make(chan os.Signal)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func updatePool(events []*clientv3.Event) {
	pool.Lock()
	defer pool.Unlock()
	for _, evt := range events {
		ip := string(evt.Kv.Value)
		if evt.Type == clientv3.EventTypeDelete {
			delete(pool.Servers, ip)
		} else {
			pool.Servers[ip] = struct{}{}
		}
	}
}
