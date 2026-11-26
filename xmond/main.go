package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/xmit-co/xmitd/shared"
)

const (
	minHosts      = 2
	checkInterval = 30 * time.Second
	expectedBody  = "Contributions welcome!"
)

func resolve() (v4s, v6s []string, err error) {
	target := os.Getenv("XMOND_TARGET")
	if target == "" {
		target = "xmit.dev."
	}
	if target[len(target)-1] != '.' {
		target += "."
	}

	nameserver := os.Getenv("XMOND_NS")
	if nameserver == "" {
		nameserver = shared.AuthoritativeNameservers[0]
	}

	nsAddrs, err := net.LookupHost(nameserver)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve nameserver %s: %v", nameserver, err)
	}
	if len(nsAddrs) == 0 {
		return nil, nil, fmt.Errorf("no addresses for nameserver %s", nameserver)
	}

	m := new(dns.Msg)
	m.SetQuestion(target, dns.TypeANY)

	c := new(dns.Client)
	c.Timeout = 5 * time.Second
	r, _, err := c.Exchange(m, net.JoinHostPort(nsAddrs[0], "53"))
	if err != nil {
		return nil, nil, fmt.Errorf("DNS query failed: %v", err)
	}

	for _, rr := range r.Answer {
		switch rr := rr.(type) {
		case *dns.A:
			v4s = append(v4s, rr.A.String())
		case *dns.AAAA:
			v6s = append(v6s, rr.AAAA.String())
		}
	}
	return v4s, v6s, nil
}

func checkHTTP(ip string) error {
	host := os.Getenv("XMOND_TARGET")
	if host == "" {
		host = "xmit.dev"
	}
	host = strings.TrimSuffix(host, ".")

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: host},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip, "443"))
			},
		},
	}

	resp, err := client.Get("https://" + host + "/")
	if err != nil {
		return fmt.Errorf("%s: request failed: %v", ip, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s: read failed: %v", ip, err)
	}

	if !strings.Contains(string(body), expectedBody) {
		return fmt.Errorf("%s: expected %q not found in response", ip, expectedBody)
	}
	return nil
}

func main() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	wasDown := false

	run := func() {
		v4s, v6s, err := resolve()
		if err != nil {
			log.Printf("DNS check failed: %v", err)
			if !wasDown {
				wasDown = true
				msg := fmt.Sprintf("🚨 <b>DNS check failed</b><br>%v", err)
				if err := shared.SendNotification(msg); err != nil {
					log.Printf("Failed to send notification: %v", err)
				}
			}
			return
		}

		var problems []string

		if len(v4s) < minHosts {
			problems = append(problems, fmt.Sprintf("A: %d (minimum: %d)", len(v4s), minHosts))
		}
		if len(v6s) < minHosts {
			problems = append(problems, fmt.Sprintf("AAAA: %d (minimum: %d)", len(v6s), minHosts))
		}

		for _, ip := range append(v4s, v6s...) {
			if err := checkHTTP(ip); err != nil {
				problems = append(problems, err.Error())
			}
		}

		log.Printf("A: %d, AAAA: %d, problems: %d", len(v4s), len(v6s), len(problems))

		if len(problems) > 0 {
			if !wasDown {
				wasDown = true
				msg := fmt.Sprintf("🚨 <b>Monitoring alert</b><br>%s", strings.Join(problems, "<br>"))
				if err := shared.SendNotification(msg); err != nil {
					log.Printf("Failed to send notification: %v", err)
				}
			}
		} else if wasDown {
			wasDown = false
			msg := fmt.Sprintf("✅ <b>Recovered</b><br>A: %d, AAAA: %d", len(v4s), len(v6s))
			if err := shared.SendNotification(msg); err != nil {
				log.Printf("Failed to send notification: %v", err)
			}
		}
	}

	run()
	for {
		select {
		case <-ticker.C:
			run()
		case <-sig:
			return
		}
	}
}
