package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"flag"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"
)

var (
	httpPort  = flag.Int("http-port", 80, "Port for HTTP to bind to")
	httpsPort = flag.Int("https-port", 443, "Port for HTTPS to bind to")
	mailPort  = flag.Int("mail-port", 8080, "Port for xmail to connect to")
	certFile  = flag.String("cert-file", "/etc/letsencrypt/live/xmit.it/fullchain.pem", "Certificate file")
	keyFile   = flag.String("key-file", "/etc/letsencrypt/live/xmit.it/privkey.pem", "Key file")
	dbDir     = flag.String("db-dir", "/srv/xit", "Directory for the databases")
)

type httpHandler struct {
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "https://"+r.Host+r.RequestURI, http.StatusMovedPermanently)
}

type httpsHandler struct{}

func (h *httpsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// HSTS
}

type mailHandler struct {
}

func openDB(domain string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", *dbDir+"/"+domain+".db")
	if err != nil {
		return nil, err
	}
	res, err := db.Query("PRAGMA user_version")
	if err != nil {
		return nil, err
	}
	var version int
	if !res.Next() {
		return nil, io.EOF
	}
	if err := res.Scan(&version); err != nil {
		return nil, err
	}
	if err := res.Close(); err != nil {
		return nil, err
	}
	if version < 1 {
		tx, err := db.Begin()
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS mail (id INTEGER PRIMARY KEY, mid STRING, raw TEXT)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS member (email STRING PRIMARY KEY, flags INTEGER)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("PRAGMA user_version = 1"); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}
	return db, nil
}

func (h *mailHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	msg, err := mail.ReadMessage(bytes.NewReader(b))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	domain, err := findDomain(msg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	db, err := openDB(domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Fatal(err)
		}
	}()
	mid := msg.Header.Get("Message-ID")
	if mid == "" {
		http.Error(w, "No Message-ID", http.StatusBadRequest)
		return
	}
	tx, err := db.Begin()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	res, err := tx.Query("SELECT 1 FROM mail WHERE mid = ?", mid)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() {
		if err := res.Close(); err != nil {
			log.Fatal(err)
		}
	}()
	if res.Next() {
		if err := tx.Commit(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Error(w, "Message already exists", http.StatusConflict)
		return
	}
	if err := res.Err(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	raw := string(b)
	if _, err := tx.Exec("INSERT INTO mail (mid, raw) VALUES (?, ?)", mid, raw); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func findDomain(msg *mail.Message) (string, error) {
	deliveredTo := msg.Header.Get("Delivered-To")
	if deliveredTo == "" {
		return "", io.EOF
	}
	addr, err := mail.ParseAddress(deliveredTo)
	if err != nil {
		return "", err
	}
	at := strings.LastIndex(addr.Address, '@')
	if at == -1 {
		return "", io.EOF
	}
	return addr.Address[at+1:], nil
}

func main() {
	sig := make(chan os.Signal, 1)
	ctx := context.Background()

	flag.Parse()

	httpListener, err := net.Listen("tcp", ":"+strconv.Itoa(*httpPort))
	if err != nil {
		log.Fatalf("Could not listen for HTTP: %v", err)
	}

	mailListener, err := net.Listen("tcp", ":"+strconv.Itoa(*mailPort))
	if err != nil {
		log.Fatalf("Could not listen for xmail: %v", err)
	}

	httpsListener, err := net.Listen("tcp", ":"+strconv.Itoa(*httpsPort))
	if err != nil {
		log.Fatalf("Could not listen for HTTPS: %v", err)
	}

	udpListener, err := net.ListenPacket("udp", ":"+strconv.Itoa(*httpsPort))
	if err != nil {
		log.Fatalf("Could not listen for QUIC: %v", err)
	}

	go func() {
		if err := (&http.Server{
			Handler: &mailHandler{},
		}).Serve(mailListener); err != nil {
			log.Printf("Could not serve mail: %v", err)
			sig <- syscall.SIGTERM
		}
	}()

	go func() {
		if err := (&http.Server{
			Handler: &httpHandler{},
		}).Serve(httpListener); err != nil {
			log.Printf("Could not serve HTTP: %v", err)
			sig <- syscall.SIGTERM
		}
	}()

	c := &tls.Config{
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
			return &cert, err
		},
		NextProtos: []string{
			"h3",
			"h2",
			"http/1.1",
		},
	}

	tlsListener := tls.NewListener(httpsListener, c)

	httpsHandler := &httpsHandler{}

	go func() {
		if err := (&http.Server{
			Handler: httpsHandler,
		}).Serve(tlsListener); err != nil {
			log.Printf("Could not serve HTTPS: %v", err)
			sig <- syscall.SIGTERM
		}
	}()

	quicListener, err := quic.Listen(udpListener, c, &quic.Config{})
	if err != nil {
		log.Fatalf("Could not listen for QUIC: %v", err)
	}

	go func() {
		for {
			ln, err := quicListener.Accept(ctx)
			if err != nil {
				log.Printf("Could not accept QUIC: %v", err)
				sig <- syscall.SIGTERM
			}
			go func() {
				if err := (&http3.Server{
					Handler: httpsHandler,
				}).ServeQUICConn(ln); err != nil {
					log.Printf("Could not serve QUIC: %v", err)
				}
			}()
		}
	}()

	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	s := <-sig
	log.Printf("Received signal %s", s)
}
