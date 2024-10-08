package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/template"
	"time"

	"github.com/gosimple/slug"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	_ "modernc.org/sqlite"
)

//go:embed claim-success.txt
var claimSuccessTemplate string

//go:embed claim-failure.txt
var claimFailureTemplate string

//go:embed unknown-mailbox.txt
var unknownMailboxTemplate string

var (
	httpPort       = flag.Int("http-port", 80, "Port for HTTP to bind to")
	httpsPort      = flag.Int("https-port", 443, "Port for HTTPS to bind to")
	mailPort       = flag.Int("mail-port", 8080, "Port for xmail to connect to")
	smtpAddr       = flag.String("smtp-addr", "xmit.it:25", "Address for SMTP to connect to")
	certFile       = flag.String("cert-file", "/etc/letsencrypt/live/xmit.it/fullchain.pem", "Certificate file")
	keyFile        = flag.String("key-file", "/etc/letsencrypt/live/xmit.it/privkey.pem", "Key file")
	dbDir          = flag.String("db-dir", "/srv/xit", "Directory for the databases")
	claimSuccess   = template.Must(template.New("claim-success").Parse(strings.ReplaceAll(claimSuccessTemplate, "\n", "\r\n")))
	claimFailure   = template.Must(template.New("claim-failure").Parse(strings.ReplaceAll(claimFailureTemplate, "\n", "\r\n")))
	unknownMailbox = template.Must(template.New("unknown-mailbox").Parse(strings.ReplaceAll(unknownMailboxTemplate, "\n", "\r\n")))
)

type Mail struct {
	Domain    string
	Name      string
	InReplyTo string
	To        string
	MessageID string
}

type httpHandler struct {
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "https://"+r.Host+r.RequestURI, http.StatusMovedPermanently)
}

type httpsHandler struct{}

func (h *httpsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Add("Server", "xmit")
	header.Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
	header.Add("X-Frame-Options", "SAMEORIGIN")
	header.Add("X-Content-Type-Options", "nosniff")
	header.Add("Referrer-Policy", "no-referrer")
	header.Add("Alt-Svc", "h3=\":443\"; ma=3600")
	header.Add("Accept-Ranges", "bytes")
	http.Error(w, "Coming soon!", http.StatusNotImplemented)
}

type mailHandler struct {
}

func openDB(domain string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+*dbDir+"/"+domain+".db?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)")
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
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS mail (id INTEGER PRIMARY KEY, name STRING, time INTEGER, mid STRING, raw TEXT)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE INDEX IF NOT EXISTS mail_name_time ON mail (name, time)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE INDEX IF NOT EXISTS mail_mid ON mail (mid)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS member (email STRING PRIMARY KEY, flags INTEGER)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS kv (key STRING PRIMARY KEY, value BLOB)"); err != nil {
			return nil, err
		}
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS slug (slug STRING PRIMARY KEY, mail_id INTEGER, FOREIGN KEY(mail_id) REFERENCES mail(id))"); err != nil {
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
	name, domain, err := findNameAndDomain(msg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	from, err := msg.Header.AddressList("From")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(from) == 0 {
		http.Error(w, "No From header", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	t, err := msg.Header.Date()
	if err != nil {
		t = time.Now()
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
	var middleID *string
	mid := msg.Header.Get("Message-ID")
	if mid != "" {
		middleID = &mid
	}
	replyID := fmt.Sprintf("<%s@%s>", time.Now().Format(time.RFC3339), domain)
	tx, err := db.Begin()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	retain := false
	insertSlug := false
	unknownUsage := false

	switch name {
	case "subscribe":
		_, err := tx.Exec("INSERT INTO member (email, flags) VALUES (?, 1) ON CONFLICT(email) DO UPDATE SET flags = flags | 1", from[0].Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	case "unsubscribe":
		// If there is a record, set flags to & ~1. If there is none, do nothing.
		res, err := tx.Query("UPDATE member SET flags = flags & ~1 WHERE email = ? AND flags & 1 = 1 RETURNING flags", from[0].Address)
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
			var flags int
			if err := res.Scan(&flags); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if flags == 0 {
				if _, err := tx.Exec("DELETE FROM member WHERE email = ?", from[0].Address); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}
	case "claim":
		retain = true
		// If there are no members, start as a member with flag 4. Otherwise, ignore.
		res, err := tx.Query("SELECT 1 FROM member")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer func() {
			if err := res.Close(); err != nil {
				log.Fatal(err)
			}
		}()
		var msg bytes.Buffer
		if !res.Next() {
			if _, err := tx.Exec("INSERT INTO member (email, flags) VALUES (?, 4)", from[0].Address); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			err = claimSuccess.Execute(&msg, Mail{domain, name, mid, from[0].Address, replyID})
		} else {
			err = claimFailure.Execute(&msg, Mail{domain, name, mid, from[0].Address, replyID})
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := smtp.SendMail(*smtpAddr, nil, name+"@"+domain, []string{from[0].Address}, msg.Bytes()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	case "post":
		retain = true
		insertSlug = true
	default:
		retain = true
		unknownUsage = true
	}

	if retain {
		if middleID != nil {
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
		}
		raw := string(b)
		res, err := tx.Query("INSERT INTO mail (name, time, mid, raw) VALUES (?, ?, ?, ?) RETURNING id", name, t.Unix(), middleID, raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer func() {
			if err := res.Close(); err != nil {
				log.Fatal(err)
			}
		}()
		if !res.Next() {
			http.Error(w, "Could not insert message", http.StatusInternalServerError)
			return
		}
		var id int
		if err := res.Scan(&id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if insertSlug {
			s, err := findSlug(msg, tx)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if _, err := tx.Exec("INSERT INTO slug (slug, mail_id) VALUES (?, ?)", s, id); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if unknownUsage {
		var msg bytes.Buffer
		if err := unknownMailbox.Execute(&msg, Mail{domain, name, mid, from[0].Address, replyID}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := smtp.SendMail(*smtpAddr, nil, "support@xmit.it", []string{from[0].Address}, msg.Bytes()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

func findNameAndDomain(msg *mail.Message) (string, string, error) {
	deliveredTo, err := msg.Header.AddressList("Delivered-To")
	if err != nil {
		return "", "", err
	}
	if len(deliveredTo) == 0 {
		return "", "", io.EOF
	}
	addr := deliveredTo[0]
	at := strings.LastIndex(addr.Address, "@")
	if at == -1 {
		return "", "", io.EOF
	}
	return addr.Address[:at], addr.Address[at+1:], nil
}

func findSlug(msg *mail.Message, tx *sql.Tx) (string, error) {
	subject := msg.Header.Get("Subject")
	if subject == "" {
		subject = time.Now().Format(time.RFC3339)
	}
	start := slug.Make(subject)
	res, err := tx.Query("SELECT slug FROM slug WHERE slug MATCH ?", start+"*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err := res.Close(); err != nil {
			log.Fatal(err)
		}
	}()
	seen := make(map[string]struct{})
	for res.Next() {
		var found string
		if err := res.Scan(&found); err != nil {
			return "", err
		}
		seen[found] = struct{}{}
	}
	if err := res.Err(); err != nil {
		return "", err
	}
	if _, ok := seen[start]; !ok {
		return start, nil
	}
	for i := 1; ; i++ {
		candidate := start + "-" + strconv.Itoa(i)
		if _, ok := seen[candidate]; !ok {
			return candidate, nil
		}
	}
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
