package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"github.com/xmit-co/xmitd/storage"
)

var validNames = regexp.MustCompile(`^[a-z0-9-]+$`)

func (s server) loadDNSRecord(ctx context.Context, path string) (*model.DNSStorageEntry, error) {
	data, err := s.store.Get(ctx, path, false)
	if err != nil {
		if err == storage.ErrMissing {
			return &model.DNSStorageEntry{}, err
		}
		return nil, fmt.Errorf("error getting DNS record: %w", err)
	}

	var record model.DNSStorageEntry
	if err := cbor.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("error unmarshalling DNS record: %w", err)
	}

	return &record, nil
}

func (s server) serveFastDNS(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "https://www."+shared.FastDNSDomain, http.StatusFound)
		return
	}

	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, NewPassword, To")
	if r.Method == http.MethodOptions {
		w.Header().Set("Allow", "GET, POST, DELETE")
		return
	}

	subdomain, password, ok := r.BasicAuth()
	if !ok || subdomain == "" || password == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="FastDNS"`)
		http.Error(w, "Please pass a subdomain as username and password", http.StatusUnauthorized)
		return
	}

	if !validNames.MatchString(subdomain) {
		http.Error(w, "Invalid subdomain: use lowercase letters, numbers, and hyphens only", http.StatusBadRequest)
		return
	}

	path := fmt.Sprintf("d/%s.%s.", subdomain, shared.FastDNSDomain)

	record, err := s.loadDNSRecord(r.Context(), path)
	if err != nil && err != storage.ErrMissing {
		http.Error(w, "Error checking existing record: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if record.Password != "" && record.Password != password {
		w.Header().Set("WWW-Authenticate", `Basic realm="FastDNS"`)
		http.Error(w, "Invalid password", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if err := json.NewEncoder(w).Encode(record.Destinations); err != nil {
			log.Printf("Error encoding response: %v", err)
		}

	case http.MethodPost:
		newPassword := r.Header.Get("NewPassword")
		if newPassword != "" {
			password = newPassword
		}

		newRecord := model.DNSStorageEntry{
			Password: password,
		}

		toStr := r.Header.Get("To")
		if toStr == "" {
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				toStr = host
			}
		}

		ips := strings.Split(toStr, ",")
		for _, ip := range ips {
			if net.ParseIP(ip) == nil {
				http.Error(w, "Invalid IP address "+ip, http.StatusBadRequest)
				return
			}
		}
		newRecord.Destinations = ips

		data, err := encoding.Mode.Marshal(newRecord)
		if err != nil {
			http.Error(w, "Error encoding record: "+err.Error(), http.StatusInternalServerError)
			return
		}

		if err := s.store.Put(r.Context(), path, data); err != nil {
			http.Error(w, "Error storing record: "+err.Error(), http.StatusInternalServerError)
			return
		}

		if err := json.NewEncoder(w).Encode(newRecord.Destinations); err != nil {
			log.Printf("Error encoding response: %v", err)
		}

	case http.MethodDelete:
		if err := s.store.Delete(r.Context(), path); err != nil {
			http.Error(w, "Error deleting record: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}
