package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	gomail "github.com/go-mail/mail"
	"github.com/google/uuid"
	"github.com/pelletier/go-toml/v2"
	"github.com/titanous/json5"
	"github.com/xmit-co/xmit/config"
	"github.com/xmit-co/xmit/protocol"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"go.uber.org/zap"
)

var (
	bundleQueryPat = regexp.MustCompile("^:([0-9a-f]{64}):(.*)")
)

func (s server) serveSite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	shared.Logger.Info("serveSite", zap.String("host", r.Host), zap.String("path", r.URL.Path), zap.String("client", r.RemoteAddr), zap.Any("headers", r.Header))

	domain, _, err := model.GetDomain(ctx, s.etcd, strings.SplitN(r.Host, ":", 2)[0])
	if err != nil {
		internalError(w, err)
		return
	}

	if domain == nil {
		if strings.HasPrefix(r.Host, "www.") {
			http.Redirect(w, r, "https://"+r.Host[4:]+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
		return
	}

	site, _, err := model.GetSite(ctx, s.etcd, domain.SiteID)
	if err != nil {
		internalError(w, err)
		return
	}

	if site == nil {
		http.NotFound(w, r)
		return
	}

	if site.Settings.Password != "" {
		_, pass, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", "Basic")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if pass != site.Settings.Password {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
	}

	// Specific bundle requested -> xmit.co auth required
	if domain.Bundle != nil {
		if inURL := bundleQueryPat.FindStringSubmatch(r.URL.RawQuery); inURL != nil {
			offeredBundle, err := hex.DecodeString(inURL[1])
			if err == nil && bytes.Equal(domain.Bundle[:], offeredBundle) {
				http.SetCookie(w, &http.Cookie{
					Name:     "bundle",
					Value:    inURL[1],
					Domain:   r.Host,
					Path:     "/",
					Secure:   true,
					HttpOnly: true,
				})
				r.URL.RawQuery = inURL[2]
				http.Redirect(w, r, r.URL.String(), http.StatusFound)
				return
			} else {
				http.Error(w, "Invalid bundle ID", http.StatusBadRequest)
				return
			}
		}
		authorized := false
		if bundleCookie, err := r.Cookie("bundle"); err == nil {
			offeredBundle, err := hex.DecodeString(bundleCookie.Value)
			if err == nil && bytes.Equal(domain.Bundle[:], offeredBundle) {
				authorized = true
			}
		}
		if !authorized {
			http.Redirect(w, r, "https://"+shared.OurDomain+"/signin/"+url.PathEscape("https://"+r.Host+r.URL.String()), http.StatusTemporaryRedirect)
			return
		}
	}

	var bundles []model.ActiveBundle
	if domain.Bundle != nil {
		bundles = []model.ActiveBundle{{
			Bundle:     *domain.Bundle,
			LaunchedAt: time.Now(),
		}}
	} else {
		bundles, err = model.GetActiveBundles(ctx, s.etcd, domain.SiteID)
		if err != nil {
			internalError(w, err)
			return
		}
	}

	var nodes []bundleNode
	for _, bundle := range bundles {
		p := fmt.Sprintf("%d/b/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(bundle.Bundle[:]))
		bundleBytes, err := s.store.Get(ctx, p, true)
		if err != nil {
			internalError(w, err)
			return
		}
		node := new(protocol.Node)
		if err := cbor.Unmarshal(bundleBytes, node); err != nil {
			internalError(w, err)
			return
		}
		nodes = append(nodes, bundleNode{
			node:    node,
			modtime: bundle.LaunchedAt,
		})
	}

	cfg := config.XmitTOML{}
	if len(nodes) > 0 {
		if cfgHash, _, _ := findAssetInNodes(nodes[:1], []string{"xmit.json"}, false); cfgHash != nil {
			cfgBytes, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(cfgHash[:])), true)
			if err != nil {
				internalError(w, err)
				return
			}
			if err := json5.Unmarshal(cfgBytes, &cfg); err != nil {
				internalError(w, err)
				return
			}
		} else if cfgHash, _, _ := findAssetInNodes(nodes[:1], []string{"xmit.toml"}, false); cfgHash != nil {
			cfgBytes, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, base64.RawURLEncoding.EncodeToString(cfgHash[:])), true)
			if err != nil {
				internalError(w, err)
				return
			}
			if err := toml.Unmarshal(cfgBytes, &cfg); err != nil {
				internalError(w, err)
				return
			}
		}
	}

	for _, header := range cfg.Headers {
		apply := false
		if header.On == nil {
			apply = true
		} else {
			re, err := regexp.Compile(*header.On)
			if err != nil {
				continue
			}
			apply = re.MatchString(r.URL.Path)
		}
		if apply {
			if header.Value == nil {
				w.Header().Del(header.Name)
			} else {
				w.Header().Set(header.Name, *header.Value)
			}
		}
	}

	for _, redirect := range cfg.Redirects {
		from, err := regexp.Compile(redirect.From)
		if err != nil {
			continue
		}
		if from.MatchString(r.URL.Path) {
			to := from.ReplaceAllString(r.URL.Path, redirect.To)
			code := http.StatusTemporaryRedirect
			if redirect.Permanent {
				code = http.StatusMovedPermanently
			}
			http.Redirect(w, r, to, code)
			return
		}
	}

	if r.Method == http.MethodPost {
		matched := false
		for _, form := range cfg.Forms {
			if form.From == r.URL.Path {
				matched = true
				if err := sendFormByMail(r, form.To); err != nil {
					internalError(w, err)
					return
				}
				if form.Then != "" {
					http.Redirect(w, r, form.Then, http.StatusFound)
					return
				}
			}
		}
		if !matched {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
	}

	var hash *protocol.Hash
	var name string
	var modtime time.Time
	status := http.StatusOK

	p := strings.Trim(r.URL.Path, "/")
	if p != "xmit.toml" && p != "xmit.json" {
		hash, name, modtime = findAssetInNodes(nodes, strings.Split(p, "/"), true)
	}
	if hash == nil {
		hash, name, modtime = findAssetInNodes(nodes, strings.Split(p+".html", "/"), false)
	}
	if hash == nil && cfg.Fallback != "" {
		hash, name, modtime = findAssetInNodes(nodes, strings.Split(cfg.Fallback, "/"), true)
	}
	if hash == nil && cfg.FourOFour != "" {
		hash, name, modtime = findAssetInNodes(nodes, strings.Split(cfg.FourOFour, "/"), true)
		status = http.StatusNotFound
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	if hash == nil {
		http.NotFound(w, r)
		return
	}

	if modtime.IsZero() {
		modtime = time.Now()
	}

	acceptEncoding := strings.Split(r.Header.Get("Accept-Encoding"), ", ")
	brotliRequested := slices.Contains(acceptEncoding, "br")
	gzipRequested := slices.Contains(acceptEncoding, "gzip")
	identityRequested := slices.Contains(acceptEncoding, "identity")
	var etag string
	if brotliRequested {
		etag = etag + "b"
	}
	if gzipRequested {
		etag = etag + "z"
	}
	if identityRequested {
		etag = etag + "p"
	}
	b64hash := base64.RawURLEncoding.EncodeToString(hash[:])
	etag = etag + b64hash
	w.Header().Set("ETag", etag)

	if brotliRequested {
		b, err := s.store.Get(ctx, fmt.Sprintf("%d/B/%s", domain.SiteID, b64hash), true)
		if err == nil {
			var compressed shared.PersistedCompression
			if err := cbor.Unmarshal(b, &compressed); err == nil {
				if !compressed.Skipped {
					w.Header().Set("Content-Encoding", "br")
					if status != http.StatusOK {
						w.WriteHeader(status)
					}
					http.ServeContent(w, r, name, modtime, bytes.NewReader(compressed.Data))
					return
				}
			}
		}
	}

	if gzipRequested {
		b, err := s.store.Get(ctx, fmt.Sprintf("%d/z/%s", domain.SiteID, b64hash), true)
		if err == nil {
			var compressed shared.PersistedCompression
			if err := cbor.Unmarshal(b, &compressed); err == nil {
				if !compressed.Skipped {
					w.Header().Set("Content-Encoding", "gzip")
					if status != http.StatusOK {
						w.WriteHeader(status)
					}
					http.ServeContent(w, r, name, modtime, bytes.NewReader(compressed.Data))
					return
				}
			}
		}
	}

	b, err := s.store.Get(ctx, fmt.Sprintf("%d/p/%s", domain.SiteID, b64hash), true)
	if err != nil {
		internalError(w, err)
		return
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	http.ServeContent(w, r, name, modtime, bytes.NewReader(b))
}

type bundleNode struct {
	node    *protocol.Node
	modtime time.Time
}

func findAssetInNodes(nodes []bundleNode, path []string, indexFallback bool) (*protocol.Hash, string, time.Time) {
search:
	for _, bundle := range nodes {
		candidate := bundle.node
		var lastPart string
		for _, part := range path {
			if part == "" {
				continue
			}
			lastPart = part
			if child, ok := candidate.Children[part]; ok {
				candidate = child
			} else {
				continue search
			}
		}
		if candidate.Hash == nil && indexFallback {
			if index, ok := candidate.Children["index.html"]; ok {
				return index.Hash, "index.html", bundle.modtime
			}
		} else {
			return candidate.Hash, lastPart, bundle.modtime
		}
	}
	return nil, "", time.Time{}
}

func sendFormByMail(r *http.Request, to string) error {
	contentTypeHeader := r.Header.Get("Content-Type")
	contentType, _, _ := mime.ParseMediaType(contentTypeHeader)
	if contentType == "multipart/form-data" {
		if err := r.ParseMultipartForm(64 << 20); err != nil {
			return err
		}
	} else {
		if err := r.ParseForm(); err != nil {
			return err
		}
	}
	replyTo := r.Form.Get("email")
	_, err := mail.ParseAddress(replyTo)
	var from string
	if err != nil {
		replyTo = "noreply@forms.xmit.co"
		from = "noreply@forms.xmit.co"
	} else {
		from = strings.Replace(replyTo, "@", ".", 1) + "@forms.xmit.co"
	}
	fromName := r.Form.Get("name")
	if fromName == "" {
		fromName = r.Host
	}
	subject := r.Form.Get("subject")
	if subject == "" {
		subject = "Form submission"
	}
	subject = fmt.Sprintf("[%s] %s", r.Host, subject)

	var body strings.Builder
	header := make(map[string]interface{})
	for k, v := range r.Form {
		if k == "email" || k == "name" || k == "subject" || k == "message" || (r.MultipartForm != nil && r.MultipartForm.File[k] != nil) {
			continue
		}
		if len(v) == 1 {
			header[k] = v[0]
		} else {
			header[k] = v
		}
	}
	if len(header) > 0 {
		body.WriteString("---\n")
		if err := toml.NewEncoder(&body).Encode(header); err != nil {
			return err
		}
		body.WriteString("---\n")
	}
	body.WriteString(r.Form.Get("message"))

	m := gomail.NewMessage()
	m.SetHeader("From", fmt.Sprintf("%s <%s>", fromName, from))
	m.SetHeader("Reply-To", fmt.Sprintf("%s <%s>", fromName, replyTo))
	m.SetHeader("To", to)
	m.SetHeader("Subject", subject)
	m.SetBody("text/plain", body.String())

	if r.MultipartForm != nil {
		for prefix, headers := range r.MultipartForm.File {
			for _, header := range headers {
				file, err := header.Open()
				if err != nil {
					return err
				}
				content, err := io.ReadAll(file)
				_ = file.Close()
				if err != nil {
					return err
				}
				m.AttachReader(prefix+"_"+header.Filename, bytes.NewReader(content))
			}
		}
	}

	dialer := gomail.NewDialer("localhost", 25, "", "")
	return dialer.DialAndSend(m)
}

func internalError(w http.ResponseWriter, err error) {
	u := uuid.New()
	shared.Logger.Warn("Internal error", zap.Error(err), zap.String("uuid", u.String()))
	http.Error(w, fmt.Sprintf("Internal error (%v)", u), http.StatusInternalServerError)
}
