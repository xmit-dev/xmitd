package main

import "net/http"

func (s server) serveSignaling(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "Not implemented", http.StatusNotImplemented)
}
