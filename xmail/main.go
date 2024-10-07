package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

func main() {
	req, err := http.NewRequest("POST", "http://127.0.0.1:8080", os.Stdin)
	if err != nil {
		panic(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatalf("Upload failure (%v)", err)
	}
	defer func() {
		if res.Body.Close() != nil {
			log.Fatalf("Upload failure on close (%v)", err)
		}
	}()
	if res.StatusCode != http.StatusCreated {
		body, err := io.ReadAll(res.Body)
		if err != nil {
			log.Fatalf("%v: %v", res.StatusCode, res.Status)
		}
		log.Fatalf("%v: %v", res.StatusCode, strings.ReplaceAll(string(body), "\n", "\\n"))
	}
}
