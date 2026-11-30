package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmit-co/xmitd/storage"
)

type uploadTestStore struct{ storage.Storage }

func (uploadTestStore) Put(context.Context, string, []byte) error { return nil }

func TestProcessPartCompressorFailure(t *testing.T) {
	for _, installed := range []bool{false, true} {
		name := "missing"
		if installed {
			name = "exits without reading"
		}
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			if installed {
				if err := os.WriteFile(filepath.Join(bin, "brotli"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin)
			done := make(chan error, 1)
			go func() {
				done <- (server{store: uploadTestStore{}}).processPart(t.Context(), 1, bytes.Repeat([]byte("upload"), 10000))
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "brotli compress") {
					t.Fatalf("expected Brotli failure, got %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("upload hung after the compressor failed")
			}
		})
	}
}
