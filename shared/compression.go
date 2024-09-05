package shared

import (
	"bytes"
	"compress/gzip"
	"io"
	"os/exec"
)

type PersistedCompression struct {
	Skipped bool   `cbor:"1,keyasint,omitempty"`
	Data    []byte `cbor:"2,keyasint,omitempty"`
}

func Gzip(b []byte) *PersistedCompression {
	var compressed bytes.Buffer
	skipped := &PersistedCompression{Skipped: true}
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(b); err != nil {
		return skipped
	}
	if err := zw.Close(); err != nil {
		return skipped
	}
	z := compressed.Bytes()
	if len(z) >= len(b) {
		return skipped
	}
	return &PersistedCompression{
		Data: z,
	}
}

func Brotli(b []byte) *PersistedCompression {
	skipped := &PersistedCompression{Skipped: true}
	cmd := exec.Command("brotli", "-q", "6")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return skipped
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return skipped
	}
	if err = cmd.Start(); err != nil {
		return skipped
	}
	// Write b in a coroutine
	errc := make(chan error)
	go func() {
		if _, err = stdin.Write(b); err != nil {
			errc <- err
		}
		if err = stdin.Close(); err != nil {
			errc <- err
		}
		errc <- nil
	}()
	z, err := io.ReadAll(stdout)
	if err != nil {
		return skipped
	}
	if err = cmd.Wait(); err != nil {
		return skipped
	}
	if err := <-errc; err != nil {
		return skipped
	}
	if len(z) >= len(b) {
		return skipped
	}
	return &PersistedCompression{
		Data: z,
	}
}
