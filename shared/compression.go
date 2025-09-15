package shared

import (
	"bytes"
	"compress/gzip"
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
	cmd := exec.Command("brotli", "-q", "6", "--stdout")
	cmd.Stdin = bytes.NewReader(b)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return skipped
	}
	z := stdout.Bytes()
	if len(z) >= len(b) {
		return skipped
	}
	return &PersistedCompression{
		Data: z,
	}
}
