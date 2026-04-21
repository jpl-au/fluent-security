package security_test

import (
	"encoding/base64"
	"testing"

	security "github.com/jpl-au/fluent-security"
)

func TestNonceUniqueness(t *testing.T) {
	// Nonces are a freshness token per request. Any collision within a
	// reasonable batch would indicate the randomness source or the
	// encoding has degraded, silently undermining CSP.
	const iterations = 1000
	seen := make(map[string]struct{}, iterations)
	for i := range iterations {
		n := security.Nonce()
		if _, dup := seen[n]; dup {
			t.Fatalf("Nonce() returned a duplicate value at iteration %d: %q", i, n)
		}
		seen[n] = struct{}{}
	}
}

func TestNonceLengthAndEncoding(t *testing.T) {
	n := security.Nonce()

	// 16 bytes of entropy encoded as URL-safe base64 without padding is
	// always 22 characters. Pinning this keeps the attribute width
	// predictable and catches accidental changes to the encoding.
	const want = 22
	if got := len(n); got != want {
		t.Errorf("Nonce() length = %d, want %d", got, want)
	}

	b, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil {
		t.Fatalf("Nonce() is not valid URL-safe base64 (no padding): %v", err)
	}
	if len(b) != 16 {
		t.Errorf("decoded nonce is %d bytes, want 16", len(b))
	}
}
