package security

import (
	"crypto/rand"
	"encoding/base64"
)

// nonceBytes is the amount of random material encoded into each nonce.
// The CSP specification requires nonces to carry at least 128 bits of
// entropy; we use exactly 128 bits. Expressed as a constant so the
// test suite and the caller-visible length (22 chars of URL-safe
// base64, no padding) derive from the same source.
const nonceBytes = 16

// Nonce returns a fresh 128-bit random value encoded as URL-safe
// base64 without padding (22 characters). Generate a new nonce per
// HTTP request and use it in two matching places:
//
//  1. As the `nonce` attribute on any inline <script> or <style>
//     element you want the browser to execute - stamp it via
//     script.Nonce(n) or style.Nonce(n) on the Fluent side.
//  2. As 'nonce-<value>' under the matching directive (script-src or
//     style-src) in the Content-Security-Policy header.
//
// The browser will only execute inline blocks whose nonce attribute
// matches the value declared in the header. Nonces must never be
// reused across requests. Reuse does not make this nonce easier to
// predict (128 bits of crypto/rand remain unpredictable), but it
// removes the freshness property CSP relies on: once a nonce is
// observed on the wire or in the rendered DOM, any later injected
// content on a page that shares that nonce will be allowed to run.
//
// Nonce matches the stdlib's approach to entropy failure. crypto/rand.Read
// is documented (Go 1.24+) to never return an error and to always fill
// its buffer; on entropy-source failure it panics internally rather
// than surfacing a recoverable error. Nonce mirrors that model: it
// returns a plain string, not (string, error), because no HTTP handler
// has a useful response to "we could not produce secure randomness"
// other than to stop. The explicit err check below is kept as a
// defensive assertion against a future loosening of that stdlib
// contract - if it ever fires, panicking remains the only safe
// response, since a predictable nonce silently defeats CSP.
func Nonce() string {
	b := make([]byte, nonceBytes)
	if _, err := rand.Read(b); err != nil {
		panic("fluent-security: crypto/rand.Read returned an error: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
