package security_test

import (
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/jpl-au/fluent/html5/a"
	"github.com/jpl-au/fluent/html5/attr/target"
	"github.com/jpl-au/fluent/html5/div"
)

// This file is the round-trip contract for fluent's attribute escaping.
//
// The security probes in fluent/html5/security prove the escaping is
// *sufficient*: a breakout string cannot escape its attribute. This file
// proves the complementary property - that the escaping is *transparent*:
// whatever value you set, a real HTML5 parser reads back byte-for-byte
// after decoding the entities. Escaping that mangled the value (dropped a
// character, over-escaped, double-escaped) would be a correctness bug even
// though it might still be "safe". A browser's getAttribute must return
// exactly what the developer put in.
//
// It lives in fluent-security because that module already depends on
// golang.org/x/net/html (transitively, via bluemonday), so the core fluent
// module stays free of a parser dependency it only needs for this contract.

// getAttribute renders n, parses the result with the same HTML5 parser a
// browser uses, and returns the value of attr on the first element that
// carries it - the exact string document.querySelector(...).getAttribute(attr)
// would return in the browser. It fails the test if the element or attribute
// is missing, so a silently-dropped attribute cannot pass as a round trip.
func getAttribute(t *testing.T, n interface{ RenderBytes() []byte }, attr string) string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(string(n.RenderBytes())))
	if err != nil {
		t.Fatalf("parse rendered HTML: %v", err)
	}
	var walk func(*html.Node) (string, bool)
	walk = func(node *html.Node) (string, bool) {
		if node.Type == html.ElementNode {
			for _, a := range node.Attr {
				if a.Key == attr {
					return a.Val, true
				}
			}
		}
		for c := node.FirstChild; c != nil; c = c.NextSibling {
			if v, ok := walk(c); ok {
				return v, true
			}
		}
		return "", false
	}
	v, ok := walk(doc)
	if !ok {
		t.Fatalf("attribute %q not present in rendered output %q", attr, n.RenderBytes())
	}
	return v
}

// payloads are values that stress the escaper: quotes and angle brackets
// (the breakout characters), a bare ampersand (must not be read as an entity
// prefix), an already-escaped-looking string (must not be double-decoded),
// and non-ASCII (must pass through untouched).
var payloads = []struct {
	name  string
	value string
}{
	{"plain", "hello world"},
	{"double quote", `say "hi"`},
	{"single quote", "it's fine"},
	{"angle brackets", "<b>bold</b>"},
	{"bare ampersand", "Tom & Jerry"},
	{"breakout attempt", `x" onmouseover="alert(1)`},
	{"entity lookalike", "already &amp; encoded &#34;"},
	{"ampersand hash", "a&#b&c"},
	{"unicode", "café — naïve ☂ 日本語"},
	{"whitespace", "  leading and trailing  "},
}

// TestRoundTripSetAttribute is the core contract: for every payload, the value
// set via SetAttribute is exactly the value a browser reads back.
func TestRoundTripSetAttribute(t *testing.T) {
	for _, p := range payloads {
		t.Run(p.name, func(t *testing.T) {
			el := div.New()
			el.SetAttribute("data-x", p.value)
			if got := getAttribute(t, el, "data-x"); got != p.value {
				t.Errorf("round trip changed the value:\n set: %q\n got: %q", p.value, got)
			}
		})
	}
}

// TestRoundTripTypedSetter proves a typed setter (Class) round-trips the same
// way - the escaping lives at the storage boundary, so every setter shares it.
func TestRoundTripTypedSetter(t *testing.T) {
	for _, p := range payloads {
		t.Run(p.name, func(t *testing.T) {
			el := div.New().Class(p.value)
			if got := getAttribute(t, el, "class"); got != p.value {
				t.Errorf("round trip changed the value:\n set: %q\n got: %q", p.value, got)
			}
		})
	}
}

// TestRoundTripDynamicKey proves a Dynamic key survives the round trip on its
// rendered data-fluent-key attribute. The key is stored raw (it is the diff
// identity) and escaped only at render time, so a browser must still read back
// the original key - otherwise a keyed element could not be targeted by the
// value the developer chose.
func TestRoundTripDynamicKey(t *testing.T) {
	for _, p := range payloads {
		t.Run(p.name, func(t *testing.T) {
			el := div.New().Dynamic(p.value)
			if got := getAttribute(t, el, "data-fluent-key"); got != p.value {
				t.Errorf("round trip changed the key:\n set: %q\n got: %q", p.value, got)
			}
		})
	}
}

// TestRoundTripEnumCustom proves an enum Custom value round-trips too. Custom
// is the typed-enum escape hatch for values outside the generated set, so it
// takes the same escaping path as the ordinary setters.
func TestRoundTripEnumCustom(t *testing.T) {
	for _, p := range payloads {
		t.Run(p.name, func(t *testing.T) {
			el := a.New().Target(target.Custom(p.value))
			if got := getAttribute(t, el, "target"); got != p.value {
				t.Errorf("round trip changed the value:\n set: %q\n got: %q", p.value, got)
			}
		})
	}
}
