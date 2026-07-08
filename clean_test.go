package security_test

import (
	"strings"
	"testing"

	security "github.com/jpl-au/fluent-security"
)

func TestHTMLStripsScripts(t *testing.T) {
	// The rich-text baseline must strip <script>. This is the
	// headline reason the helper exists; anything else is negotiable,
	// this is not.
	in := `<p>hello <script>alert('x')</script> world</p>`
	got := string(security.HTML(in).RenderBytes())
	if strings.Contains(strings.ToLower(got), "<script") {
		t.Errorf("HTML output still contains <script>: %q", got)
	}
	if !strings.Contains(got, "hello") || !strings.Contains(got, "world") {
		t.Errorf("HTML dropped benign surrounding text: %q", got)
	}
}

func TestHTMLKeepsFormattingTags(t *testing.T) {
	// Formatting tags are the reason to pick HTML over PlainText. If
	// these start being dropped the default baseline has changed and
	// it is not the test that is broken.
	in := `<p><strong>bold</strong> and <em>italic</em> and <a href="https://example.com">link</a></p>`
	got := string(security.HTML(in).RenderBytes())
	for _, want := range []string{"<p>", "<strong>", "<em>", "<a ", `href="https://example.com"`} {
		if !strings.Contains(got, want) {
			t.Errorf("HTML dropped %q from output: %q", want, got)
		}
	}
}

func TestHTMLStripsEventHandlers(t *testing.T) {
	in := `<a href="/ok" onclick="steal()">click me</a>`
	got := string(security.HTML(in).RenderBytes())
	if strings.Contains(strings.ToLower(got), "onclick") {
		t.Errorf("HTML kept onclick handler: %q", got)
	}
	if !strings.Contains(got, "click me") {
		t.Errorf("HTML dropped the link text: %q", got)
	}
}

func TestHTMLStripsJavaScriptScheme(t *testing.T) {
	// Classic XSS vector: href="javascript:..." must be stripped. This
	// is not something the caller can eyeball from the input string; it
	// is exactly the reason a real sanitiser exists.
	in := `<a href="javascript:alert(1)">click</a>`
	got := string(security.HTML(in).RenderBytes())
	if strings.Contains(strings.ToLower(got), "javascript:") {
		t.Errorf("HTML kept javascript: URI: %q", got)
	}
}

func TestHTMLStripsSVGScript(t *testing.T) {
	// SVG is a known vector for smuggling script content past naive
	// filters. The default policy does not allow <svg>, so this
	// should reduce to inert text (or empty).
	in := `<svg><script>alert('smuggled')</script></svg>`
	got := string(security.HTML(in).RenderBytes())
	if strings.Contains(strings.ToLower(got), "<script") || strings.Contains(strings.ToLower(got), "<svg") {
		t.Errorf("HTML kept SVG/script markup: %q", got)
	}
}

func TestHTMLEmptyInput(t *testing.T) {
	if got := string(security.HTML("").RenderBytes()); got != "" {
		t.Errorf("HTML(\"\") = %q, want empty string", got)
	}
}

func TestHTMLLargeInput(t *testing.T) {
	// Large, repetitive inputs catch any accidental O(n^2) behaviour
	// or buffer-sizing assumptions. Smoke test, not a benchmark.
	var sb strings.Builder
	for range 10_000 {
		sb.WriteString("<p>paragraph <script>bad()</script> more</p>")
	}
	got := string(security.HTML(sb.String()).RenderBytes())
	if strings.Contains(strings.ToLower(got), "<script") {
		t.Errorf("HTML failed to strip <script> at scale")
	}
	if !strings.Contains(got, "<p>paragraph") {
		t.Errorf("HTML dropped benign content at scale")
	}
}

func TestPlainTextRemovesAllTags(t *testing.T) {
	in := `<p>Hello <strong>world</strong>, <a href="/x">link</a></p>`
	got := string(security.PlainText(in).RenderBytes())
	if strings.ContainsAny(got, "<>") {
		t.Errorf("PlainText output still contains tag characters: %q", got)
	}
	for _, want := range []string{"Hello", "world", "link"} {
		if !strings.Contains(got, want) {
			t.Errorf("PlainText dropped text %q: %q", want, got)
		}
	}
}

func TestPlainTextEscapesRemainingText(t *testing.T) {
	// After stripping tags, any residual special characters in the
	// text must be HTML-escaped so they cannot be interpreted as
	// markup on the next render pass. Input contains raw < > & which
	// the sanitiser will turn into entities.
	in := `<p>5 < 10 & 10 > 5</p>`
	got := string(security.PlainText(in).RenderBytes())
	if strings.ContainsAny(got, "<>") {
		t.Errorf("PlainText output contains raw angle brackets: %q", got)
	}
	for _, want := range []string{"&lt;", "&gt;", "&amp;"} {
		if !strings.Contains(got, want) {
			t.Errorf("PlainText output is missing expected entity %q: %q", want, got)
		}
	}
}

func TestPlainTextDoesNotDoubleEncode(t *testing.T) {
	// Regression: PlainText must not re-escape the sanitiser's
	// already HTML-encoded output. If it did, `&lt;` would surface in
	// the page as `&amp;lt;`, corrupting user-visible text. This test
	// pins the rendered output for inputs containing each of the
	// special characters the sanitiser escapes.
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"raw angle bracket", `5 < 10`, `5 &lt; 10`},
		{"raw ampersand", `tea & biscuits`, `tea &amp; biscuits`},
		{"raw quotes", `"hi" & 'bye'`, `&#34;hi&#34; &amp; &#39;bye&#39;`},
		{"pre-escaped entities survive intact", `5 &lt; 10 &amp; 10`, `5 &lt; 10 &amp; 10`},
		{"tags stripped, text survives", `<p>hello <b>world</b></p>`, `hello world`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(security.PlainText(tc.in).RenderBytes())
			if got != tc.want {
				t.Errorf("PlainText(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.Contains(got, "&amp;lt;") || strings.Contains(got, "&amp;amp;") ||
				strings.Contains(got, "&amp;gt;") || strings.Contains(got, "&amp;#34;") ||
				strings.Contains(got, "&amp;#39;") {
				t.Errorf("PlainText(%q) double-encoded entities: %q", tc.in, got)
			}
		})
	}
}

func TestPlainTextEmptyInput(t *testing.T) {
	if got := string(security.PlainText("").RenderBytes()); got != "" {
		t.Errorf("PlainText(\"\") = %q, want empty string", got)
	}
}
