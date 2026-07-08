package security_test

import (
	"strings"
	"testing"

	security "github.com/jpl-au/fluent-security"
	"github.com/microcosm-cc/bluemonday"
)

func TestNewAllowlistIsEmpty(t *testing.T) {
	// New starts from nothing; the sanitiser should strip everything
	// until Allow is called.
	c := security.New()
	in := `<p>hello <strong>world</strong></p>`
	got := string(c.Clean(in).RenderBytes())
	for _, tag := range []string{"<p>", "<strong>"} {
		if strings.Contains(got, tag) {
			t.Errorf("New() allowed %q without Allow() being called: %q", tag, got)
		}
	}
	if !strings.Contains(got, "hello") || !strings.Contains(got, "world") {
		t.Errorf("New() dropped surviving text: %q", got)
	}
}

func TestRichTextMatchesHTMLOneOff(t *testing.T) {
	// The RichText preset and the HTML one-off should produce
	// byte-identical output for the same input. If these drift, users
	// will get different rendering depending on which entry point they
	// reached for - confusing and a real foot-gun.
	inputs := []string{
		`<p>hello <strong>world</strong></p>`,
		`<a href="https://example.com">link</a> and <script>bad()</script>`,
		`<p>5 < 10 & 10 > 5</p>`,
		``,
	}
	c := security.RichText()
	for _, in := range inputs {
		viaOneOff := string(security.HTML(in).RenderBytes())
		viaCleaner := string(c.Clean(in).RenderBytes())
		if viaOneOff != viaCleaner {
			t.Errorf("divergence for input %q:\n  HTML():    %q\n  RichText(): %q", in, viaOneOff, viaCleaner)
		}
	}
}

func TestAllowAddsElements(t *testing.T) {
	// Starting from New(), Allow("b") should permit <b> and nothing
	// else added here. Other formatting should still be stripped.
	c := security.New().Allow("b")
	in := `<b>bold</b> <i>italic</i> <script>x()</script>`
	got := string(c.Clean(in).RenderBytes())
	if !strings.Contains(got, "<b>bold</b>") {
		t.Errorf("Allow(\"b\") did not permit <b>: %q", got)
	}
	if strings.Contains(got, "<i>") || strings.Contains(strings.ToLower(got), "<script") {
		t.Errorf("Allow(\"b\") permitted tags other than b: %q", got)
	}
}

func TestAllowIsChainable(t *testing.T) {
	// Multiple Allow calls should accumulate. The return value of
	// each call must be the same Cleaner so chaining reads naturally.
	c := security.New().Allow("b").Allow("i").Allow("em")
	in := `<b>B</b> <i>I</i> <em>E</em> <script>X</script>`
	got := string(c.Clean(in).RenderBytes())
	for _, want := range []string{"<b>B</b>", "<i>I</i>", "<em>E</em>"} {
		if !strings.Contains(got, want) {
			t.Errorf("chained Allow dropped %q: %q", want, got)
		}
	}
	if strings.Contains(strings.ToLower(got), "<script") {
		t.Errorf("chained Allow permitted <script>: %q", got)
	}
}

func TestAllowClassesOnCodeBlocks(t *testing.T) {
	// The typical syntax-highlight case: keep class on <code> so the
	// CSS hook survives. Without AllowClasses the class attribute
	// should be stripped even though <code> itself is allowed by
	// RichText.
	bare := security.RichText()
	enriched := security.RichText().AllowClasses("code")

	in := `<code class="language-go">fmt.Println</code>`

	bareOut := string(bare.Clean(in).RenderBytes())
	enrichedOut := string(enriched.Clean(in).RenderBytes())

	if strings.Contains(bareOut, "class=") {
		t.Errorf("RichText without AllowClasses kept class attr: %q", bareOut)
	}
	if !strings.Contains(enrichedOut, `class="language-go"`) {
		t.Errorf("AllowClasses(\"code\") did not preserve class: %q", enrichedOut)
	}
}

func TestAllowAttrOnSpecificElements(t *testing.T) {
	// AllowAttr should permit the named attribute on exactly the
	// named elements. Other allowed elements with the same attribute
	// should still have it stripped. Starting from New() so the only
	// id-bearing permission comes from AllowAttr itself - anything the
	// RichText baseline might also permit stays out of the picture.
	c := security.New().
		Allow("h1", "p").
		AllowAttr("id", "h1")

	in := `<h1 id="foo">Title</h1><p id="bar">text</p>`
	got := string(c.Clean(in).RenderBytes())
	if !strings.Contains(got, `<h1 id="foo">`) {
		t.Errorf("AllowAttr did not permit id on h1: %q", got)
	}
	if strings.Contains(got, `id="bar"`) {
		t.Errorf("AllowAttr id permitted on unlisted element <p>: %q", got)
	}
}

func TestFromPolicyWrapsExistingPolicy(t *testing.T) {
	// FromPolicy is the escape hatch for users who need bluemonday's
	// full configuration surface. Verify the Cleaner honours the
	// wrapped policy.
	p := bluemonday.NewPolicy()
	p.AllowElements("b")
	c := security.FromPolicy(p)

	in := `<b>keep</b> <i>drop</i>`
	got := string(c.Clean(in).RenderBytes())
	if !strings.Contains(got, "<b>keep</b>") {
		t.Errorf("FromPolicy did not honour allowed <b>: %q", got)
	}
	if strings.Contains(got, "<i>") {
		t.Errorf("FromPolicy permitted tag not in the wrapped policy: %q", got)
	}
}

func TestCleanerReusesPolicyAcrossCalls(t *testing.T) {
	// A Cleaner built once and called many times should apply the
	// same policy every time - no hidden per-call state that could
	// drift.
	c := security.New().Allow("b")

	cases := []struct {
		in   string
		want string
	}{
		{`<b>one</b> <i>drop</i>`, "<b>one</b> drop"},
		{`<b>two</b> <script>x()</script>`, "<b>two</b> "},
		{`plain`, "plain"},
	}
	for _, tc := range cases {
		got := string(c.Clean(tc.in).RenderBytes())
		if got != tc.want {
			t.Errorf("Cleaner.Clean(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
