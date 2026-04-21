// Package security provides the opt-in security toolkit for Fluent.
// It covers the two jobs a rendering framework cannot honestly tackle
// with a small built-in helper: sanitising untrusted HTML, and
// coordinating Content-Security-Policy nonces with the markup Fluent
// emits.
//
// # Why this lives outside Fluent
//
// Fluent's core is pure rendering with zero external dependencies,
// and that is a property worth preserving. Real HTML sanitisation
// needs a proper parser and a vetted policy engine; attempting it
// with a regex inside the framework would have been dishonest.
// Pulling security out into its own package lets Fluent stay small
// while making security features first-class for the projects that
// want them.
//
// # What is in here
//
//   - [HTML] and [PlainText] - one-liner helpers for the common case,
//     returning a Fluent [node.Node] directly.
//   - [Cleaner] with [New], [RichText], and [FromPolicy] constructors
//     plus chainable [Cleaner.Allow], [Cleaner.AllowClasses],
//     [Cleaner.AllowAttr] methods for building custom policies
//     without dropping into bluemonday's configuration surface.
//   - [Nonce] - a Content-Security-Policy nonce generator. Pair it
//     with [script.Nonce]/[style.Nonce] on the rendering side and a
//     matching 'nonce-<value>' entry in the CSP header.
//
// # What is not in here
//
// Ad-hoc pattern scanning. An earlier iteration of Fluent shipped a
// regex-based "validator"; it was removed because it promised safety
// it could not deliver. A motivated attacker defeats any fixed
// pattern list via Unicode escapes, string concatenation, or HTML
// entities. Sanitisation goes through a real parser; inline script
// and style safety goes through CSP. There is no third path.
//
// # Choosing a helper
//
//   - [HTML]: one-off call for rich-text content (rendered markdown,
//     rich-text editor output). Uses a permissive-but-safe baseline.
//   - [PlainText]: one-off call when you want the text content
//     without any surviving markup.
//   - [RichText]: same baseline as [HTML] but returns a [Cleaner] you
//     can chain more configuration onto. Use when one preset fits the
//     whole app and you want to define it once.
//   - [New]: empty-allowlist [Cleaner] to build a narrow custom
//     policy from scratch.
//   - [FromPolicy]: escape hatch when you already have a bluemonday
//     policy and just want to wrap it as a Cleaner.
//
// # Under the hood
//
// The current implementation is backed by [bluemonday]. That is an
// implementation detail: the package API talks in terms of "allow
// these elements" and "sanitise this HTML," not in terms of
// bluemonday's policy types. If a better sanitiser emerges, callers
// who used only the chainable API will need no changes; only users
// of [FromPolicy] would feel the swap.
//
// # Example: sanitised user content
//
//	// One-off: a comment body pasted in from a rich-text editor.
//	comment := div.New(
//	    h3.Text(user.Name),
//	    div.New(security.HTML(user.CommentHTML)).Class("body"),
//	).Class("comment")
//
//	// Reusable: hoist a cleaner with a tweaked policy at package
//	// scope, then share it.
//	var mdCleaner = security.RichText().AllowClasses("code", "pre")
//
//	body := div.New(mdCleaner.Clean(article.RenderedHTML)).Class("article-body")
//
// # Example: inline script with CSP nonce
//
//	nonce := security.Nonce()
//	w.Header().Set(
//	    "Content-Security-Policy",
//	    fmt.Sprintf("script-src 'self' 'nonce-%s'; style-src 'self' 'nonce-%s'",
//	        nonce, nonce),
//	)
//	page := html.New(
//	    head.New(
//	        script.RawText("console.log('hello')").Nonce(nonce),
//	    ),
//	    body.New( /* ... */ ),
//	)
//	page.Render(w)
//
// [bluemonday]: https://github.com/microcosm-cc/bluemonday
package security
