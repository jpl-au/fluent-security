# fluent-security - Agent Guide

Opt-in security toolkit for the [Fluent](https://github.com/jpl-au/fluent) framework. Two jobs: sanitising untrusted HTML, and generating Content-Security-Policy nonces. Nothing else. Currently implemented with [bluemonday](https://github.com/microcosm-cc/bluemonday) under the hood, but the public API is Fluent-native - you should not need to import bluemonday except for the `FromPolicy` escape hatch.

## Build & Test

```bash
go build ./...
go test ./...
go vet ./...
```

## Lint With Flint

Same guidance as the fluent repo. Run `flint ./...` after writing or editing any code that uses Fluent elements. `fix:` fields in diagnostics are authoritative.

## When to use this package

Import it when the Fluent app needs one or more of:

- **Sanitising untrusted HTML** before rendering it as HTML. Typical sources: rendered markdown, rich-text editor output, comment bodies, any user-supplied content that should display *as* formatted HTML.
- **Inline `<script>` or `<style>` blocks with dynamic content.** Use a per-request nonce plus a matching CSP header.

Skip it when:

- The untrusted content is plain text displayed as plain text. Fluent's `Text()` and `Textf()` already HTML-escape via `html.EscapeString`; nothing else is needed.
- There is no inline script or style. External scripts/stylesheets referenced via `src`/`href` are policed by CSP directives, not nonces.

## API

### `Nonce() string`

Returns a fresh 128-bit crypto-random value encoded as URL-safe base64 without padding (always 22 characters).

**Use pattern:**

```go
nonce := security.Nonce()

// 1. Stamp the nonce on inline <script>/<style> elements.
page := html.New(
    head.New(
        script.RawText("console.log('hi')").Nonce(nonce),
    ),
    body.New( /* ... */ ),
)

// 2. Declare the same nonce in the Content-Security-Policy header.
w.Header().Set(
    "Content-Security-Policy",
    fmt.Sprintf("script-src 'self' 'nonce-%s'", nonce),
)
page.Render(w)
```

**Rules:**

- Generate a new nonce per HTTP request. Never reuse across requests.
- The nonce on the element and the nonce in the header must match exactly.
- Calling `Nonce()` can panic only if `crypto/rand` is unavailable - treat that as fatal, do not try to catch it.

### `HTML(input string) node.Node`

One-off helper for rich user-generated content. Keeps common formatting tags (`<p>`, `<strong>`, `<em>`, `<a>`, `<img>` with http/https schemes, lists, headings); strips scripts, event handlers, and dangerous URIs.

```go
body := div.New(security.HTML(renderedMarkdown)).Class("body")
```

### `PlainText(input string) node.Node`

One-off helper that strips all tags and keeps plain text. The surviving special characters are already HTML-escaped so the node renders verbatim without a second escape pass.

```go
title := h1.New(security.PlainText(article.RawTitle))
```

### `New() *Cleaner`

Returns a Cleaner with an empty allowlist. Nothing is permitted until `Allow` / `AllowClasses` / `AllowAttr` is called. Use when you want to define a narrow custom policy from scratch.

```go
cleaner := security.New().
    Allow("b", "i", "em", "strong").
    AllowAttr("href", "a")

body := div.New(cleaner.Clean(input)).Class("body")
```

### `RichText() *Cleaner`

Returns a Cleaner pre-seeded with the rich-text baseline (same policy as `HTML`). Use when you want the baseline plus a few additions, hoisted into a single value you can share across handlers.

```go
// Baseline plus syntax-highlight classes on <code>/<pre>.
var mdCleaner = security.RichText().AllowClasses("code", "pre")

body := div.New(mdCleaner.Clean(art.Body)).Class("article-body")
```

**Narrowing the baseline is not currently supported.** There is no `Disallow(...)` method - bluemonday's policy API is append-only and implementing subtraction cleanly requires deferred-construction complexity that is out of scope for v0.1.0. To narrow, start from `New()` and allow only what you want.

### `FromPolicy(policy *bluemonday.Policy) *Cleaner`

Escape hatch for users who already have a bluemonday policy and want to use it as a Cleaner. Most apps will not need this - prefer `New()` or `RichText()` plus the `Allow*` chain so bluemonday stays an implementation detail.

```go
// Only when the chainable API genuinely cannot express your policy.
p := bluemonday.NewPolicy()
// ... complex bluemonday configuration ...
cleaner := security.FromPolicy(p)
```

### `Cleaner.Clean(input string) node.Node`

Sanitises input and returns a Fluent node. Safe for concurrent use once the Cleaner is fully configured - configure first, then share across goroutines.

## Do NOT

- **Reach for this package when `Text()`/`Textf()` already handles it.** Fluent escapes plain text by default. Adding `security.PlainText` around a value that only ever gets displayed as text adds no safety and costs a sanitiser call.
- **Try to sanitise the body of an inline `<script>` or `<style>`.** There is no helper for this on purpose. Use a nonce and trust the block within that scope.
- **Hand-roll a pattern check.** If you find yourself writing `if strings.Contains(input, "<script")`, stop. Use `HTML()`, `PlainText()`, or a `Cleaner`.
- **Reuse a nonce across requests.** That defeats CSP entirely. Call `Nonce()` fresh in each handler.
- **Forget the matching CSP header.** A nonce on an element without the matching header does nothing; the browser ignores the attribute and blocks the script.
- **Reach for `FromPolicy` as a shortcut.** It is the escape hatch, not the happy path. If you are writing a new call site and using `FromPolicy`, first check whether `Allow` / `AllowClasses` / `AllowAttr` can express what you need - they almost always can.

## Common mistakes

### Passing a variable to `RawText()` on user content

```go
// WRONG - renders user content verbatim, XSS if the user supplies HTML.
p.RawText(userComment)

// RIGHT - sanitise first.
security.HTML(userComment)
```

### Using `HTML` for content that will be set on an attribute

```go
// WRONG - HTML() returns rendered HTML structure; attributes want plain text.
img.New().Alt(string(security.HTML(userDescription).RenderBytes()))

// RIGHT - PlainText strips all tags, and for attributes you typically want
// the HTML-escaped text content. Even simpler: if you know the field is
// supposed to be plain text, skip sanitisation and rely on Fluent's
// attribute escaping.
img.New().Alt(userDescription)
```

### Generating the nonce after calling `Render()`

```go
// WRONG - element is constructed first, nonce generated too late.
el := script.RawText("console.log(1)")
nonce := security.Nonce()
el.Nonce(nonce) // too late if Render() already ran

// RIGHT - generate the nonce first, stamp it during construction.
nonce := security.Nonce()
el := script.RawText("console.log(1)").Nonce(nonce)
```

### Reaching for bluemonday when the chainable API would do

```go
// WRONG - couples your package to bluemonday for no gain.
import "github.com/microcosm-cc/bluemonday"

p := bluemonday.UGCPolicy()
p.AllowAttrs("class").OnElements("code", "pre")
cleaner := security.FromPolicy(p)

// RIGHT - stays Fluent-native and reads more clearly.
cleaner := security.RichText().AllowClasses("code", "pre")
```

## What this package is not

A sanitiser that scans for bad patterns in raw source. It has been tried; it does not work. Unicode escapes, string concatenation, HTML entities, and data URIs defeat any fixed pattern list. The earlier `security.Sanitise` / `SafeScript` / `SafeStyle` API has been removed, not replaced - they made promises they could not keep.
