package security

import (
	"github.com/jpl-au/fluent/node"
	"github.com/jpl-au/fluent/text"
	"github.com/microcosm-cc/bluemonday"
)

// htmlPolicy and textPolicy back the one-off [HTML] and [PlainText]
// helpers. Both are constructed once at package init: bluemonday
// policies are safe for concurrent sanitisation after construction,
// so there is no reason to pay the setup cost per call.
var (
	htmlPolicy = bluemonday.UGCPolicy()
	textPolicy = bluemonday.StrictPolicy()
)

// HTML sanitises untrusted HTML and returns a [node.Node] ready to
// embed in a Fluent tree. Uses the rich-text baseline (common
// formatting tags, links limited to http/https, scripts and event
// handlers removed). For sanitising the same class of content in
// more than one place, build a [Cleaner] with [RichText] and reuse
// it so the policy appears once in your code.
//
// Use this for rendered markdown, rich-text editor output, comment
// bodies - any content where the user is expected to supply some
// HTML structure and you want formatting to survive.
//
// The returned node renders the sanitised output verbatim. Fluent
// does not HTML-escape it again, because the sanitiser has already
// guaranteed the output is safe.
func HTML(input string) node.Node {
	return text.RawText(htmlPolicy.Sanitize(input))
}

// PlainText strips all HTML tags from input and returns a [node.Node]
// that renders only the surviving text content. Use when markup
// survival would be a bug - for example, rendering a user-provided
// title, a one-line summary, or any display context where HTML
// structure is not wanted.
//
// The surviving special characters (`<`, `>`, `&`, `"`, `'`) are
// already escaped to HTML entities by the sanitiser before return.
// The node therefore renders its content verbatim; passing it through
// Fluent's Text() (which would escape again) would double-encode
// those entities - for example `&lt;` would become `&amp;lt;`. HTML
// helpers in this package always use RawText internally so callers
// do not have to know this.
func PlainText(input string) node.Node {
	return text.RawText(textPolicy.Sanitize(input))
}
