package security

import (
	"github.com/jpl-au/fluent/node"
	"github.com/jpl-au/fluent/text"
	"github.com/microcosm-cc/bluemonday"
)

// Cleaner is a configurable sanitiser. Construct one with [New] for
// an empty allowlist, [RichText] for the UGC-style baseline, or
// [FromPolicy] when you already have a bluemonday policy. Customise
// with the chainable [Cleaner.Allow], [Cleaner.AllowClasses],
// [Cleaner.AllowAttr] methods. [Cleaner.Clean] produces a sanitised
// [node.Node] for embedding in a Fluent tree.
//
// Cleaner is safe for concurrent use once configuration is complete.
// Building (calling the Allow* methods) and calling Clean from
// multiple goroutines simultaneously is not supported - configure
// fully, then share.
type Cleaner struct {
	policy *bluemonday.Policy
}

// Clean sanitises input and returns a [node.Node] that renders the
// safe HTML verbatim. The returned node is not HTML-escaped again on
// render because the sanitiser has already guaranteed its output is
// safe under the configured policy.
func (c *Cleaner) Clean(input string) node.Node {
	return text.RawText(c.policy.Sanitize(input))
}
