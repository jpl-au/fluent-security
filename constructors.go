package security

import "github.com/microcosm-cc/bluemonday"

// New returns a [Cleaner] with an empty allowlist. Nothing is
// permitted until you call [Cleaner.Allow], [Cleaner.AllowClasses],
// or [Cleaner.AllowAttr]. Use this when you want to define a narrow
// policy from scratch.
//
// For most apps, [RichText] is the better starting point - it comes
// pre-configured with the widely-accepted UGC tag set (paragraphs,
// headings, lists, links with http/https, inline code, emphasis,
// and similar) and you chain on what you need to add.
func New() *Cleaner {
	return &Cleaner{policy: bluemonday.NewPolicy()}
}

// RichText returns a [Cleaner] pre-configured with the
// user-generated-content baseline: the common formatting tags
// survive, scripts and event handlers are stripped, and links are
// limited to http/https schemes. Chain [Cleaner.Allow] /
// [Cleaner.AllowClasses] / [Cleaner.AllowAttr] to extend; there is
// currently no method to narrow the baseline - for that, start from
// [New] instead.
//
// The underlying policy is bluemonday's UGCPolicy. Fluent-security
// treats that as an implementation detail: the guarantees to rely on
// are "common HTML formatting allowed, known attack surfaces
// removed," not any specific bluemonday version's exact tag list.
func RichText() *Cleaner {
	return &Cleaner{policy: bluemonday.UGCPolicy()}
}

// FromPolicy wraps an existing bluemonday policy in a [Cleaner]. Use
// this when the built-in presets and chainable methods do not cover
// your case and you need bluemonday's full configuration surface.
// Most apps will not reach for this - prefer [New] or [RichText]
// followed by the Allow helpers, so the bluemonday dependency stays
// an implementation detail rather than a cross-package concern.
func FromPolicy(policy *bluemonday.Policy) *Cleaner {
	return &Cleaner{policy: policy}
}
