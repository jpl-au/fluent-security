package security

// Allow permits the named elements. Tags not on the allowlist
// (whether added here or seeded by the constructor) are stripped at
// sanitise time. Chaining Allow repeatedly is fine - allowlist
// additions are idempotent.
//
//	security.New().Allow("b", "i", "em")
func (c *Cleaner) Allow(elements ...string) *Cleaner {
	c.policy.AllowElements(elements...)
	return c
}

// AllowClasses permits the class attribute on the named elements.
// This is the common case for preserving syntax-highlight hooks on
// <code>/<pre> output from markdown renderers or code-display
// components.
//
//	security.RichText().AllowClasses("code", "pre")
func (c *Cleaner) AllowClasses(elements ...string) *Cleaner {
	c.policy.AllowAttrs("class").OnElements(elements...)
	return c
}

// AllowAttr permits the named attribute on the named elements. Use
// this for attributes other than class; for class specifically prefer
// [Cleaner.AllowClasses] as it reads more naturally at the call
// site.
//
//	security.RichText().AllowAttr("id", "h1", "h2", "h3")
func (c *Cleaner) AllowAttr(attr string, elements ...string) *Cleaner {
	c.policy.AllowAttrs(attr).OnElements(elements...)
	return c
}
