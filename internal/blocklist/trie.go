package blocklist

import (
	"strings"
	"unique"
)

// DomainTrie stores domains reversed by DNS label (com -> example -> ads)
// using Go's unique.Handle[string] (interned via lock-free HashTrieMap) so
// repeated labels across 300k–500k Hagezi domains share one canonical handle
// and compare by pointer equality with minimal memory and GC overhead.
type DomainTrie struct {
	root  *trieNode
	count int
}

type trieNode struct {
	children map[unique.Handle[string]]*trieNode
	terminal bool
	source   unique.Handle[string]
}

func NewDomainTrie() *DomainTrie {
	return &DomainTrie{root: &trieNode{}}
}

// NormalizeDomain lowercases, trims whitespace, trailing dots, and leading "*.".
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	if idx := strings.IndexByte(d, ':'); idx >= 0 {
		d = d[:idx]
	}
	return d
}

// Insert adds a domain (and all its subdomains) to the trie.
func (t *DomainTrie) Insert(domain, source string) bool {
	domain = NormalizeDomain(domain)
	if domain == "" {
		return false
	}
	srcHandle := unique.Make(source)
	cur := t.root

	// Walk labels from right (TLD) to left without allocating a split slice.
	end := len(domain)
	for end > 0 {
		dot := strings.LastIndexByte(domain[:end], '.')
		lbl := domain[dot+1 : end]
		if lbl == "" {
			return false
		}
		h := unique.Make(lbl)
		if cur.children == nil {
			cur.children = make(map[unique.Handle[string]]*trieNode, 1)
		}
		nxt, ok := cur.children[h]
		if !ok {
			nxt = &trieNode{}
			cur.children[h] = nxt
		}
		cur = nxt
		if dot < 0 {
			break
		}
		end = dot
	}

	if !cur.terminal {
		cur.terminal = true
		cur.source = srcHandle
		t.count++
		return true
	}
	return false
}

// Match returns (true, matchedDomain, source) if domain or any parent suffix
// is present in the trie. Zero slice allocations on the hot path.
func (t *DomainTrie) Match(domain string) (bool, string, string) {
	if t == nil || t.root == nil || t.count == 0 {
		return false, "", ""
	}
	domain = NormalizeDomain(domain)
	if domain == "" {
		return false, "", ""
	}
	cur := t.root
	end := len(domain)
	for end > 0 {
		if cur.children == nil {
			return false, "", ""
		}
		dot := strings.LastIndexByte(domain[:end], '.')
		lbl := domain[dot+1 : end]
		nxt, ok := cur.children[unique.Make(lbl)]
		if !ok {
			return false, "", ""
		}
		cur = nxt
		if cur.terminal {
			matched := domain[dot+1:]
			return true, matched, cur.source.Value()
		}
		if dot < 0 {
			break
		}
		end = dot
	}
	return false, "", ""
}

// Count returns the number of unique domains stored.
func (t *DomainTrie) Count() int {
	if t == nil {
		return 0
	}
	return t.count
}
