// Package wordlist reads subdomain candidate lists.
package wordlist

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/alptekinsunnetci/dns-scan/internal/core/domain"
)

//go:embed common.txt
var common string

// MaxWords bounds memory use for very large lists.
const MaxWords = 2_000_000

// Load reads a list from path, or the built-in list when path is empty.
func Load(path string) ([]string, error) {
	if path == "" {
		return Parse(strings.NewReader(common))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("wordlist: %w", err)
	}
	defer f.Close()
	words, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("wordlist %s: %w", path, err)
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("wordlist %s: no usable entries", path)
	}
	return words, nil
}

// Parse returns the distinct valid entries. Blank lines, #comments and entries
// that cannot be part of a hostname are skipped. Entries may contain dots.
func Parse(r io.Reader) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		w, _, _ := strings.Cut(sc.Text(), "#")
		w = strings.ToLower(strings.Trim(strings.TrimSpace(strings.TrimPrefix(w, "\ufeff")), "."))
		if w == "" || !valid(w) {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		if len(out) == MaxWords {
			return nil, fmt.Errorf("more than %d entries", MaxWords)
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	return out, sc.Err()
}

func valid(w string) bool {
	for _, l := range strings.Split(w, ".") {
		if !domain.ValidLabel(l) {
			return false
		}
	}
	return true
}
