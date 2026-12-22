package ciscocli

import (
	"regexp"
	"strings"
)

// Block is one top-level section of "show running-config": a line that does
// not start with a space and the indented lines under it.
type Block struct {
	Head  string
	Lines []string
}

// Blocks splits running-config output into top-level blocks.
func Blocks(cfg string) []Block {
	var out []Block
	for _, l := range strings.Split(strings.ReplaceAll(cfg, "\r", ""), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			if len(out) > 0 {
				out[len(out)-1].Lines = append(out[len(out)-1].Lines, l)
			}
			continue
		}
		out = append(out, Block{Head: l})
	}
	return out
}

// Names returns the names of the blocks whose head is keyword followed by a
// name, for example keyword "crypto ca trustpoint".
func Names(cfg, keyword string) []string {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(keyword) + ` (\S+)\s*$`)
	var out []string
	for _, b := range Blocks(cfg) {
		if m := re.FindStringSubmatch(b.Head); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// Referenced reports whether name appears as a word anywhere in cfg outside
// the blocks whose head is one of own+" "+name. Lines that start with one of
// the skip words (after indentation) are ignored, for example "keypair",
// which names a key pair rather than a trustpoint.
func Referenced(cfg, name string, own []string, skip ...string) bool {
	for _, b := range Blocks(cfg) {
		isOwn := false
		for _, o := range own {
			if b.Head == o+" "+name {
				isOwn = true
			}
		}
		if isOwn {
			continue
		}
		for _, l := range append([]string{b.Head}, b.Lines...) {
			f := strings.Fields(l)
			if len(f) > 0 && contains(skip, f[0]) {
				continue
			}
			if contains(f, name) {
				return true
			}
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
