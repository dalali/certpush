// Package devmsg shortens text that a device sent back before it goes into
// an error message.
//
// certpush keeps a short piece of a device's own error text, because it is
// often what tells the user what to change on the device. Short reduces
// what that text can expose: it removes PEM blocks and long runs of base64
// or hex (where certificate or key material a device echoes back usually
// sits), turns control characters that could rewrite a terminal or a log
// line into spaces, and keeps at most a few hundred characters. It works on
// the shape of the text, so it can't promise that nothing sensitive is left:
// a device that puts a secret in a short plain word gets that word through.
package devmsg

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Max is the most characters of device text an error carries, the "..."
// that marks a cut included.
const Max = 300

var (
	pemBegin = regexp.MustCompile(`-----BEGIN ([A-Za-z0-9 ]{1,64})-----`)
	// A long unbroken run of base64 or hex is certificate, key or other
	// binary material without its PEM lines, not a message to a person.
	blob = regexp.MustCompile(`[A-Za-z0-9+/=_-]{64,}`)
)

// dropPEM replaces each PEM block with "[PEM removed]". A block ends only at
// the END line with its own label; one that never ends takes the rest of
// the text with it.
func dropPEM(s string) string {
	var b strings.Builder
	for {
		m := pemBegin.FindStringSubmatchIndex(s)
		if m == nil {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:m[0]])
		b.WriteString("[PEM removed]")
		end := "-----END " + s[m[2]:m[3]] + "-----"
		i := strings.Index(s[m[1]:], end)
		if i < 0 {
			return b.String()
		}
		s = s[m[1]+i+len(end):]
	}
}

// Short returns s on one line, with PEM blocks replaced by "[PEM removed]"
// and long runs of base64 or hex by "[data removed]", control characters
// turned into spaces, runs of spaces collapsed, and at
// most Max characters, ending in "..." when cut.
func Short(s string) string {
	s = dropPEM(s)
	s = blob.ReplaceAllString(s, "[data removed]")
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > Max {
		r := []rune(s)
		s = string(r[:Max-3]) + "..."
	}
	return s
}
