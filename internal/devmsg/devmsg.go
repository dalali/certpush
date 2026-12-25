// Package devmsg shortens text that a device sent back before it goes into
// an error message.
//
// certpush keeps a short piece of a device's own error text, because it is
// often what tells the user what to change on the device. It never keeps
// certificate or key material the device may echo back, control characters
// that could rewrite a terminal or a log line, or more than a few hundred
// characters.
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

var pemBlock = regexp.MustCompile(`(?s)-----BEGIN [^-\n]{1,64}-----.*?(-----END [^-\n]{1,64}-----|\z)`)

// Short returns s on one line, with PEM blocks replaced by "[PEM removed]",
// control characters turned into spaces, runs of spaces collapsed, and at
// most Max characters, ending in "..." when cut.
func Short(s string) string {
	s = pemBlock.ReplaceAllString(s, "[PEM removed]")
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
