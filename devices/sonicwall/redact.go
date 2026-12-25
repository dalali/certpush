package sonicwall

import (
	"net/url"
	"strings"

	"github.com/dalali/certpush/internal/devmsg"
)

// redactErr hides secrets that a request carries in its URL from the error
// text: a transport error (*url.Error) prints the full URL. The error keeps
// its tree for errors.Is and errors.As, and devmsg.Upload sees the same
// secrets hidden.
func redactErr(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	hide := func(s string) string {
		for _, v := range secrets {
			if v == "" {
				continue
			}
			for _, form := range []string{v, url.QueryEscape(v), url.PathEscape(v)} {
				s = strings.ReplaceAll(s, form, "***")
			}
		}
		return s
	}
	if msg := err.Error(); hide(msg) != msg {
		return devmsg.Rewritten(err, hide)
	}
	return err
}
