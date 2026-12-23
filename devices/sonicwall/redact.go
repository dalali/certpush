package sonicwall

import (
	"errors"
	"net/url"
	"strings"
)

// redactErr hides secrets that a request carries in its URL from the error
// text: a transport error (*url.Error) prints the full URL. A *url.Error
// keeps its type with the secrets in its URL replaced by "***"; any other
// error that contains a secret is replaced by one with the same text,
// redacted.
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
	if ue, ok := err.(*url.Error); ok {
		c := *ue
		c.URL = hide(c.URL)
		if hide(c.Error()) == c.Error() {
			return &c
		}
		return errors.New(hide(c.Error()))
	}
	if msg := err.Error(); hide(msg) != msg {
		return errors.New(hide(msg))
	}
	return err
}
