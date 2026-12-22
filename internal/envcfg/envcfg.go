// Package envcfg reads CERTPUSH_<PROVIDER>_<SETTING> environment variables
// and collects the names of required settings that are missing.
package envcfg

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Reader reads settings for one provider.
type Reader struct {
	provider string // used in error messages, for example "synology"
	prefix   string // for example "CERTPUSH_SYNOLOGY_"
	missing  []string
	errs     []string
}

// New returns a reader for CERTPUSH_<PREFIX>_* variables.
func New(provider, prefix string) *Reader {
	return &Reader{provider: provider, prefix: "CERTPUSH_" + prefix + "_"}
}

// Name returns the full variable name for a setting.
func (r *Reader) Name(setting string) string { return r.prefix + setting }

// Str returns a setting, recording it as missing when required and empty.
func (r *Reader) Str(setting string, required bool) string {
	v := os.Getenv(r.Name(setting))
	if v == "" && required {
		r.missing = append(r.missing, r.Name(setting))
	}
	return v
}

// Default returns a setting or def when it is empty.
func (r *Reader) Default(setting, def string) string {
	if v := os.Getenv(r.Name(setting)); v != "" {
		return v
	}
	return def
}

// Bool returns a boolean setting, or def when it is empty.
func (r *Reader) Bool(setting string, def bool) bool {
	v := os.Getenv(r.Name(setting))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.errs = append(r.errs, fmt.Sprintf("%s: %v", r.Name(setting), err))
		return def
	}
	return b
}

// Duration returns a duration setting, or def when it is empty.
func (r *Reader) Duration(setting string, def time.Duration) time.Duration {
	v := os.Getenv(r.Name(setting))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		r.errs = append(r.errs, fmt.Sprintf("%s: %v", r.Name(setting), err))
		return def
	}
	return d
}

// File reads the file named by a setting. It returns nil when the setting is
// empty and records an error when the file can't be read.
func (r *Reader) File(setting string) []byte {
	p := os.Getenv(r.Name(setting))
	if p == "" {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		r.errs = append(r.errs, fmt.Sprintf("%s: %v", r.Name(setting), err))
	}
	return data
}

// Err reports missing or invalid settings.
func (r *Reader) Err() error {
	var parts []string
	if len(r.missing) > 0 {
		parts = append(parts, "missing settings: "+strings.Join(r.missing, ", "))
	}
	parts = append(parts, r.errs...)
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("%s: %s", r.provider, strings.Join(parts, "; "))
}
