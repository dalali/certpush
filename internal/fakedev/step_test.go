package fakedev

import (
	"bytes"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

// A step's name has words that fakedev knows and nothing else.
func TestStepNamesTellNothing(t *testing.T) {
	const secret = "TkmoukoHuCxUnLohShmYorjf"
	for target, want := range map[string]string{
		"/access/listcert":                              "POST /access/listcert",
		"/api/?type=import&category=keypair":            "POST /api/ import keypair",
		"/import/name/www/password/" + secret:           "POST /import/name/*/password/*",
		"/" + secret + "?type=" + secret:                "POST /* *",
		"/api?password=" + secret + "&action=" + secret: "POST /api *",
		"/%0afake/../" + secret:                         "POST /*/*/*",
		strings.Repeat("/"+secret, 40):                  "POST /" + strings.Repeat("*/", 11) + "*",
	} {
		if got := requestLabel(httptest.NewRequest("POST", target, nil)); got != want {
			t.Errorf("%.60s is called %q, want %q", target, got, want)
		}
	}
	if got := requestLabel(httptest.NewRequest(secret, "/api", nil)); got != "* /api" {
		t.Errorf("another method is called %q", got)
	}
	for l, want := range map[string]string{
		"write memory":                     "write memory",
		"crypto pki import x pkcs12 flash": "crypto pki import *",
		"show running-config | " + secret:  "show running-config *",
		"no ip http secure-server more":    "no ip http secure-server",
		secret:                             "*",
		"":                                 "",
	} {
		if got := lineLabel("fake#", l); got != want {
			t.Errorf("%q is called %q, want %q", l, got, want)
		}
	}
	if got := lineLabel("Password: ", secret); got != "the password" {
		t.Errorf("a password is called %q", got)
	}
}

// wire is the other end of a copy: what is sent, and what came back.
type wire struct {
	io.Reader
	bytes.Buffer
}

func (w *wire) Read(b []byte) (int, error) { return w.Reader.Read(b) }

func TestCopyOverSSH(t *testing.T) {
	const file, head = "flash:certpush.p12", "C0600 4 certpush.p12\n"
	for name, tc := range map[string]struct {
		file, sent string
		kept       string
		missed     bool
	}{
		"a file":                        {file, head + "data\x00", "data", false},
		"with the file system again":    {file, "C0600 4 flash:certpush.p12\ndata\x00", "data", false},
		"an empty one":                  {file, "C0600 0 certpush.p12\n\x00", "", false},
		"connection lost in the header": {file, head[:9], "", false},
		"connection lost in the file":   {file, head + "dat", "", false},
		"connection lost at its end":    {file, head + "data", "", false},
		"without its end":               {file, head + "dataX", "", true},
		"longer than it says":           {file, head + "data and more\x00", "", true},
		"another name":                  {file, "C0600 4 other.p12\ndata\x00", "", true},
		"a folder":                      {file, "D0700 0 certpush.p12\n", "", true},
		"a negative size":               {file, "C0600 -1 certpush.p12\n\x00", "", true},
		"a size with no end":            {file, "C0600 99999999999999999999 certpush.p12\n", "", true},
		"too large":                     {file, "C0600 1048577 certpush.p12\n" + strings.Repeat("x", shellBytes+1) + "\x00", "", true},
		"a header without an end":       {file, strings.Repeat("C", 1<<16), "", true},
		"a path":                        {"flash:/../etc/certpush.p12", head + "data\x00", "", true},
		"a folder on it":                {"flash:x/certpush.p12", head + "data\x00", "", true},
		"no file system":                {"/tmp/certpush.p12", head + "data\x00", "", true},
		"an option":                     {"-r flash:certpush.p12", head + "data\x00", "", true},
		"two files":                     {"flash:a flash:b", head + "data\x00", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			e := &Fake{}
			kept := map[string]string{}
			e.scp = func(file string, data []byte) error { kept[file] = string(data); return nil }
			w := &wire{Reader: strings.NewReader(tc.sent)}
			err := e.scpSink(w, tc.file)
			if got := kept[tc.file]; got != tc.kept || len(kept) > 1 || tc.missed && len(kept) > 0 {
				t.Errorf("kept %.40q, want %q", got, tc.kept)
			}
			if (e.Missed() != nil) != tc.missed {
				t.Errorf("noted as not supported: %v, want %t", e.Missed(), tc.missed)
			}
			if refused := strings.Contains(w.Buffer.String(), "\x01"); refused != tc.missed {
				t.Errorf("refused: %t, want %t", refused, tc.missed)
			}
			if strings.HasPrefix(name, "connection lost") && err == nil {
				t.Error("a copy that was cut off ends without an error")
			}
		})
	}
	e, err := Start("ciscoiosxe", Options{Variant: "scp"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
		if err := e.scp("flash:"+n, []byte("x")); err != nil {
			t.Errorf("file %s: %v", n, err)
		}
	}
	if e.scp("flash:9", []byte("x")) == nil || e.scp("flash:1", []byte("y")) != nil {
		t.Error("a ninth file is taken, or a file that is there can't be replaced")
	}
}
