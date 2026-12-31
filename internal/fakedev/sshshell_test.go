package fakedev

import (
	"bufio"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestReadLine(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("a\rb\nc\x04\x04d"))
	var got []string
	for {
		l, err := readLine(in)
		if err == io.EOF {
			break
		}
		got = append(got, l)
	}
	if !slices.Equal(got, []string{"a", "b", "c", endOfInput, endOfInput}) {
		t.Fatalf("%q", got)
	}
}

// ask sends lines to a new session and returns the last answer.
func ask(t *testing.T, s shell, lines ...string) string {
	t.Helper()
	out := ""
	for _, l := range lines {
		var err error
		if out, err = s.line(l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	return out
}

func TestArubaCXAnswers(t *testing.T) {
	e, err := Start("arubacx", Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	x := e.model.(*arubaCX)
	leaf, _, key := testcert.Issued(true, "www.example.com")
	for _, c := range []struct {
		want  string
		lines []string
	}{
		{"unknown command", []string{"crypto pki certificate a"}},
		{"not configured, using local-cert", []string{"show crypto pki application"}},
		{"nothing imported", []string{"configure terminal", "crypto pki certificate a", "exit", "crypto pki application https-server certificate a"}},
		{"unknown command", []string{"configure terminal", "crypto pki certificate a", "import terminal ta-profile other"}},
		{"not a certificate with its key", []string{"configure terminal", "crypto pki certificate a", "import terminal ta-profile " + cxProfile, "x", endOfInput}},
		{"not there", []string{"configure terminal", "no crypto pki certificate b"}},
		{"imported successfully", append(append([]string{"configure terminal", "crypto pki certificate a", "import terminal ta-profile " + cxProfile},
			strings.Split(string(leaf)+string(key), "\n")...), endOfInput)},
		{"in use", []string{"configure terminal", "crypto pki application https-server certificate a", "no crypto pki certificate a"}},
		{"https-server a valid", []string{"show crypto pki application"}},
		{"Success", []string{"write memory"}},
	} {
		if got := ask(t, &cxShell{x: x}, c.lines...); !strings.Contains(got, c.want) {
			t.Errorf("%q: want %q, got %q", c.lines[len(c.lines)-1], c.want, got)
		}
	}
}
