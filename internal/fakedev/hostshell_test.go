package fakedev

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testShell() (*hostShell, *int) {
	f := newHostFiles([]string{"/tmp", "/etc/web"})
	f.files["/etc/web/old"] = []byte("old\n")
	started := 0
	return &hostShell{files: f, programs: map[string]func([]string, io.Writer) int{
		"/etc/init.d/web": func(args []string, out io.Writer) int {
			started++
			fmt.Fprintln(out, "web", strings.Join(args, " "))
			return len(args) - 1
		},
	}}, &started
}

func TestHostShell(t *testing.T) {
	for _, tc := range []struct {
		cmd, in, out string
		status       int
		files        string // all of them afterwards, when they change
	}{
		{cmd: "echo a  'b  c' \"d $x\" || echo no; x=1; echo \"d $x\" $x", out: "", status: -1}, // x isn't set yet
		{cmd: "x=1; echo a  'b  c' \"d $x e\" $x", out: "a b  c d 1 e 1\n"},
		{cmd: "exit 3; echo no", status: 3},
		{cmd: "(exit 3); echo yes", out: "yes\n"},
		{cmd: "(exit 3) && echo no", status: 3},
		{cmd: "{ echo a; exit 4; }; echo no", out: "a\n", status: 4},
		{cmd: "r=0; (r=1); [ \"$r\" = 0 ] && echo kept", out: "kept\n"},
		{cmd: "[ -e /tmp/x ] || [ -L /tmp/x ] || echo neither", out: "neither\n"},
		{cmd: "if [ -f /etc/web/old ]; then echo 1; elif [ -d /tmp ]; then echo 2; else echo 3; fi", out: "1\n"},
		{cmd: "if [ -f /etc/web/new ]; then echo 1; elif [ -d /tmp ]; then echo 2; else echo 3; fi", out: "2\n"},
		{cmd: "if [ ! -d /tmp ]; then echo 1; elif [ ! -s /etc/web/old ]; then echo 2; else echo 3; fi", out: "3\n"},
		{cmd: "if [ -f /etc/web/new ]; then echo 1; fi", out: ""},
		{cmd: "for f in '/tmp' /etc/web/old /no; do [ -d \"$f\" ] && echo \"$f\"; exit 5; done", out: "/tmp\n", status: 5},
		{cmd: "for s in a b; do echo $s >/dev/null 2>&1; echo $s >&2; done\necho c", out: "a\nb\nc\n"},
		{cmd: "cat > /tmp/new", in: "data", files: "/etc/web/old=old\n /tmp/new=data"},
		{cmd: "umask 077 && set -C && cat /etc/web/old > /etc/web/old", status: 1, out: "fake: can't write /etc/web/old\n"},
		{cmd: "(set -C); cat /tmp > /etc/web/old || echo failed", out: "fake: cat /tmp failed\nfailed\n", files: "/etc/web/old="},
		{cmd: "echo x > /etc/web/missing/new", status: 1, out: "fake: can't write /etc/web/missing/new\n"},
		{cmd: "mkdir /tmp/a && mkdir /tmp/a 2>/dev/null || echo taken; echo 1 > /tmp/a/b; rmdir /tmp/a 2>/dev/null || echo full; rm -f /tmp/a/b /tmp/a/c && rmdir /tmp/a && [ ! -e /tmp/a ]", out: "taken\nfull\n"},
		{cmd: "rm /tmp/none", status: 1, out: "fake: rm /tmp/none failed\n"},
		{cmd: "cat /etc/web/old > /tmp/b; cmp -s /etc/web/old /tmp/b && echo same; echo x > /tmp/b; cmp -s /etc/web/old /tmp/b || echo other; rm -f /tmp/b", out: "same\nother\n"},
		{cmd: "/etc/init.d/web restart; /etc/init.d/web a b || echo failed", out: "web restart\nweb a b\nfailed\n"},
	} {
		s, _ := testShell()
		out, status, err := s.run(tc.cmd, []byte(tc.in))
		if tc.status < 0 {
			if !errors.Is(err, errUnsupported) {
				t.Errorf("%s: no error", tc.cmd)
			}
			continue
		}
		if err != nil || status != tc.status || string(out) != tc.out {
			t.Errorf("%s: %q, status %d, %v; want %q, status %d", tc.cmd, out, status, err, tc.out, tc.status)
		}
		if tc.files == "" {
			tc.files = "/etc/web/old=old\n"
		}
		if got := s.all(); got != tc.files {
			t.Errorf("%s: the files are %q, want %q", tc.cmd, got, tc.files)
		}
	}
}

// all lists the files and what they hold.
func (s *hostShell) all() string {
	var all []string
	for _, p := range slices.Sorted(maps.Keys(s.files.files)) {
		all = append(all, p+"="+string(s.files.files[p]))
	}
	return strings.Join(all, " ")
}

// What a mocked host doesn't have is an error, and nothing reaches the files
// and programs of the computer that runs the test.
func TestHostShellRefuses(t *testing.T) {
	const dir, mine = "/home/me", "/home/me/mine"
	for what, cmds := range map[string][]string{
		"a program": {"sh -c 'echo x'", "touch " + mine, "/bin/rm -f " + mine, "true", "'' a", "eval 'rm -f /tmp/x'", ". /tmp/x", "exec /bin/sh", "command rm -f /tmp/x", "env rm /tmp/x", "./web", "/etc/init.d/other restart"},
		"a path outside": {"cat " + mine, "rm -f " + mine, "rmdir " + dir, "mkdir " + dir + "/new", "echo x > " + mine, "echo x > /etc/passwd", "cat /etc/passwd", "cat /tmp/../etc/passwd",
			"cat /etc/web/../passwd", "rm -f /tmp//x", "cat old", "echo x > new", "[ -e " + mine + " ]", "cmp -s /tmp/x " + mine, "cat /etc/website", "echo x 2>/dev/null > /dev/tty", "rm -rf /tmp", "rm -f /", "cat ~/x", "f=" + mine + "; cat \"$f\"",
			"for f in /tmp/x " + mine + "; do rm -f \"$f\"; done"},
		"other syntax": {"echo `id`", "echo $(id)", "echo \"$(id)\"", "echo \"`id`\"", "echo ${HOME}", "echo $HOME", "echo $1", "echo x | cat", "echo x & echo y", "cat < /tmp/x", "echo x >> /tmp/x", "echo x >| /tmp/x", "echo x 1> /tmp/x",
			"echo *", "echo a\\ b", "echo \"a\\n\"", "while [ -d /tmp ]; do echo x; done", "until [ -e /x ]; do echo x; done", "f() { echo x; }; f", "case a in a) echo x;; esac", "echo 'x", "echo \"x", "if [ -d /tmp ]; then echo x", "(echo x", "echo x)", "{ echo x;", "fi", "", ";", "&& echo x", "echo x &&", "> /tmp/x",
			"for f in a; echo x; done", "for $f in a; do echo x; done", "echo x >", "x='a b'; echo $x", "set -e", "exit", "exit now", "[ -d /tmp", "[ -r /tmp ]", "[ a != b ]", "cat /tmp/x > /tmp/y > /tmp/z", "! [ -d /tmp ]"},
	} {
		for _, cmd := range cmds {
			s, started := testShell()
			out, _, err := s.run("/etc/init.d/web restart; "+cmd+"\n/etc/init.d/web restart", nil)
			if !errors.Is(err, errUnsupported) {
				t.Errorf("%s: %.60q runs: %q, %v", what, cmd, out, err)
			}
			if *started > 1 {
				t.Errorf("%s: %.60q is an error, and the command goes on after it", what, cmd)
			}
			if got := s.all(); got != "/etc/web/old=old\n" && cmd != "cat /tmp/x > /tmp/y > /tmp/z" {
				t.Errorf("%s: %.60q left %q", what, cmd, got)
			}
		}
	}
}

// Also where a path of the host is one of this computer's too, the command
// gets the host's.
func TestHostShellLeavesThisComputerAlone(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "mine")
	if err := os.WriteFile(mine, []byte("my data"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"cat " + mine, "[ -e " + mine + " ]", "echo x > " + mine, "mkdir " + dir + "/new", "rmdir " + dir} {
		s := &hostShell{files: newHostFiles([]string{filepath.Dir(dir)})}
		if out, status, err := s.run(cmd, nil); status == 0 || err != nil || strings.Contains(string(out), "my data") {
			t.Errorf("%s: %q, status %d, %v", cmd, out, status, err)
		}
	}
	s := &hostShell{files: newHostFiles([]string{dir})}
	if out, status, err := s.run("rm -f "+mine+" && echo x > "+mine+" && echo y > "+dir+"/new && cat "+mine, nil); status != 0 || err != nil || string(out) != "x\n" {
		t.Errorf("%q, status %d, %v", out, status, err)
	}
	if data, err := os.ReadFile(mine); err != nil || string(data) != "my data" {
		t.Errorf("a file of this computer changed: %q, %v", data, err)
	}
	if all, err := os.ReadDir(dir); err != nil || len(all) != 1 {
		t.Errorf("this computer's folder has %d files, want 1", len(all))
	}
}

// A command that wants more than its share ends with an error, soon and
// without having taken more than that.
func TestHostShellLimits(t *testing.T) {
	letters := strings.Repeat(" a", 40)
	nested := func(n int) string { return strings.Repeat("(", n) + "exit 0" + strings.Repeat(")", n) }
	loops := func(words, body string) string {
		return "for a in" + words + "; do for b in" + words + "; do for c in" + words + "; do " + body + "; done; done; done"
	}
	kilo := strings.Repeat("x", 1<<10)
	for name, tc := range map[string]struct {
		cmd string
		in  int
		ok  bool
	}{
		"a long command":              {"echo " + strings.Repeat("x", shellLine-5), 0, true},
		"a longer one":                {"echo " + strings.Repeat("x", shellLine), 0, false},
		"deep":                        {nested(shellDepth - 1), 0, true},
		"deeper":                      {nested(shellDepth), 0, false},
		"much deeper":                 {nested(shellLine / 4), 0, false},
		"a loop":                      {"for a in" + strings.Repeat(" a", shellSteps/2-1) + "; do umask 077; done", 0, true},
		"a longer loop":               {"for a in" + strings.Repeat(" a", shellSteps/2+1) + "; do umask 077; done", 0, false},
		"loops in loops":              {loops(letters, "umask 077"), 0, false},
		"much output":                 {loops(" a b c d e f g h i j", "echo "+strings.Repeat("x", 30<<10)), 0, false},
		"much output to nowhere else": {loops(" a b c d e f g h i j", "echo "+strings.Repeat("x", 30<<10)+" > /tmp/x"), 0, false},
		"a word that doubles":         {"x=" + kilo + "; for a in" + letters + "; do x=\"$x$x\"; done", 0, false},
		"many long words":             {"x=" + kilo + "; [" + strings.Repeat(" $x", 2<<10) + " ]", 0, false},
		"much input":                  {"cat > /tmp/x", shellBytes, true},
		"more input":                  {"cat > /tmp/x", shellBytes + 1, false},
		"input kept twice":            {"cat > /tmp/x; cat /tmp/x > /tmp/y", shellBytes/2 + 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := testShell()
			out, _, err := s.run(tc.cmd, make([]byte, tc.in))
			if (err == nil) != tc.ok || err != nil && !errors.Is(err, errUnsupported) {
				t.Errorf("%v", err)
			}
			kept := len(out)
			for _, data := range s.files.files {
				kept += len(data)
			}
			if kept > shellBytes+100 {
				t.Errorf("%d bytes are kept, and the limit is %d", kept, shellBytes)
			}
		})
	}
	h := newHostClient(t, "unifi")
	if out, err := h.run("cat > /tmp/x", strings.Repeat("x", shellBytes+1)); err == nil || h.e.Missed() == nil {
		t.Errorf("too much input over SSH: %q, %v", out, err)
	}
}

// The host passes such an error on as a failed command, and remembers it for
// the end of the test.
func TestHostMissesACommand(t *testing.T) {
	h := newHostClient(t, "unifi")
	h.must("mkdir /tmp/x", "")
	if err := h.e.Missed(); err != nil {
		t.Errorf("before: %v", err)
	}
	if out, err := h.run("systemctl restart unifi-core | cat", ""); err == nil || h.e.Missed() == nil || !strings.Contains(out, "not supported") {
		t.Errorf("a pipe: %q, %v, missed: %v", out, err, h.e.Missed())
	}
}
