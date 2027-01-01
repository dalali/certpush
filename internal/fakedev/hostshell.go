package fakedev

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"strings"
)

// hostFiles are a mocked host's files and folders. They exist only here, in
// memory: nothing a command does reaches this computer's own files.
type hostFiles struct {
	dirs  map[string]bool
	files map[string][]byte
}

func newHostFiles(dirs []string) *hostFiles {
	f := &hostFiles{dirs: map[string]bool{}, files: map[string][]byte{}}
	for _, d := range dirs {
		f.dirs[d] = true
	}
	return f
}

// holds says whether a command may use this path: a full and plain one in,
// or below, one of the host's folders.
func (f *hostFiles) holds(p string) bool {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return false
	}
	for d := range f.dirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

func (f *hostFiles) exists(p string) bool {
	_, file := f.files[p]
	return file || f.dirs[p]
}

// under lists what is in a folder, at any depth.
func (f *hostFiles) under(dir string) (paths []string) {
	for p := range f.files {
		if strings.HasPrefix(p, dir+"/") {
			paths = append(paths, p)
		}
	}
	for p := range f.dirs {
		if strings.HasPrefix(p, dir+"/") {
			paths = append(paths, p)
		}
	}
	return paths
}

func (f *hostFiles) removeAll(dir string) {
	for _, p := range append(f.under(dir), dir) {
		delete(f.files, p)
		delete(f.dirs, p)
	}
}

// errUnsupported says that a command uses something that a mocked host
// doesn't have. The command stops there.
var errUnsupported = errors.New("fake: not supported on a mocked host")

func unsupported(what string) error { return fmt.Errorf("%w: %s", errUnsupported, what) }

// hostShell is the small part of the POSIX shell that certpush's own commands
// need: lists, && and ||, if, for over a list of words, groups, subshells,
// quotes, $name, output to a file, and the commands in builtin.
// https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html
//
// No program is started and no file of this computer is opened. Everything
// else, such as a pipe, a pattern, a command substitution, a background job, a
// loop with a condition, a program it doesn't know or a path outside of the
// host's folders, is an error. One that the syntax shows stops a command
// before it starts.
type hostShell struct {
	files *hostFiles
	// programs are the host's own ones, by the name in the command.
	programs map[string]func(args []string, stdout io.Writer) int
}

// What one command may use at most. certpush's own need a small part of it.
const (
	shellLine  = 64 << 10 // bytes of the command
	shellDepth = 32       // commands within commands
	shellSteps = 1000     // single commands that run, and turns of a loop
	shellBytes = 1 << 20  // bytes of input, and bytes of all that it makes: words, files and output
)

// run runs a command line and returns what it printed and its exit status.
func (s *hostShell) run(line string, stdin []byte) (out []byte, status int, err error) {
	if len(line) > shellLine || len(stdin) > shellBytes {
		return nil, 0, unsupported("a command or its input beyond the limit")
	}
	tokens, err := shellTokens(line)
	if err != nil {
		return nil, 0, err
	}
	p := &shellParser{tokens: tokens}
	list, err := p.list()
	if err != nil {
		return nil, 0, err
	}
	if p.peek() != nil {
		return nil, 0, unsupported("the end of a command that never began")
	}
	var b bytes.Buffer
	all := &shellUse{}
	to := shellWriter{all, &b}
	status = list(&shellRun{s: s, all: all, vars: map[string]string{}, in: bytes.NewReader(stdin), out: to, err: to})
	return b.Bytes(), status, all.failed
}

// shellUse is what a command has used so far, with all the commands in it.
type shellUse struct {
	steps, bytes int
	failed       error // by something unsupported; ends everything
}

func (u *shellUse) fail(what string) {
	if u.failed == nil {
		u.failed = unsupported(what)
	}
}

// spend says whether there is room for these too.
func (u *shellUse) spend(steps, n int) bool {
	u.steps, u.bytes = u.steps+steps, u.bytes+n
	if u.steps > shellSteps || u.bytes > shellBytes {
		u.fail("a command beyond its limit")
	}
	return u.failed == nil
}

// shellWriter counts what goes to a file or to the output.
type shellWriter struct {
	all *shellUse
	to  io.Writer
}

func (w shellWriter) Write(b []byte) (int, error) {
	if !w.all.spend(0, len(b)) {
		return 0, w.all.failed
	}
	return w.to.Write(b)
}

// shellRun is the state of a running command.
type shellRun struct {
	s         *hostShell
	all       *shellUse
	vars      map[string]string
	noClobber bool
	in        io.Reader
	out, err  io.Writer
	exited    bool // by "exit"
}

func (x *shellRun) over() bool { return x.exited || x.all.failed != nil }

// shellNode is a part of a command that can run. It returns its exit status.
type shellNode func(x *shellRun) int

// shellPiece is a part of a word: text as it is, or the name of a variable.
type shellPiece struct {
	text     string
	variable bool
}

// shellToken is a word, or an operator.
type shellToken struct {
	op     string
	pieces []shellPiece
	bare   string // the word when no part of it is quoted or a variable
}

func shellTokens(line string) ([]shellToken, error) {
	const name = "_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var tokens []shellToken
	var word *shellToken
	plain := true
	add := func(text string, variable bool) {
		if word == nil {
			word, plain = &shellToken{}, true
		}
		word.pieces = append(word.pieces, shellPiece{text, variable})
	}
	end := func() {
		if word == nil {
			return
		}
		if plain {
			for _, p := range word.pieces {
				word.bare += p.text
			}
		}
		tokens, word = append(tokens, *word), nil
	}
	variable := func(rest string) (int, error) {
		n := len(rest) - len(strings.TrimLeft(rest, name))
		if n == 0 {
			return 0, unsupported("$ without a name")
		}
		add(rest[:n], true)
		plain = false
		return n + 1, nil
	}
	for i := 0; i < len(line); {
		rest := line[i:]
		operator := ""
		for _, op := range []string{"2>/dev/null", "2>&1", ">&2", "&&", "||", ">", ";", "(", ")"} {
			if strings.HasPrefix(rest, op) && (op[0] != '2' || word == nil) {
				operator = op
				break
			}
		}
		switch c := line[i]; {
		case operator != "" && operator[0] == '>' && word != nil && strings.ContainsAny(line[i-1:i], "0123456789"):
			return nil, unsupported("output with a number")
		case operator != "":
			end()
			tokens = append(tokens, shellToken{op: operator})
			i += len(operator)
		case c == ' ' || c == '\t':
			end()
			i++
		case c == '\n':
			end()
			tokens = append(tokens, shellToken{op: ";"})
			i++
		case c == '\'':
			n := strings.IndexByte(rest[1:], '\'')
			if n < 0 {
				return nil, unsupported("a quote without an end")
			}
			add(rest[1:n+1], false)
			plain = false
			i += n + 2
		case c == '"':
			add("", false)
			plain = false
			for i++; ; {
				n := strings.IndexAny(line[i:], "\"$`\\")
				if n < 0 {
					return nil, unsupported("a quote without an end")
				}
				add(line[i:i+n], false)
				i += n
				if line[i] == '"' {
					i++
					break
				}
				if line[i] != '$' {
					return nil, unsupported("a command or an escape in quotes")
				}
				n, err := variable(line[i+1:])
				if err != nil {
					return nil, err
				}
				i += n
			}
		case c == '$':
			n, err := variable(rest[1:])
			if err != nil {
				return nil, err
			}
			i += n
		case strings.IndexByte("&|<`\\*?#~%^\r\x00", c) >= 0:
			return nil, unsupported(fmt.Sprintf("%q outside of quotes", c))
		default:
			add(string(c), false)
			i++
		}
	}
	end()
	return tokens, nil
}

type shellParser struct {
	tokens []shellToken
	depth  int
}

func (p *shellParser) peek() *shellToken {
	if len(p.tokens) == 0 {
		return nil
	}
	return &p.tokens[0]
}

// take goes on when the next token is this operator or bare word.
func (p *shellParser) take(s string) bool {
	if t := p.peek(); t == nil || t.op != s && t.bare != s {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *shellParser) need(s string) error {
	if !p.take(s) {
		return unsupported("a command without its " + s)
	}
	return nil
}

// shellEnds are the words that end a list.
var shellEnds = map[string]bool{"then": true, "elif": true, "else": true, "fi": true, "do": true, "done": true, "}": true}

// list parses commands up to a word that ends them.
func (p *shellParser) list() (shellNode, error) {
	var all []shellNode
	for {
		t := p.peek()
		if t == nil || t.op == ")" || shellEnds[t.bare] {
			break
		}
		n, err := p.andOr()
		if err != nil {
			return nil, err
		}
		all = append(all, n)
		if !p.take(";") {
			break
		}
	}
	if len(all) == 0 {
		return nil, unsupported("nothing where a command has to be")
	}
	return func(x *shellRun) (status int) {
		for _, n := range all {
			if status = n(x); x.over() {
				break
			}
		}
		return status
	}, nil
}

func (p *shellParser) andOr() (shellNode, error) {
	left, err := p.command()
	for err == nil {
		and := p.take("&&")
		if !and && !p.take("||") {
			break
		}
		var right shellNode
		if right, err = p.command(); err != nil {
			break
		}
		first := left
		left = func(x *shellRun) int {
			status := first(x)
			if x.over() || (status == 0) != and {
				return status
			}
			return right(x)
		}
	}
	return left, err
}

func (p *shellParser) command() (shellNode, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > shellDepth {
		return nil, unsupported("a command in too many others")
	}
	switch {
	case p.take("if"):
		return p.cond()
	case p.take("for"):
		return p.loop()
	case p.take("{"):
		n, err := p.list()
		if err != nil {
			return nil, err
		}
		return n, p.need("}")
	case p.take("("):
		n, err := p.list()
		if err != nil {
			return nil, err
		}
		return func(x *shellRun) int {
			sub := *x
			sub.vars = maps.Clone(x.vars)
			return n(&sub)
		}, p.need(")")
	}
	return p.simple()
}

// cond parses what comes after "if" or "elif".
func (p *shellParser) cond() (shellNode, error) {
	test, err := p.list()
	if err != nil {
		return nil, err
	}
	if err := p.need("then"); err != nil {
		return nil, err
	}
	then, err := p.list()
	if err != nil {
		return nil, err
	}
	otherwise := shellNode(func(*shellRun) int { return 0 })
	switch {
	case p.take("elif"):
		if otherwise, err = p.cond(); err != nil { // it takes the "fi"
			return nil, err
		}
	case p.take("else"):
		if otherwise, err = p.list(); err != nil {
			return nil, err
		}
		fallthrough
	default:
		if err := p.need("fi"); err != nil {
			return nil, err
		}
	}
	return func(x *shellRun) int {
		status := test(x)
		switch {
		case x.over():
			return status
		case status == 0:
			return then(x)
		}
		return otherwise(x)
	}, nil
}

// loop parses what comes after "for".
func (p *shellParser) loop() (shellNode, error) {
	t := p.peek()
	if t == nil || t.bare == "" {
		return nil, unsupported("a loop without a name")
	}
	name := t.bare
	p.tokens = p.tokens[1:]
	if err := p.need("in"); err != nil {
		return nil, err
	}
	var words []shellToken
	for t := p.peek(); t != nil && t.op == ""; t = p.peek() {
		words = append(words, *t)
		p.tokens = p.tokens[1:]
	}
	if err := errors.Join(p.need(";"), p.need("do")); err != nil {
		return nil, err
	}
	body, err := p.list()
	if err != nil {
		return nil, err
	}
	return func(x *shellRun) (status int) {
		for _, w := range words {
			x.vars[name] = x.expand(w)
			if !x.all.spend(1, 0) {
				break
			}
			if status = body(x); x.over() {
				break
			}
		}
		return status
	}, p.need("done")
}

// simple parses a command with its arguments and where its output goes.
func (p *shellParser) simple() (shellNode, error) {
	var words []shellToken
	type redirect struct {
		op string
		to shellToken
	}
	var redirects []redirect
	for t := p.peek(); t != nil; t = p.peek() {
		switch t.op {
		case "":
			words = append(words, *t)
		case "2>/dev/null", "2>&1", ">&2":
			redirects = append(redirects, redirect{op: t.op})
		case ">":
			p.tokens = p.tokens[1:]
			to := p.peek()
			if to == nil || to.op != "" {
				return nil, unsupported("> without a file")
			}
			redirects = append(redirects, redirect{t.op, *to})
		default:
			t = nil
		}
		if t == nil {
			break
		}
		p.tokens = p.tokens[1:]
	}
	if len(words) == 0 {
		return nil, unsupported("nothing where a command has to be")
	}
	return func(x *shellRun) int {
		if !x.all.spend(1, 0) {
			return 1
		}
		var args []string
		for _, w := range words {
			args = append(args, x.expand(w))
		}
		y := *x
		var file *bytes.Buffer
		to := ""
		for _, r := range redirects {
			switch r.op {
			case "2>/dev/null":
				y.err = io.Discard
			case "2>&1":
				y.err = y.out
			case ">&2":
				y.out = y.err
			case ">":
				name := x.expand(r.to)
				if name == "/dev/null" {
					y.out = io.Discard
					continue
				}
				if file != nil || !x.usable(name) {
					x.all.fail("output to another place than one file of the host")
					return 1
				}
				if _, have := x.s.files.files[name]; have && x.noClobber || x.s.files.dirs[name] || !x.s.files.dirs[path.Dir(name)] {
					fmt.Fprintf(x.err, "fake: can't write %s\n", name)
					return 1
				}
				x.s.files.files[name] = nil // emptied before the command starts
				file, to = &bytes.Buffer{}, name
				y.out = shellWriter{x.all, file}
			}
		}
		if x.over() {
			return 1
		}
		status := y.builtin(args)
		if file != nil {
			x.s.files.files[to] = file.Bytes()
		}
		x.noClobber, x.exited = y.noClobber, y.exited
		return status
	}, nil
}

func (x *shellRun) usable(p string) bool { return x.s.files.holds(p) }

// expand puts the variables in a word. A value is never split into words, so
// one that a shell would split is an error.
func (x *shellRun) expand(w shellToken) string {
	var b strings.Builder
	for _, p := range w.pieces {
		if !p.variable {
			b.WriteString(p.text)
			continue
		}
		v, ok := x.vars[p.text]
		if !ok || strings.ContainsAny(v, " \t\n*?[") {
			x.all.fail("a variable that isn't set, or one with spaces or patterns")
		}
		if !x.all.spend(0, len(v)) {
			break
		}
		b.WriteString(v)
	}
	return b.String()
}

// builtin runs one command.
func (x *shellRun) builtin(args []string) int {
	name, args := args[0], args[1:]
	if run := x.s.programs[name]; run != nil {
		return run(args, x.out)
	}
	files := x.s.files
	// paths are the arguments after the option, all of them on the host.
	paths := func(option string) []string {
		if option != "" && len(args) > 0 && args[0] == option {
			args = args[1:]
		}
		for _, a := range args {
			if !x.usable(a) {
				x.all.fail(name + " with an option it doesn't know, or a path outside of the host's folders")
				return nil
			}
		}
		if len(args) == 0 {
			x.all.fail(name + " without a path")
		}
		return args
	}
	// each runs do for every path, and fails when one of them fails.
	each := func(option string, do func(p string) bool) (status int) {
		for _, p := range paths(option) {
			if !do(p) {
				fmt.Fprintf(x.err, "fake: %s %s failed\n", name, p)
				status = 1
			}
		}
		return status
	}
	switch name {
	case "exit":
		n := 0
		if len(args) != 1 {
			x.all.fail("exit without a status")
		} else if _, err := fmt.Sscanf(args[0], "%d", &n); err != nil {
			x.all.fail("exit without a status")
		}
		x.exited = true
		return n
	case "echo":
		fmt.Fprintln(x.out, strings.Join(args, " "))
		return 0
	case "umask": // nobody else is on a mocked host
		return 0
	case "set":
		if len(args) != 1 || args[0] != "-C" {
			x.all.fail("set with another option than -C")
		}
		x.noClobber = true
		return 0
	case "[":
		return x.test(args)
	case "cat":
		if len(args) == 0 {
			if _, err := io.Copy(x.out, x.in); err != nil {
				return 1
			}
			return 0
		}
		return each("", func(p string) bool {
			data, ok := files.files[p]
			_, err := x.out.Write(data)
			return ok && err == nil
		})
	case "cmp":
		p := paths("-s")
		if len(p) != 2 {
			x.all.fail("cmp without two files")
			return 2
		}
		a, okA := files.files[p[0]]
		b, okB := files.files[p[1]]
		if !okA || !okB || !bytes.Equal(a, b) {
			return 1
		}
		return 0
	case "mkdir":
		return each("", func(p string) bool {
			if files.exists(p) || !files.dirs[path.Dir(p)] {
				return false
			}
			files.dirs[p] = true
			return true
		})
	case "rmdir":
		return each("", func(p string) bool {
			if !files.dirs[p] || len(files.under(p)) > 0 {
				return false
			}
			delete(files.dirs, p)
			return true
		})
	case "rm":
		force := len(args) > 0 && args[0] == "-f"
		return each("-f", func(p string) bool {
			_, ok := files.files[p]
			delete(files.files, p)
			return ok || force && !files.dirs[p]
		})
	}
	if v, value, ok := strings.Cut(name, "="); ok && len(args) == 0 && v != "" {
		x.vars[v] = value
		return 0
	}
	x.all.fail("a program that isn't there")
	return 127
}

// test is the command "[".
func (x *shellRun) test(args []string) int {
	if len(args) == 0 || args[len(args)-1] != "]" {
		x.all.fail("[ without its ]")
		return 2
	}
	args = args[:len(args)-1]
	not := len(args) > 0 && args[0] == "!"
	if not {
		args = args[1:]
	}
	ok := false
	switch {
	case len(args) == 3 && args[1] == "=":
		ok = args[0] == args[2]
	case len(args) == 2 && x.usable(args[1]):
		data, file := x.s.files.files[args[1]]
		dir := x.s.files.dirs[args[1]]
		switch args[0] {
		case "-e", "-w":
			ok = file || dir
		case "-f":
			ok = file
		case "-d":
			ok = dir
		case "-s":
			ok = len(data) > 0
		case "-L": // there are no links
		default:
			x.all.fail("[ with a test it doesn't know")
		}
	default:
		x.all.fail("[ with a test it doesn't know, or a path outside of the host's folders")
	}
	if ok == not {
		return 1
	}
	return 0
}
