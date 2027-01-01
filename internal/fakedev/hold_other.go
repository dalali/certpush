//go:build !linux

package fakedev

// holdPort reserves nothing here: a program that opens a port while a mocked
// web server restarts may get that one.
func holdPort() (addr string, release func(), err error) {
	return "127.0.0.1:0", func() {}, nil
}
