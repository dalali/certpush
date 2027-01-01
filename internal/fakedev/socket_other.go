//go:build !linux

package fakedev

import "net"

// holdPort reserves nothing here: a program that opens a port while a mocked
// web server restarts may get that one.
func holdPort() (addr string, release func(), err error) {
	return "127.0.0.1:0", func() {}, nil
}

// unread can't tell here, so a request that a cancelled run sent last may
// reach a mocked device after Settle.
func unread(net.Conn) bool { return false }
