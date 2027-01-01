package fakedev

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// No other program gets the port of a web server that restarts, clients are
// refused meanwhile, and the port is free once the fake is closed.
func TestRestartKeepsThePort(t *testing.T) {
	e, err := Start("jetkvm", Options{RestartTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	at, err := net.ResolveTCPAddr("tcp4", e.Addr())
	if err != nil {
		t.Fatal(err)
	}
	// take asks for the port the way a program that wants any free one does:
	// not if somebody has it already.
	take := func() error {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = syscall.Close(fd) }()
		return syscall.Bind(fd, &syscall.SockaddrInet4{Port: at.Port, Addr: [4]byte{127, 0, 0, 1}})
	}
	e.web.cycle(nil)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		c, err := net.Dial("tcp", e.Addr())
		if errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
		if err == nil {
			_ = c.Close()
		}
		if time.Now().After(end) {
			t.Fatalf("a client isn't refused during a restart: %v", err)
		}
	}
	if err := take(); !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("another program asks for the port during a restart: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := take(); err != nil {
		t.Errorf("the port isn't free after the end: %v", err)
	}
}
