package fakedev

import (
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
)

// holdPort reserves a free port of 127.0.0.1 until release. net.Listen can
// open and close it meanwhile. While nothing listens, a client is refused, and
// no other program is given the port.
func holdPort() (addr string, release func(), err error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", nil, os.NewSyscallError("socket", err)
	}
	release = sync.OnceFunc(func() { _ = syscall.Close(fd) })
	// net.Listen sets this too, and the two share the port only if both do.
	err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	if err == nil {
		err = syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	}
	if err == nil {
		var at syscall.Sockaddr
		if at, err = syscall.Getsockname(fd); err == nil {
			if at, ok := at.(*syscall.SockaddrInet4); ok {
				return net.JoinHostPort("127.0.0.1", fmt.Sprint(at.Port)), release, nil
			}
			err = syscall.EAFNOSUPPORT
		}
	}
	release()
	return "", nil, os.NewSyscallError("bind", err)
}
