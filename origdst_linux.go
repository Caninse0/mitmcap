//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

// originalDst retrieves the original destination of a TCP connection that was
// redirected to us by nftables/iptables REDIRECT.
func originalDst(conn net.Conn) (string, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return "", errors.New("not a TCP connection")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", err
	}
	var result string
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		var sa [128]byte
		sl := uint32(len(sa))
		level := syscall.SOL_IP
		if la, ok := tc.LocalAddr().(*net.TCPAddr); ok && la.IP.To4() == nil {
			level = syscall.SOL_IPV6
		}
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(level),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&sa[0])),
			uintptr(unsafe.Pointer(&sl)),
			0,
		)
		if errno != 0 {
			opErr = errno
			return
		}
		if sl < 8 {
			opErr = errors.New("short sockaddr from SO_ORIGINAL_DST")
			return
		}
		family := binary.LittleEndian.Uint16(sa[0:2])
		port := binary.BigEndian.Uint16(sa[2:4])
		switch family {
		case syscall.AF_INET:
			if sl < 8 {
				opErr = errors.New("short IPv4 sockaddr")
				return
			}
			ip := net.IPv4(sa[4], sa[5], sa[6], sa[7])
			result = net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
		case syscall.AF_INET6:
			if sl < 28 {
				opErr = errors.New("short IPv6 sockaddr")
				return
			}
			ip := net.IP(append([]byte(nil), sa[8:24]...))
			result = net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
		default:
			opErr = fmt.Errorf("unexpected sockaddr family %d", family)
		}
	}); err != nil {
		return "", err
	}
	if opErr != nil {
		return "", opErr
	}
	if result == "" {
		return "", errors.New("empty original destination")
	}
	return result, nil
}
