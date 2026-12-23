//go:build !linux

package main

import (
	"errors"
	"net"
)

func originalDst(conn net.Conn) (string, error) {
	return "", errors.New("SO_ORIGINAL_DST is only available on Linux")
}
