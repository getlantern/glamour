//go:build !linux

package glamour

import (
	"errors"
	"syscall"
)

const transparentSupported = false

func transparentControl(int) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errors.New("glamour: a transparent splice needs Linux")
	}
}
