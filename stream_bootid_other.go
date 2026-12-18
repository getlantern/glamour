//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package glamour

import "errors"

// streamBootID has no source here, so every start counts as a reboot.
func streamBootID() (string, error) {
	return "", errors.New("glamour: no boot ID on this platform")
}
