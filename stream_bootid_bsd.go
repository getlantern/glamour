//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package glamour

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// streamBootID identifies the boot by the kernel's boot time.
func streamBootID() (string, error) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("boottime-%d.%06d", tv.Sec, tv.Usec), nil
}
