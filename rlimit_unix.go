//go:build unix

package glamour

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// checkFileLimit verifies the process may open a socket per forwarded flow,
// with headroom for everything else.
func checkFileLimit(flows int) error {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &r); err != nil {
		return nil
	}
	if need := uint64(flows) + 256; uint64(r.Cur) < need {
		return fmt.Errorf("glamour: RLIMIT_NOFILE is %d; masquerade with %d flows needs at least %d", r.Cur, flows, need)
	}
	return nil
}
