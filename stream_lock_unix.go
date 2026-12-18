//go:build unix

package glamour

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// lockStreamState takes an exclusive lock on path, failing at once if
// another holder has it. Closing the result releases it.
func lockStreamState(path string) (io.Closer, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("glamour: stream state lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errStreamStateInUse
		}
		return nil, fmt.Errorf("glamour: stream state lock: %w", err)
	}
	return f, nil
}
