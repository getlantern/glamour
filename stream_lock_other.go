//go:build !unix && !windows

package glamour

import (
	"errors"
	"io"
)

// lockStreamState can't lock here, so a state directory can't be kept to
// one server, and a StreamServer runs with none.
func lockStreamState(string) (io.Closer, error) {
	return nil, errors.New("glamour: no file locking on this platform: run the stream server with no StateDir")
}
