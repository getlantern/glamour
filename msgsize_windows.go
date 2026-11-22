package glamour

import (
	"errors"
	"syscall"
)

const (
	// wsaEMSGSIZE is what Windows returns when a UDP datagram is larger
	// than the read buffer. Unix truncates silently instead.
	wsaEMSGSIZE = syscall.Errno(10040)
)

// isOversize reports whether a read failed only because the datagram was
// larger than the buffer: a datagram to drop, not a broken socket. It is a
// variable so tests on other platforms can exercise these paths.
var isOversize = func(err error) bool { return errors.Is(err, wsaEMSGSIZE) }
