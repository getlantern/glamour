package glamour

import (
	"errors"
	"syscall"
)

// wsaEMSGSIZE is what Windows returns when a UDP datagram is larger than
// the read buffer. Unix truncates silently instead.
const wsaEMSGSIZE = syscall.Errno(10040)

// isOversize reports whether a read failed only because the datagram was
// larger than the buffer: a datagram to drop, not a broken socket.
func isOversize(err error) bool { return errors.Is(err, wsaEMSGSIZE) }
