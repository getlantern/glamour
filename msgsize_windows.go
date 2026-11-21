package glamour

import (
	"errors"
	"syscall"
)

const (
	// wsaEMSGSIZE is what Windows returns when a UDP datagram is larger
	// than the read buffer. Unix truncates silently instead.
	wsaEMSGSIZE = syscall.Errno(10040)
	// wsaECONNRESET and wsaENETRESET report an ICMP error for an earlier
	// send on an unconnected UDP socket.
	wsaECONNRESET = syscall.Errno(10054)
	wsaENETRESET  = syscall.Errno(10052)
)

// isOversize reports whether a read failed only because the datagram was
// larger than the buffer: a datagram to drop, not a broken socket. It is a
// variable so tests on other platforms can exercise these paths.
var isOversize = func(err error) bool { return errors.Is(err, wsaEMSGSIZE) }

// isConnReset reports a read error that only echoes an ICMP error for an
// earlier send, which says nothing about the socket itself.
var isConnReset = func(err error) bool {
	return errors.Is(err, wsaECONNRESET) || errors.Is(err, wsaENETRESET)
}
