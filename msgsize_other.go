//go:build !windows

package glamour

// isOversize reports whether a read failed only because the datagram was
// larger than the buffer. Unix truncates such datagrams without an error,
// and callers catch them by length instead.
func isOversize(error) bool { return false }
