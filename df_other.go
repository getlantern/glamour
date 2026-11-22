//go:build !darwin && !linux

package glamour

import "net"

func setDontFragment(*net.UDPConn) bool { return false }
