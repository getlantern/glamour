package glamour

import (
	"fmt"
	"net"
	"time"
)

// Shaper adapts a Program to warren's hy2.Shaper interface (Wrap and
// Overhead), so warren adopts glamour by setting Options.Shaper. The socket
// Wrap returns also implements hy2.DontFragmenter.
type Shaper struct {
	Program *Program
	// Role defaults to RolePeer: warren's punched sockets are symmetric.
	Role   Role
	Limits ServerLimits
	// Seed and Clock pin randomness and time in tests. Clock must be
	// monotonic (see Env.Clock): a clock that steps back pauses rate
	// limiters until it passes its previous high.
	Seed  *[32]byte
	Clock func() int64
}

// Wrap returns the shaped socket. hy2.Shaper.Wrap cannot fail, so a spec
// that cannot run with this key yields a dead socket whose every operation
// returns the error; it never sends unshaped datagrams.
func (s *Shaper) Wrap(pc net.PacketConn, key []byte) net.PacketConn {
	role := s.Role
	if role == RoleClient {
		role = RolePeer
	}
	c, err := s.Program.WrapPacketConn(pc, Env{Key: key, Role: role, Seed: s.Seed, Clock: s.Clock}, s.Limits)
	if err != nil {
		return &DeadPacketConn{PC: pc, Err: err}
	}
	return c
}

// Overhead is the bytes the shaper adds to each datagram.
func (s *Shaper) Overhead() int { return s.Program.MaxOverhead() }

// DeadPacketConn is what a socket becomes when its spec can't run: every
// read and write fails with Err, so the transport above reports the error
// instead of sending unshaped traffic (§5).
type DeadPacketConn struct {
	PC  net.PacketConn
	Err error
}

func (d *DeadPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, d.err() }
func (d *DeadPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, d.err() }
func (d *DeadPacketConn) Close() error                           { return d.PC.Close() }
func (d *DeadPacketConn) LocalAddr() net.Addr                    { return d.PC.LocalAddr() }
func (d *DeadPacketConn) SetDeadline(t time.Time) error          { return nil }
func (d *DeadPacketConn) SetReadDeadline(t time.Time) error      { return nil }
func (d *DeadPacketConn) SetWriteDeadline(t time.Time) error     { return nil }
func (d *DeadPacketConn) DontFragment() bool                     { return false }
func (d *DeadPacketConn) err() error                             { return fmt.Errorf("%w: %w", ErrDead, d.Err) }

// Dead is the state an outbound enters when its spec fails to compile:
// sing-box must still start, so the outbound is built, but its dials always
// fail with the compile error (§5, §8.1). lantern-box's hysteria2x outbound
// returns Dead.Err from DialContext and ListenPacket.
type Dead struct{ Err error }

func (d Dead) Error() string   { return fmt.Sprintf("%v: %v", ErrDead, d.Err) }
func (d Dead) Unwrap() []error { return []error{ErrDead, d.Err} }
