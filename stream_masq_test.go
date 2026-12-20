package glamour

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// countedUp is an owner's upstream wrapper: it counts the bytes through
// it, without CloseWrite.
type countedUp struct {
	net.Conn
	read, written atomic.Int64
}

func (c *countedUp) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

func (c *countedUp) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.written.Add(int64(n))
	return n, err
}

// countedHalfUp is a countedUp that passes CloseWrite on.
type countedHalfUp struct{ *countedUp }

func (c countedHalfUp) CloseWrite() error { return c.Conn.(closeWriter).CloseWrite() }

// TestMasqueradeWrapUpstream runs a splice through each masquerade with a
// WrapUpstream hook, one wrapper with CloseWrite and one without: the hook
// sees the upstream the splice dialed, the splice relays through what it
// returns, the prober's half-close reaches the node, which can still
// answer, and closing the wrapped connection from outside ends the splice
// while the node stays silent. The transparent masquerade dials as the
// dial one does here: its own dialer needs Linux and CAP_NET_ADMIN.
func TestMasqueradeWrapUpstream(t *testing.T) {
	for _, mode := range []string{"dial", "transparent"} {
		for _, half := range []bool{false, true} {
			name := mode + "/plain"
			if half {
				name = mode + "/closewrite"
			}
			t.Run(name, func(t *testing.T) {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				nodes := make(chan net.Conn, 1)
				go func() {
					if c, err := l.Accept(); err == nil {
						nodes <- c
					}
				}()
				ups := make(chan *countedUp, 1)
				wrap := func(c net.Conn) net.Conn {
					w := &countedUp{Conn: c}
					ups <- w
					if half {
						return countedHalfUp{w}
					}
					return w
				}
				var m StreamMasquerade
				if mode == "dial" {
					m, err = NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{l.Addr().String()}, WrapUpstream: wrap})
					if err != nil {
						t.Fatal(err)
					}
				} else {
					m = &TransparentMasquerade{cfg: TransparentMasqueradeConfig{Upstream: l.Addr().String(), Mark: 7, WrapUpstream: wrap}, dial: net.Dial}
				}
				a, b := tcpPair(t)
				done := make(chan error, 1)
				go func() { done <- m.Splice(b, []byte("pre:")) }()
				var node net.Conn
				select {
				case node = <-nodes:
				case <-time.After(3 * time.Second):
					t.Fatal("no upstream dialed")
				}
				defer node.Close()
				var up *countedUp
				select {
				case up = <-ups:
				case <-time.After(3 * time.Second):
					t.Fatal("the hook never saw the upstream")
				}
				if up.Conn.LocalAddr().String() != node.RemoteAddr().String() {
					t.Fatalf("the hook saw %v, the node %v", up.Conn.LocalAddr(), node.RemoteAddr())
				}
				a.SetDeadline(time.Now().Add(3 * time.Second))
				node.SetDeadline(time.Now().Add(3 * time.Second))
				a.Write([]byte("hello"))
				a.CloseWrite()
				got, err := io.ReadAll(node) // to the prober's half-close
				if err != nil || string(got) != "pre:hello" {
					t.Fatalf("node got %q, %v", got, err)
				}
				// The node answers after the half-close, then goes silent.
				if _, err := node.Write([]byte("late")); err != nil {
					t.Fatalf("node's answer: %v", err)
				}
				back := make([]byte, 4)
				if _, err := io.ReadFull(a, back); err != nil || string(back) != "late" {
					t.Fatalf("prober got %q, %v", back, err)
				}
				if up.written.Load() != int64(len("pre:hello")) || up.read.Load() != int64(len("late")) {
					t.Fatalf("through the wrapper: %d written, %d read", up.written.Load(), up.read.Load())
				}
				select {
				case err := <-done:
					t.Fatalf("splice ended with the node silent: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
				up.Close() // the owner, shutting down
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("splice closed from outside: %v", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("closing the wrapped upstream didn't end the splice")
				}
				if _, err := a.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("prober left open: %v", err)
				}
			})
		}
	}
}

// TestMasqueradeWrapUpstreamNil checks a hook that returns nil fails the
// splice and closes both connections.
func TestMasqueradeWrapUpstreamNil(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var seen net.Conn
	m, err := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{l.Addr().String()}, WrapUpstream: func(c net.Conn) net.Conn { seen = c; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	a, b := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- m.Splice(b, nil) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("nil wrapper: no error")
		}
	case <-time.After(3 * time.Second):
		b.Close()
		t.Fatal("nil wrapper: the splice ran")
	}
	if seen == nil {
		t.Fatal("the hook never ran")
	}
	if _, err := seen.Write([]byte("x")); err == nil {
		t.Fatal("upstream left open")
	}
	a.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := a.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("prober: %v", err)
	}
}

// tcpCounted is a wrapper that embeds *net.TCPConn, so it inherits its
// ReadFrom and WriteTo, and counts bytes in Read and Write only.
type tcpCounted struct {
	*net.TCPConn
	read, written atomic.Int64
}

func (c *tcpCounted) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

func (c *tcpCounted) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	c.written.Add(int64(n))
	return n, err
}

// TestMasqueradeWrapUpstreamTCPEmbed checks a wrapper embedding
// *net.TCPConn sees every relayed byte both ways: the relay doesn't go
// around its Read and Write through the ReadFrom and WriteTo it inherits.
func TestMasqueradeWrapUpstreamTCPEmbed(t *testing.T) {
	const out, in = 1 << 20, 3 << 19
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	nodeGot := make(chan int64, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			nodeGot <- -1
			return
		}
		defer c.Close()
		n, _ := io.Copy(io.Discard, c)
		c.Write(make([]byte, in))
		nodeGot <- n
	}()
	ups := make(chan *tcpCounted, 1)
	m, err := NewDialMasquerade(DialMasqueradeConfig{Upstreams: []string{l.Addr().String()}, WrapUpstream: func(c net.Conn) net.Conn {
		w := &tcpCounted{TCPConn: c.(*net.TCPConn)}
		ups <- w
		return w
	}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- m.Splice(b, []byte("pre:")) }()
	a.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		a.Write(make([]byte, out))
		a.CloseWrite()
	}()
	back, err := io.Copy(io.Discard, a)
	if err != nil || back != in {
		t.Fatalf("prober got %d, %v", back, err)
	}
	if n := <-nodeGot; n != out+4 {
		t.Fatalf("node got %d", n)
	}
	if err := <-done; err != nil {
		t.Fatalf("splice: %v", err)
	}
	up := <-ups
	if w, r := up.written.Load(), up.read.Load(); w != out+4 || r != in {
		t.Fatalf("through the wrapper: %d written, %d read; want %d, %d", w, r, out+4, in)
	}
}
