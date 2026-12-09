package glamour

import (
	"bytes"
	"errors"
	"net/netip"
	"time"
)

// Role says which side of a flow an engine is on.
type Role uint8

const (
	// RoleClient initiates, sends preludes, and never answers handshakes.
	RoleClient Role = iota
	// RoleServer answers handshakes and never sends preludes.
	RoleServer
	// RolePeer is a P2P end: it initiates toward peers it writes to first
	// and answers peers that open toward it (§11).
	RolePeer
)

// Env is what an engine needs at run time.
type Env struct {
	Key []byte
	// Seed pins the randomness; nil means crypto/rand. Tests pin it.
	Seed *[32]byte
	// Clock returns monotonic nanoseconds; nil means the system clock.
	// Tests pin it.
	Clock func() int64
	// WallStart is Unix nanoseconds at Clock's zero, for unix-epoch
	// timestamps. Zero means time.Now when Clock is nil, and Clock's own
	// value otherwise.
	WallStart int64
	Role      Role
}

func (e *Env) clock() (func() int64, clock) {
	if e.Clock != nil {
		now := e.Clock()
		return e.Clock, clock{start: now, wallStart: e.WallStart + now}
	}
	base := time.Now()
	f := func() int64 { return int64(time.Since(base)) }
	return f, clock{start: 0, wallStart: base.UnixNano()}
}

type clock struct{ start, wallStart int64 }

func (c *clock) stamp(f *field, now int64) uint64 {
	t := now - c.start
	if f.unix {
		t += c.wallStart
	}
	return uint64(t/f.unitNS) & f.mask()
}

// Datagram is one wire datagram in a Batch. Delay is how long to wait before
// sending it.
type Datagram struct {
	B     []byte
	Delay time.Duration
}

// Batch collects the datagrams one Encode produces. Its buffers are reused
// across Resets, so steady-state encoding does not allocate. An entry may
// alias the packet passed to Encode.
type Batch struct {
	d       []Datagram
	bufs    [][]byte
	next    int // the next buffer buf hands out; pushed and claimed ones are behind it
	pending time.Duration
}

func (b *Batch) Reset()                { b.d, b.pending, b.next = b.d[:0], 0, 0 }
func (b *Batch) Len() int              { return len(b.d) }
func (b *Batch) At(i int) Datagram     { return b.d[i] }
func (b *Batch) Datagrams() []Datagram { return b.d }

// buf returns a free buffer. It stays free, and buf returns it again, until
// a datagram is pushed or claim is called.
func (b *Batch) buf() []byte {
	for len(b.bufs) <= b.next {
		b.bufs = append(b.bufs, make([]byte, capWire))
	}
	return b.bufs[b.next][:capWire]
}

// claim returns a buffer that later datagrams won't take: one for a
// rewritten unit, which rules send after datagrams they build in buf.
func (b *Batch) claim() []byte {
	p := b.buf()
	b.next++
	return p
}

func (b *Batch) push(p []byte) {
	b.d = append(b.d, Datagram{B: p, Delay: b.pending})
	b.pending = 0
	b.next++
}

var (
	errTooBig   = errors.New("glamour: datagram too large for the wire cap")
	errTooShort = errors.New("glamour: datagram too short to fragment")
)

// peerState is everything the engine keeps per peer: fixed-size, at most
// 128 bytes, so a full server table of 4096 peers costs about half a MiB.
type peerState struct {
	ctr            [maxCounterSlots]uint64
	recv           [maxRecvSlots]uint64
	sendID, recvID uint64
	seed           uint64
	lastSeen       int64
	lastSend       int64
	maxInner       uint16
	flags          uint8
}

const (
	pInitiated = 1 << iota
	pEstablished
	pResponder
	pHandshook // initiator messages sent (specs without conn IDs)
)

func (p *Program) initPeer(ps *peerState, r *prng) {
	*ps = peerState{seed: r.Uint64()}
	for _, l := range p.layers {
		for i := range l.fields {
			f := &l.fields[i]
			if f.kind != fCounter {
				continue
			}
			switch f.ctrStart {
			case 1:
				ps.ctr[f.ctrSlot] = r.Uint64() & f.mask()
			case 2:
				ps.ctr[f.ctrSlot] = f.ctrStartVal
			}
		}
	}
}

// codec holds what encoding and decoding share: the program, keys and clock.
type codec struct {
	p     *Program
	k     *keys
	clk   clock
	df    bool
	mimic bool
}

func putField(d []byte, f *field, v uint64) {
	v &= f.mask()
	if f.aligned() {
		n, o := f.bits/8, f.bitOff/8
		for i := 0; i < n; i++ {
			if f.le {
				d[o+i] = byte(v >> (8 * i))
			} else {
				d[o+n-1-i] = byte(v >> (8 * i))
			}
		}
		return
	}
	for i := 0; i < f.bits; i++ {
		pos := f.bitOff + i
		bit := byte(v>>(f.bits-1-i)) & 1
		m := byte(0x80) >> (pos % 8)
		if bit == 1 {
			d[pos/8] |= m
		} else {
			d[pos/8] &^= m
		}
	}
}

func getField(d []byte, f *field) uint64 {
	var v uint64
	if f.aligned() {
		n, o := f.bits/8, f.bitOff/8
		for i := 0; i < n; i++ {
			if f.le {
				v |= uint64(d[o+i]) << (8 * i)
			} else {
				v = v<<8 | uint64(d[o+i])
			}
		}
		return v
	}
	for i := 0; i < f.bits; i++ {
		pos := f.bitOff + i
		v = v<<1 | uint64(d[pos/8]>>(7-pos%8)&1)
	}
	return v
}

func tagValue(d []byte, f *field, k *keys) uint64 {
	o, n := f.byteOff(), f.bits/8
	return siphash24(k.tagK0, k.tagK1, d[:o], d[o+n:]) >> (64 - 8*n)
}

func writeTag(d []byte, f *field, k *keys) { putField(d, f, tagValue(d, f, k)) }

func checkTag(d []byte, f *field, k *keys) bool {
	return getField(d, f) == tagValue(d, f, k)
}

func (c *codec) applyCipher(d []byte, hdrLen int, sc *scratch) {
	ci := c.p.cipher
	body := d[hdrLen:]
	if ci == nil || len(body) == 0 {
		return
	}
	switch ci.kind {
	case cipherAESCTR:
		var iv [16]byte
		o := 0
		for _, r := range ci.ivRanges {
			o += copy(iv[o:], d[r[0]:r[1]])
		}
		if ci.ivPadKey {
			copy(iv[o:16-ci.blockCounter], c.k.ivPad[o:])
		}
		xorCTR(c.k, &iv, body, sc)
	case cipherBlake2bXor:
		xorBlake2b(c.k.master, d[ci.saltOff:ci.saltOff+ci.saltLen], body)
	case cipherChaCha20:
		var nonce [12]byte
		o := 0
		for _, r := range ci.nonceRanges {
			o += copy(nonce[o:], d[r[0]:r[1]])
		}
		if ci.ivPadKey {
			copy(nonce[o:], c.k.ivPad[o:])
		}
		xorChaCha20(c.k.chachaKey, &nonce, body)
	}
}

// padCap is the largest wire datagram padding may produce for a peer (§6):
// never beyond the largest inner datagram seen plus the overhead, which
// tracks QUIC's path MTU estimate, and never beyond the IPv6 minimum unless
// Don't Fragment makes MTU discovery trustworthy.
func (c *codec) padCap(ps *peerState) int {
	m := min(c.p.lim.wire, int(ps.maxInner)+c.p.overhead)
	if !c.df {
		m = min(m, capPaddedNoDF)
	}
	return m
}

type chainArgs struct {
	msg       int
	control   bool
	fragIdx   int
	fragCount int
}

// encodeChain writes payload framed by layers (inner → outer) into buf and
// returns the wire length, advancing on_send counters.
func (c *codec) encodeChain(buf, payload []byte, layers []*layer, a chainArgs, ps *peerState, r *prng, now int64, sc *scratch) int {
	var pads, regions, hdr [capStages]int
	// Each header's length: the outermost one's prefix and the tail this
	// datagram draws, fixed for the rest.
	last := len(layers) - 1
	var sel [capFields]uint8
	outside := 0
	for i, l := range layers {
		hdr[i] = l.hdrLen
		if i == last && len(l.tail) > 0 {
			hdr[i] += l.drawTail(r, &sel)
		}
		outside += hdr[i]
	}
	cur := len(payload)
	for i, l := range layers {
		outside -= hdr[i]
		before := cur + hdr[i]
		if l.pad != nil && !a.control {
			wireNoPad := before + outside
			lim := c.padCap(ps)
			if t, ok := l.pad.size.sampleAtLeast(r, ps.seed, int64(wireNoPad)); ok && wireNoPad < lim {
				pads[i] = int(min(t, int64(lim))) - wireNoPad
			}
		}
		cur = before + pads[i]
		regions[i] = cur
	}
	total := cur
	// Lay out headers and leading pads from the outside in.
	var hdrAt, padAt [capStages]int
	pos := 0
	for i := len(layers) - 1; i >= 0; i-- {
		hdrAt[i] = pos
		pos += hdr[i]
		if !layers[i].padAtEnd() {
			padAt[i] = pos
			pos += pads[i]
		}
	}
	copy(buf[pos:], payload)
	pos += len(payload)
	for i, l := range layers {
		if l.padAtEnd() {
			padAt[i] = pos
			pos += pads[i]
		}
		if pads[i] > 0 {
			if l.pad.zeroFill {
				clear(buf[padAt[i] : padAt[i]+pads[i]])
			} else {
				r.fill(buf[padAt[i] : padAt[i]+pads[i]])
			}
		}
	}
	d := buf[:total]
	if w := layers[last]; len(w.tail) > 0 || w.level >= levelFormatTail {
		// The outermost header's random runs and tail start random, and its
		// choices, hex and consts are written over them.
		r.fill(d[:hdr[last]])
		w.putTail(d, w.hdrLen, &sel)
	}
	for i, l := range layers {
		h := d[hdrAt[i]:]
		for j := range l.fields {
			f := &l.fields[j]
			var v uint64
			switch f.kind {
			case fHex:
				copy(h[f.byteOff():], f.hex)
				continue
			case fConst:
				v = f.value
				if f.cmask != 0 {
					v = getField(h, f)&^f.cmask | f.value
				}
			case fMessage:
				v = c.p.msgs[a.msg].value
			case fRandom:
				if f.bits > 64 {
					continue // filled above
				}
				v = r.Uint64()
			case fCounter:
				v = ps.ctr[f.ctrSlot]
			case fTimestamp:
				v = c.clk.stamp(f, now)
			case fEcho:
				v = ps.recv[l.fields[f.of].recvSlot]
			case fEchoDelta:
				v = ps.recv[f.recvSlot]
			case fConnID:
				v = ps.sendID
				if c.p.msgs[a.msg].carryRecv {
					v = ps.recvID
				}
			case fLength:
				switch f.lenOf {
				case lenPayload:
					v = uint64(regions[i] - hdr[i])
				case lenPadding:
					v = uint64(pads[i])
				case lenDatagram:
					// This stage's header and everything inside it, which is
					// what the decoder sees once outer stages are removed.
					v = uint64(regions[i])
				case lenRest:
					v = uint64(regions[i] - f.restFrom())
				}
				v = f.encodeLen(uint64(int64(v) + f.adjust))
			case fFragIndex:
				v = uint64(a.fragIdx)
			case fFragCount:
				v = uint64(a.fragCount)
			case fTag:
				continue
			}
			putField(h, f, v)
		}
	}
	w := layers[last]
	c.applyCipher(d, hdr[last], sc)
	if w.tagField >= 0 {
		writeTag(d, &w.fields[w.tagField], c.k)
	}
	for _, l := range layers {
		for j := range l.fields {
			if f := &l.fields[j]; f.kind == fCounter && !f.perMessage {
				ps.ctr[f.ctrSlot] = (ps.ctr[f.ctrSlot] + f.step) & f.mask()
			}
		}
	}
	return total
}

func (l *layer) padAtEnd() bool { return l.pad != nil && l.pad.atEnd }

// encodeControl appends a header-only control message.
func (c *codec) encodeControl(buf []byte, msg int, ps *peerState, r *prng, now int64, sc *scratch) int {
	return c.encodeChain(buf, nil, c.p.layers[len(c.p.layers)-1:], chainArgs{msg: msg, control: true}, ps, r, now, sc)
}

// encodeData appends the wire datagrams for one QUIC datagram: any
// handshake messages the initiator owes, then the framed datagram or its
// fragments.
// It reports whether this call opened the connection, so a caller that
// fails to send the batch knows to restore the peer's state.
func (c *codec) encodeData(out *Batch, pkt []byte, ps *peerState, r *prng, now int64, sc *scratch) (opened bool, err error) {
	p := c.p
	if len(p.layers) == 0 {
		out.push(pkt)
		return false, nil
	}
	if len(pkt)+p.overhead > p.lim.wire {
		return false, errTooBig
	}
	if len(pkt) > int(ps.maxInner) {
		ps.maxInner = uint16(len(pkt))
	}
	if ps.flags&(pInitiated|pEstablished) == 0 {
		ps.flags |= pInitiated
		opened = true
		if p.connID != nil {
			cf := &p.wire().fields[p.wire().connF]
			ps.recvID = r.Uint64() & cf.mask()
			ps.sendID = ps.recvID
			if p.connID.plusOne {
				ps.sendID = (ps.recvID + 1) & cf.mask()
			}
		}
		for _, m := range p.hsInit {
			b := out.buf()
			out.push(b[:c.encodeControl(b, m, ps, r, now, sc)])
		}
	}
	msg := max(p.dataMsg, 0)
	layers := p.layers
	if f := p.frag; f != nil {
		layers = layers[1:]
		if len(pkt) > f.selByte && pkt[f.selByte]&f.selMask == f.selEq {
			if err := c.encodeFragments(out, pkt, msg, ps, r, now, sc); err != nil {
				return opened, err
			}
			c.advancePerMessage(ps)
			return opened, nil
		}
	}
	b := out.buf()
	out.push(b[:c.encodeChain(b, pkt, layers, chainArgs{msg: msg}, ps, r, now, sc)])
	c.advancePerMessage(ps)
	return opened, nil
}

// unopen undoes an opening whose batch was never sent, keeping anything
// the peer has told us since: used when a decode may have run in between.
func unopen(ps *peerState) {
	if ps.flags&pEstablished == 0 {
		ps.flags &^= pInitiated
	}
}

func (c *codec) encodeFragments(out *Batch, pkt []byte, msg int, ps *peerState, r *prng, now int64, sc *scratch) error {
	f := c.p.frag
	n := int(f.count.sample(r, ps.seed))
	if len(pkt) < n {
		n = len(pkt)
	}
	if n < 2 {
		return errTooShort
	}
	size := len(pkt) / n
	for i := 0; i < n; i++ {
		start, end := i*size, (i+1)*size
		if i == n-1 {
			end = len(pkt)
		}
		b := out.buf()
		out.push(b[:c.encodeChain(b, pkt[start:end], c.p.layers, chainArgs{msg: msg, fragIdx: i, fragCount: n}, ps, r, now, sc)])
	}
	return nil
}

func (c *codec) advancePerMessage(ps *peerState) {
	for _, l := range c.p.layers {
		for j := range l.fields {
			if f := &l.fields[j]; f.kind == fCounter && f.perMessage {
				ps.ctr[f.ctrSlot] = (ps.ctr[f.ctrSlot] + f.step) & f.mask()
			}
		}
	}
}

// Drop reasons, for the server counters.
const (
	dropNone = iota
	dropMalformed
	dropTag
)

// decoded is the stateless result of parsing a datagram: everything the
// engine knows before it touches any per-peer state.
type decoded struct {
	msg      int
	control  bool
	wireVals [capFields]uint64
	payload  []byte
	frag     bool
	msgID    uint64
	fragIdx  int
	fragCnt  int
}

// parse validates and unframes d in place without touching state: const
// fields, lengths, message dispatch and the tag are all checked here, so a
// datagram from an unknown sender allocates nothing unless it passes.
func (c *codec) parse(d []byte, out *decoded, sc *scratch) uint8 {
	p := c.p
	out.msg, out.control, out.frag = max(p.dataMsg, 0), false, false
	if len(p.layers) == 0 {
		out.payload = d
		return dropNone
	}
	w := p.wire()
	if len(d) < w.hdrLen {
		return dropMalformed
	}
	for i := range w.fields {
		f := &w.fields[i]
		switch {
		case f.kind == fHex:
			if !bytes.Equal(d[f.byteOff():f.byteOff()+len(f.hex)], f.hex) {
				return dropMalformed
			}
			continue
		case f.kind == fRandom && f.bits > 64:
			continue
		}
		v := getField(d, f)
		out.wireVals[i] = v
		switch f.kind {
		case fConst:
			if v&f.fixedMask() != f.value {
				return dropMalformed
			}
		case fMessage:
			found := false
			for mi := range p.msgs {
				if p.msgs[mi].value == v {
					out.msg, out.control, found = mi, !p.msgs[mi].payload, true
					break
				}
			}
			if !found {
				return dropMalformed
			}
		}
	}
	if w.tagField >= 0 && !checkTag(d, &w.fields[w.tagField], c.k) {
		return dropTag
	}
	// The tail, after the tag, so without the key a datagram never reaches
	// it; one cursor, as its choices are prefix-free.
	hl := w.hdrLen
	if len(w.tail) > 0 {
		end, ok := w.tailEnd(d, w.hdrLen)
		if !ok {
			return dropMalformed
		}
		hl = end
	}
	body, ok := checkLayer(d, w, out.wireVals[:len(w.fields)], out.control, hl)
	if !ok {
		return dropMalformed
	}
	if out.control {
		out.payload = nil
		return dropNone
	}
	c.applyCipher(d, hl, sc)
	inner := len(p.layers) - 2
	stop := 0
	if p.frag != nil {
		stop = 1
	}
	var vals [capFields]uint64
	for i := inner; i >= stop; i-- {
		l := p.layers[i]
		if len(body) < l.hdrLen {
			return dropMalformed
		}
		for j := range l.fields {
			f := &l.fields[j]
			vals[j] = getField(body, f)
			if f.kind == fConst && vals[j] != f.value {
				return dropMalformed
			}
		}
		if body, ok = checkLayer(body, l, vals[:len(l.fields)], false, l.hdrLen); !ok {
			return dropMalformed
		}
	}
	if f := p.frag; f != nil && len(body) > f.selByte && body[f.selByte]&f.selMask == f.selEq {
		l := p.layers[0]
		if len(body) < l.hdrLen {
			return dropMalformed
		}
		for j := range l.fields {
			fl := &l.fields[j]
			vals[j] = getField(body, fl)
			if fl.kind == fConst && vals[j] != fl.value {
				return dropMalformed
			}
		}
		if body, ok = checkLayer(body, l, vals[:len(l.fields)], false, l.hdrLen); !ok {
			return dropMalformed
		}
		out.frag = true
		out.msgID = vals[f.msgIDField]
		out.fragIdx, out.fragCnt = int(vals[f.idxField]), int(vals[f.countField])
		if out.fragCnt < 2 || int64(out.fragCnt) > f.count.hi || out.fragIdx >= out.fragCnt {
			return dropMalformed
		}
	}
	out.payload = body
	return dropNone
}

// checkLayer verifies a layer's length fields against the datagram d that
// starts with its header, and returns the bytes inside it with any padding
// removed.
// checkLayer checks a layer's length fields and returns its body, after
// its header of hl bytes (the outermost one's prefix and tail).
func checkLayer(d []byte, l *layer, vals []uint64, control bool, hl int) ([]byte, bool) {
	body := d[hl:]
	pad := 0
	for j := range l.fields {
		f := &l.fields[j]
		if f.kind != fLength {
			continue
		}
		var want int64
		switch f.lenOf {
		case lenPayload:
			want = int64(len(body))
		case lenDatagram:
			want = int64(len(d))
		case lenRest:
			want = int64(len(d) - f.restFrom())
		case lenPadding:
			pv := int64((vals[j] - uint64(f.adjust)) & f.mask())
			if pv > int64(len(body)) {
				return nil, false
			}
			if j == l.padField {
				pad = int(pv)
			}
			continue
		}
		if f.varint || f.lenOf == lenRest {
			// One that can't hold the length never matches its truncation.
			v := want + f.adjust
			if want < 0 || f.adjust < -want || !f.holds(uint64(v)) || vals[j] != f.encodeLen(uint64(v)) {
				return nil, false
			}
			continue
		}
		if vals[j] != uint64(want+f.adjust)&f.mask() {
			return nil, false
		}
	}
	if control || l.pad == nil {
		return body, true
	}
	if l.pad.atEnd {
		return body[:len(body)-pad], true
	}
	return body[pad:], true
}

// update applies a parsed datagram to the peer's state and decides the
// reply. It returns the reply message (or -1) and whether the datagram is
// acceptable at all.
func (c *codec) update(dec *decoded, ps *peerState, role Role, authenticated bool, now int64) (reply int, ok bool) {
	p := c.p
	reply = -1
	if len(p.layers) == 0 {
		return -1, true
	}
	w := p.wire()
	m := dec.msg
	rep, opener := p.hsReply[m]
	if p.connID == nil {
		if opener && role != RoleClient {
			ps.flags |= pEstablished | pResponder
			reply = rep
		} else {
			ps.flags |= pEstablished
		}
	} else {
		cf := &w.fields[w.connF]
		cid := dec.wireVals[w.connF]
		adopt := func() {
			ps.sendID = cid
			ps.recvID = cid
			if p.connID.plusOne {
				ps.recvID = (cid + 1) & cf.mask()
			}
			ps.flags |= pInitiated | pEstablished | pResponder
		}
		switch {
		case opener:
			if role == RoleClient {
				return -1, true
			}
			initiating := ps.flags&pInitiated != 0 && ps.flags&pResponder == 0
			switch {
			case initiating && ps.flags&pEstablished == 0 && role == RolePeer:
				// Simultaneous open: the lower connection ID wins and the other
				// side adopts it.
				if cid < ps.recvID {
					adopt()
				}
			case initiating && ps.flags&pEstablished != 0:
				// Already running as the initiator; answer, change nothing.
			default:
				adopt()
			}
			reply = rep
		case p.msgs[m].carryRecv:
		default:
			switch {
			case ps.flags&(pInitiated|pEstablished) != 0:
				if cid != ps.recvID {
					return -1, false
				}
				ps.flags |= pEstablished
			case m == p.adoptOn:
				ps.recvID = cid
				ps.sendID = cid
				if p.connID.plusOne {
					ps.sendID = (cid - 1) & cf.mask()
				}
				ps.flags |= pInitiated | pEstablished | pResponder
			default:
				return -1, false
			}
		}
	}
	// Echoed state changes only once the datagram is accepted.
	for i := range w.fields {
		f := &w.fields[i]
		switch {
		case f.kind == fEchoDelta:
			t := &w.fields[f.of]
			ps.recv[f.recvSlot] = (c.clk.stamp(t, now) - dec.wireVals[f.of]) & f.mask()
		case f.recvSlot >= 0:
			ps.recv[f.recvSlot] = dec.wireVals[i]
		}
	}
	if reply >= 0 && !authenticated && !c.mimic {
		reply = -1
	}
	return reply, true
}

// reassembler holds fragments until a datagram is complete. Memory is
// bounded by its entry cap; each entry holds at most one wire datagram.
type reassembler struct {
	ttlNS      int64
	maxPerPeer int
	idMask     uint64
	maxEntries int
	entries    map[reasmKey]*reasmEntry
	perPeer    map[netip.AddrPort]int
	lastSweep  int64
	free       []*reasmEntry
}

type reasmKey struct {
	peer  netip.AddrPort
	msgID uint64
}

type reasmEntry struct {
	buf      [capWire]byte
	used     int
	off, n   [capFragments]uint16
	got      uint16
	total    int
	deadline int64
}

func newReassembler(f *fragCfg, idMask uint64, budget int) *reassembler {
	return &reassembler{
		ttlNS: f.ttlNS, maxPerPeer: f.maxPerPeer, idMask: idMask,
		maxEntries: max(1, min(f.maxTotal, budget/capWire)),
		entries:    map[reasmKey]*reasmEntry{}, perPeer: map[netip.AddrPort]int{},
	}
}

// add stores a fragment and, when the datagram is complete, writes it to out
// and returns its length. It returns -1 for a dropped fragment and 0 while
// the datagram is still incomplete.
func (r *reassembler) add(peer netip.AddrPort, dec *decoded, now int64, out []byte) int {
	if now-r.lastSweep >= r.ttlNS/2 {
		for k, e := range r.entries {
			if now > e.deadline {
				r.drop(k, e)
			}
		}
		r.lastSweep = now
	}
	key := reasmKey{peer, dec.msgID}
	e := r.entries[key]
	if e == nil && r.perPeer[peer] > 0 {
		// Message IDs only advance, and wrap. An incomplete entry more than
		// max_per_peer messages behind this one belongs to a message that
		// will never complete; left in place, it would absorb fragments of
		// a later message that reuses its ID.
		// Serial-number arithmetic: an entry is behind this message only if
		// the forward distance is under half the ID space, so a delayed
		// fragment of an older message never evicts a newer one.
		half := r.idMask>>1 + 1 // no overflow for a 64-bit ID
		for k, x := range r.entries {
			d := (dec.msgID - k.msgID) & r.idMask
			if k.peer == peer && d > uint64(r.maxPerPeer) && d < half {
				r.drop(k, x)
			}
		}
	}
	if e == nil {
		if r.perPeer[peer] >= r.maxPerPeer {
			return -1
		}
		if len(r.entries) >= r.maxEntries {
			var ok reasmKey
			var oe *reasmEntry
			for k, x := range r.entries {
				if oe == nil || x.deadline < oe.deadline {
					ok, oe = k, x
				}
			}
			r.drop(ok, oe)
		}
		if n := len(r.free); n > 0 {
			e, r.free = r.free[n-1], r.free[:n-1]
		} else {
			e = new(reasmEntry)
		}
		e.used, e.got, e.total, e.deadline = 0, 0, dec.fragCnt, now+r.ttlNS
		r.entries[key] = e
		r.perPeer[peer]++
	} else if e.total != dec.fragCnt {
		return -1
	}
	bit := uint16(1) << dec.fragIdx
	chunk := dec.payload
	if e.got&bit != 0 || e.used+len(chunk) > len(e.buf) {
		return -1
	}
	e.off[dec.fragIdx], e.n[dec.fragIdx] = uint16(e.used), uint16(len(chunk))
	e.used += copy(e.buf[e.used:], chunk)
	e.got |= bit
	if e.got != 1<<e.total-1 {
		return 0
	}
	n := 0
	for i := 0; i < e.total; i++ {
		n += copy(out[n:], e.buf[e.off[i]:e.off[i]+e.n[i]])
	}
	r.drop(key, e)
	return n
}

// dropPeer discards a peer's partial messages when its state resets.
func (r *reassembler) dropPeer(peer netip.AddrPort) {
	if r.perPeer[peer] == 0 {
		return
	}
	for k, e := range r.entries {
		if k.peer == peer {
			r.drop(k, e)
		}
	}
}

func (r *reassembler) drop(k reasmKey, e *reasmEntry) {
	delete(r.entries, k)
	if r.perPeer[k.peer]--; r.perPeer[k.peer] <= 0 {
		delete(r.perPeer, k.peer)
	}
	if len(r.free) < 16 {
		r.free = append(r.free, e)
	}
}
