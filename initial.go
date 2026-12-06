package glamour

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// InitialSpec rewrites the frames inside the client's QUIC Initial packets
// (§3.4). Initial packets are encrypted with keys anyone can derive from the
// packet's own Destination Connection ID, so the engine decrypts each client
// Initial, rearranges its frames and seals it again. The bytes of the TLS
// ClientHello never change, only how CRYPTO frames carry them, so the
// handshake transcript on both ends is untouched.
type InitialSpec struct {
	Crypto *InitialCryptoSpec `json:"crypto,omitempty"`
	// Ping is how many PING frames to insert among the packet's frames.
	Ping *Dist `json:"ping,omitempty"`
}

// InitialCryptoSpec says how the CRYPTO data of an Initial is carried.
type InitialCryptoSpec struct {
	// Pieces is how many CRYPTO frames the packet's CRYPTO data is cut into.
	Pieces *Dist `json:"pieces,omitempty"`
	// SplitSNI makes one of the cuts fall inside the ClientHello's
	// server_name, when this packet carries it.
	SplitSNI bool `json:"split_sni,omitempty"`
	// Order is the order the CRYPTO frames go out in: keep (default),
	// reverse or shuffle.
	Order string `json:"order,omitempty"`
}

const (
	capInitialPieces = 8
	capInitialPings  = 4
	// capInitialGrowth bounds how much a rewrite may grow an Initial. It is
	// subtracted from the initial packet size QUIC is told to use (§6), so
	// the grown Initial still fits 1232 bytes.
	capInitialGrowth = 32
	// A CRYPTO frame header: type, offset and length. Offsets and lengths
	// stay below 16384, so each varint takes at most 2 bytes.
	maxCryptoFrameHdr = 5
	maxCryptoOffset   = 1<<14 - 1
	capInitialFrames  = 32
)

const (
	orderKeep = iota
	orderReverse
	orderShuffle
)

type initialCfg struct {
	pieces   *dist // nil: leave CRYPTO frames whole
	splitSNI bool
	order    uint8
	ping     *dist
	growth   int
}

func (p *Program) compileInitial(s *InitialSpec, nextID func() int) error {
	if s == nil {
		return nil
	}
	if s.Crypto == nil && s.Ping == nil {
		return errors.New("initial: no operations")
	}
	c := &initialCfg{}
	maxPieces, maxPings := int64(1), int64(0)
	if cs := s.Crypto; cs != nil {
		if cs.Pieces != nil {
			d, err := compileDist(cs.Pieces, "initial.crypto.pieces", nextID(), false)
			if err != nil {
				return err
			}
			if d.lo < 1 || d.hi > capInitialPieces {
				return fmt.Errorf("initial.crypto.pieces: values must be 1–%d", capInitialPieces)
			}
			c.pieces, maxPieces = d, d.hi
		}
		if cs.SplitSNI && (c.pieces == nil || c.pieces.lo < 2) {
			return errors.New("initial.crypto.split_sni needs pieces of at least 2")
		}
		c.splitSNI = cs.SplitSNI
		switch cs.Order {
		case "", "keep":
			c.order = orderKeep
		case "reverse":
			c.order = orderReverse
		case "shuffle":
			c.order = orderShuffle
		default:
			return fmt.Errorf("initial.crypto.order: unknown value %q", cs.Order)
		}
		if c.pieces == nil && c.order == orderKeep && !c.splitSNI {
			return errors.New("initial.crypto: no operations")
		}
	}
	if s.Ping != nil {
		d, err := compileDist(s.Ping, "initial.ping", nextID(), false)
		if err != nil {
			return err
		}
		if d.lo < 0 || d.hi > capInitialPings {
			return fmt.Errorf("initial.ping: values must be 0–%d", capInitialPings)
		}
		c.ping, maxPings = d, d.hi
	}
	c.growth = int(maxPieces-1)*maxCryptoFrameHdr + int(maxPings)
	if c.growth > capInitialGrowth {
		return fmt.Errorf("initial: may grow an Initial by %d bytes, over the cap of %d", c.growth, capInitialGrowth)
	}
	p.init = c
	if p.HasFraming() {
		// The framing hides the Initial from the censor, and its overhead
		// would come on top of the growth the IPv6 budget reserves.
		return errors.New("initial: can't be combined with framing stages, which hide the Initial from the censor anyway")
	}
	return nil
}

// initialGrowth is the most a rewrite can grow an Initial.
func (p *Program) initialGrowth() int {
	if p.init == nil {
		return 0
	}
	return p.init.growth
}

// initialState is a client flow's scratch space for rewriting Initials.
// Only flows whose spec has an initial section allocate one.
type initialState struct {
	out    [capWire]byte
	pt     [capWire]byte // the decrypted payload, which frames point into
	np     [capWire]byte // the rebuilt payload
	hdr    [256]byte
	frames [capInitialFrames]iframe
	items  [capInitialFrames]iframe
	crypto [capInitialFrames]iframe
	pieces [capInitialFrames + capInitialPieces]iframe
	cuts   [capInitialPieces]int
	stream [capWire]byte
	pos    [capWire]int
}

type iframe struct {
	kind byte // 0x01 PING, 0x06 CRYPTO, other: copied verbatim
	off  int  // CRYPTO: stream offset
	data []byte
}

// rewriteInitial returns pkt with its leading client Initial packet
// rewritten, or pkt itself when it isn't one the engine can rewrite. Short
// header packets, which are nearly all of them, return after one byte test.
// A rewritten packet lives in the next free buffer of out, so a Batch entry
// never aliases the flow's scratch space, which the next Initial reuses.
func (f *flow) rewriteInitial(out *Batch, pkt []byte) []byte {
	if len(pkt) == 0 || pkt[0]&0x80 == 0 {
		return pkt
	}
	version, ok := longHeaderVersion(pkt)
	if !ok {
		return pkt
	}
	initialType, _, ok := packetTypes(version)
	if !ok || longPacketType(pkt[0]) != initialType {
		return pkt
	}
	if f.ini == nil {
		f.ini = new(initialState)
	}
	n, ok := f.ini.rewrite(f.p.init, version, pkt, f.rng, f.peer.seed)
	if !ok {
		return pkt
	}
	b := out.buf()
	return b[:copy(b, f.ini.out[:n])]
}

// initialHeader is the parsed long header of an Initial packet.
type initialHeader struct {
	pnOff  int // offset of the packet number
	lenOff int // offset of the Length varint
	lenLen int
	end    int // end of the packet: pnOff + Length
	dcid   []byte
}

func parseInitialHeader(p []byte) (h initialHeader, ok bool) {
	o := 5
	if o >= len(p) {
		return h, false
	}
	dl := int(p[o])
	o++
	if dl > 20 || o+dl > len(p) {
		return h, false
	}
	h.dcid = p[o : o+dl]
	o += dl
	if o >= len(p) {
		return h, false
	}
	o += 1 + int(p[o])
	tl, n, ok := readVarint(p, o)
	if !ok {
		return h, false
	}
	o += n
	if tl > uint64(len(p)-o) {
		return h, false
	}
	o += int(tl)
	length, n, ok := readVarint(p, o)
	if !ok {
		return h, false
	}
	h.lenOff, h.lenLen = o, n
	o += n
	if length > uint64(len(p)-o) || length < 20 {
		return h, false
	}
	h.pnOff, h.end = o, o+int(length)
	return h, true
}

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// initialKeys are the client's Initial packet protection keys (RFC 9001
// §5.2, RFC 9369 §3.3.1).
type initialKeys struct {
	aead cipher.AEAD
	iv   [12]byte
	hp   cipher.Block
}

func expandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	if err != nil {
		panic(err) // n is at most 32, far below HKDF's limit
	}
	return out
}

// clientInitialSecrets returns the client's Initial key, IV and header
// protection key for a version and Destination Connection ID.
func clientInitialSecrets(version uint32, dcid []byte) (key, iv, hp []byte) {
	salt, prefix := saltV1, "quic "
	if version == quicVersion2 {
		salt, prefix = saltV2, "quicv2 "
	}
	prk, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		panic(err)
	}
	client := expandLabel(prk, "client in", 32)
	return expandLabel(client, prefix+"key", 16), expandLabel(client, prefix+"iv", 12), expandLabel(client, prefix+"hp", 16)
}

func newInitialKeys(version uint32, dcid []byte) (*initialKeys, error) {
	key, iv, hp := clientInitialSecrets(version, dcid)
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	hb, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	k := &initialKeys{aead: aead, hp: hb}
	copy(k.iv[:], iv)
	return k, nil
}

// open removes header protection from p (a copy the caller owns), decrypts
// the payload into pt and returns the plaintext and packet number length.
func (k *initialKeys) open(p []byte, h initialHeader, pt []byte) ([]byte, int, bool) {
	if h.pnOff+4+16 > h.end {
		return nil, 0, false
	}
	var mask [16]byte
	k.hp.Encrypt(mask[:], p[h.pnOff+4:h.pnOff+20])
	p[0] ^= mask[0] & 0x0f
	pnLen := int(p[0]&0x03) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		p[h.pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(p[h.pnOff+i])
	}
	hdrEnd := h.pnOff + pnLen
	nonce := k.nonce(pn)
	out, err := k.aead.Open(pt[:0], nonce[:], p[hdrEnd:h.end], p[:hdrEnd])
	if err != nil {
		return nil, 0, false
	}
	return out, pnLen, true
}

func (k *initialKeys) nonce(pn uint64) [12]byte {
	n := k.iv
	for i := 0; i < 8; i++ {
		n[11-i] ^= byte(pn >> (8 * i))
	}
	return n
}

// seal encrypts pt after the unprotected header hdr (which ends with the
// packet number) into dst, applies header protection, and returns the
// packet length.
func (k *initialKeys) seal(dst, hdr []byte, pnLen int, pn uint64, pt []byte) int {
	n := copy(dst, hdr)
	nonce := k.nonce(pn)
	k.aead.Seal(dst[n:n], nonce[:], pt, dst[:n])
	total := n + len(pt) + k.aead.Overhead()
	pnOff := n - pnLen
	var mask [16]byte
	k.hp.Encrypt(mask[:], dst[pnOff+4:pnOff+20])
	dst[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		dst[pnOff+i] ^= mask[1+i]
	}
	return total
}

// parseFrames splits an Initial's plaintext into frames, dropping PADDING.
// It returns false for any frame a client Initial shouldn't carry, so an
// unexpected packet goes out untouched.
func (s *initialState) parseFrames(pt []byte) (int, bool) {
	n := 0
	for i := 0; i < len(pt); {
		t := pt[i]
		start := i
		i++
		var fr iframe
		switch t {
		case 0x00:
			continue
		case 0x01:
			fr = iframe{kind: 0x01}
		case 0x02, 0x03:
			// Largest Acknowledged, ACK Delay, ACK Range Count, First ACK
			// Range, then a Gap and a length per range, then ECN counts.
			cnt, ok := ackRangeCount(pt, i)
			if !ok {
				return 0, false
			}
			n := 4 + 2*int(cnt)
			if t == 0x03 {
				n += 3
			}
			if i, ok = skipVarints(pt, i, n); !ok {
				return 0, false
			}
			fr = iframe{kind: t, data: pt[start:i]}
		case 0x06:
			off, m, ok := readVarint(pt, i)
			if !ok {
				return 0, false
			}
			i += m
			l, m, ok := readVarint(pt, i)
			if !ok {
				return 0, false
			}
			i += m
			if l > uint64(len(pt)-i) || off+l > maxCryptoOffset {
				return 0, false
			}
			fr = iframe{kind: 0x06, off: int(off), data: pt[i : i+int(l)]}
			i += int(l)
		case 0x1c:
			var ok bool
			if i, ok = skipVarints(pt, i, 2); !ok {
				return 0, false
			}
			rl, m, ok := readVarint(pt, i)
			if !ok || rl > uint64(len(pt)-i-m) {
				return 0, false
			}
			i += m + int(rl)
			fr = iframe{kind: t, data: pt[start:i]}
		default:
			return 0, false
		}
		if n == capInitialFrames {
			return 0, false
		}
		s.frames[n] = fr
		n++
	}
	return n, true
}

// overlapping reports whether two CRYPTO frames cover the same stream
// bytes. A receiver keeps whichever copy arrives first, so reordering such
// frames could change the stream it sees; QUIC stacks don't send them, and
// the engine leaves a packet that does alone.
func overlapping(frames []iframe) bool {
	for i, a := range frames {
		if a.kind != 0x06 || len(a.data) == 0 {
			continue
		}
		for _, b := range frames[i+1:] {
			if b.kind == 0x06 && len(b.data) > 0 && a.off < b.off+len(b.data) && b.off < a.off+len(a.data) {
				return true
			}
		}
	}
	return false
}

func skipVarints(p []byte, i, count int) (int, bool) {
	for range count {
		_, n, ok := readVarint(p, i)
		if !ok {
			return 0, false
		}
		i += n
	}
	return i, true
}

// ackRangeCount reads an ACK frame's ACK Range Count, the third varint
// after the frame type at i.
func ackRangeCount(p []byte, i int) (uint64, bool) {
	i, ok := skipVarints(p, i, 2)
	if !ok {
		return 0, false
	}
	v, _, ok := readVarint(p, i)
	if !ok || v > capInitialFrames {
		return 0, false
	}
	return v, true
}

func varintLen(v int) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	}
	return 8
}

func appendVarint(b []byte, v int) []byte {
	switch varintLen(v) {
	case 1:
		return append(b, byte(v))
	case 2:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case 4:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(b, uint64(v)|0xc0<<56)
}

func (fr *iframe) size() int {
	switch fr.kind {
	case 0x01:
		return 1
	case 0x06:
		return 1 + varintLen(fr.off) + varintLen(len(fr.data)) + len(fr.data)
	}
	return len(fr.data)
}

func (fr *iframe) appendTo(b []byte) []byte {
	switch fr.kind {
	case 0x01:
		return append(b, 0x01)
	case 0x06:
		b = append(b, 0x06)
		b = appendVarint(b, fr.off)
		b = appendVarint(b, len(fr.data))
		return append(b, fr.data...)
	}
	return append(b, fr.data...)
}

// rewrite rewrites the Initial packet at the start of pkt into s.out and
// copies whatever is coalesced after it. It returns false, leaving the
// datagram to go out as QUIC wrote it, when the packet doesn't decrypt with
// the keys of its own connection ID (a later Initial after the server chose
// a new one) or carries something unexpected.
func (s *initialState) rewrite(c *initialCfg, version uint32, pkt []byte, r *prng, seed uint64) (int, bool) {
	h, ok := parseInitialHeader(pkt)
	if !ok || len(pkt) > capWire-c.growth {
		return 0, false
	}
	keys, err := newInitialKeys(version, h.dcid)
	if err != nil {
		return 0, false
	}
	// Work on a copy: open removes header protection in place.
	hdr := s.out[:h.end]
	copy(hdr, pkt[:h.end])
	pt, pnLen, ok := keys.open(hdr, h, s.pt[:])
	if !ok {
		return 0, false
	}
	var pn uint64
	for _, b := range hdr[h.pnOff : h.pnOff+pnLen] {
		pn = pn<<8 | uint64(b)
	}
	nf, ok := s.parseFrames(pt)
	if !ok || overlapping(s.frames[:nf]) {
		return 0, false
	}
	items, ok := s.plan(c, s.frames[:nf], r, seed)
	if !ok {
		return 0, false
	}

	need := 0
	for i := range items {
		need += items[i].size()
	}
	// Growth is reserved out of the initial packet size QUIC is told to
	// use (§6). A stack that ignores the hint, like Chrome parroting with
	// its fixed 1250 bytes, gets no growth past 1232: the rewrite then
	// spends only PADDING.
	room := len(pt) + min(c.growth, max(0, capPaddedNoDF-len(pkt)))
	if need > room {
		// Only a packet with too little PADDING to spare gets here; send it
		// as QUIC wrote it.
		return 0, false
	}
	newLen := max(need, len(pt))
	if newLen > len(s.np) {
		return 0, false
	}
	np := s.np[:0]
	for i := range items {
		np = items[i].appendTo(np)
	}
	for len(np) < newLen {
		np = append(np, 0)
	}

	// Rebuild the header with the new Length, keeping the varint's width.
	length := pnLen + newLen + keys.aead.Overhead()
	if varintLen(length) > h.lenLen {
		return 0, false
	}
	hb := s.hdr[:]
	if h.pnOff+pnLen > len(hb) {
		return 0, false
	}
	nh := copy(hb[:], hdr[:h.lenOff])
	putVarintWidth(hb[nh:nh+h.lenLen], length)
	nh += h.lenLen
	nh += copy(hb[nh:], hdr[h.pnOff:h.pnOff+pnLen])

	n := keys.seal(s.out[:], hb[:nh], pnLen, pn, np)
	if n+len(pkt)-h.end > len(s.out) {
		return 0, false
	}
	n += copy(s.out[n:], pkt[h.end:])
	return n, true
}

// putVarintWidth writes v as a varint of exactly len(b) bytes.
func putVarintWidth(b []byte, v int) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	switch len(b) {
	case 2:
		b[0] |= 0x40
	case 4:
		b[0] |= 0x80
	case 8:
		b[0] |= 0xc0
	}
}

// plan returns the frames to send: the packet's other frames first, in their
// order, then the CRYPTO pieces, with PINGs scattered among them. It fails,
// so the packet goes out as QUIC wrote it, rather than send fewer pieces or
// PINGs than were drawn.
func (s *initialState) plan(c *initialCfg, frames []iframe, r *prng, seed uint64) ([]iframe, bool) {
	items := s.items[:0]
	crypto := s.crypto[:0]
	for _, fr := range frames {
		if fr.kind == 0x06 {
			crypto = append(crypto, fr)
		} else {
			items = append(items, fr)
		}
	}
	lead := len(items)
	pieces, ok := s.split(c, crypto, r, seed)
	if !ok {
		return nil, false
	}
	switch c.order {
	case orderReverse:
		for i, j := 0, len(pieces)-1; i < j; i, j = i+1, j-1 {
			pieces[i], pieces[j] = pieces[j], pieces[i]
		}
	case orderShuffle:
		for i := len(pieces) - 1; i > 0; i-- {
			j := int(r.Uint64() % uint64(i+1))
			pieces[i], pieces[j] = pieces[j], pieces[i]
		}
	}
	if len(items)+len(pieces) > capInitialFrames {
		return nil, false
	}
	items = append(items, pieces...)
	if c.ping != nil {
		k := int(c.ping.sample(r, seed))
		if len(items)+k > capInitialFrames {
			return nil, false
		}
		for ; k > 0; k-- {
			at := lead + int(r.Uint64()%uint64(len(items)-lead+1))
			items = append(items, iframe{})
			copy(items[at+1:], items[at:])
			items[at] = iframe{kind: 0x01}
		}
	}
	return items, true
}

// split cuts the CRYPTO frames into at least the configured number of
// pieces. It fails when the data has too few cut positions to get there.
func (s *initialState) split(c *initialCfg, crypto []iframe, r *prng, seed uint64) ([]iframe, bool) {
	if c.pieces == nil || len(crypto) == 0 {
		return crypto, true
	}
	want := int(c.pieces.sample(r, seed))
	extra := want - len(crypto)
	total := 0
	for _, fr := range crypto {
		total += len(fr.data)
	}
	// Cuts are positions in the concatenation of the frames' data, never at
	// a frame boundary, so every cut makes one more piece. The SNI cut is
	// made whenever one frame holds the whole name, however many frames
	// QUIC already wrote; it counts as one of the extra pieces, and since
	// pieces is at least 2 it never adds more frames than growth allows.
	cuts := s.cuts[:0]
	if c.splitSNI {
		if lo, hi, ok := s.findSNI(crypto); ok && hi-lo >= 2 {
			cuts = append(cuts, lo+1+int(r.Uint64()%uint64(hi-lo-1)))
		}
	}
	if extra <= 0 && len(cuts) == 0 {
		return crypto, true
	}
	for tries := 0; len(cuts) < extra && tries < 8*capInitialPieces; tries++ {
		if total < 2 {
			break
		}
		cut := 1 + int(r.Uint64()%uint64(total-1))
		if !boundary(crypto, cut) && !contains(cuts, cut) {
			cuts = append(cuts, cut)
		}
	}
	if len(cuts) < extra {
		return nil, false
	}
	sortInts(cuts)
	out := s.pieces[:0]
	base, ci := 0, 0
	for _, fr := range crypto {
		start := 0
		for ci < len(cuts) && cuts[ci] < base+len(fr.data) {
			at := cuts[ci] - base
			out = append(out, iframe{kind: 0x06, off: fr.off + start, data: fr.data[start:at]})
			start = at
			ci++
		}
		out = append(out, iframe{kind: 0x06, off: fr.off + start, data: fr.data[start:]})
		base += len(fr.data)
	}
	return out, true
}

func boundary(crypto []iframe, cut int) bool {
	base := 0
	for _, fr := range crypto {
		base += len(fr.data)
		if cut == base {
			return true
		}
	}
	return false
}

func contains(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func sortInts(s []int) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// findSNI locates the server_name value of a ClientHello carried at stream
// offset 0, as a range of positions in the concatenation of the frames'
// data. The frames may come in any order; only what this packet carries
// contiguously from offset 0 is searched.
func (s *initialState) findSNI(crypto []iframe) (lo, hi int, ok bool) {
	n := 0
	for progressed := true; progressed; {
		progressed = false
		base := 0
		for _, fr := range crypto {
			if fr.off == n && len(fr.data) > 0 && n+len(fr.data) <= len(s.stream) {
				copy(s.stream[n:], fr.data)
				for i := range fr.data {
					s.pos[n+i] = base + i
				}
				n += len(fr.data)
				progressed = true
			}
			base += len(fr.data)
		}
	}
	slo, shi, ok := sniRange(s.stream[:n])
	if !ok {
		return 0, 0, false
	}
	// A cut goes between two positions of the concatenation, so the name
	// must sit in one frame.
	if s.pos[shi-1]-s.pos[slo] != shi-1-slo {
		return 0, 0, false
	}
	return s.pos[slo], s.pos[shi-1] + 1, true
}

// sniRange returns the stream range of the first host_name in a TLS
// ClientHello handshake message.
func sniRange(m []byte) (lo, hi int, ok bool) {
	if len(m) < 4 || m[0] != 0x01 {
		return 0, 0, false
	}
	i := 4 + 2 + 32
	if i >= len(m) {
		return 0, 0, false
	}
	i += 1 + int(m[i]) // legacy_session_id
	if i+2 > len(m) {
		return 0, 0, false
	}
	i += 2 + int(binary.BigEndian.Uint16(m[i:])) // cipher_suites
	if i >= len(m) {
		return 0, 0, false
	}
	i += 1 + int(m[i]) // legacy_compression_methods
	if i+2 > len(m) {
		return 0, 0, false
	}
	end := i + 2 + int(binary.BigEndian.Uint16(m[i:]))
	i += 2
	for i+4 <= len(m) && i+4 <= end {
		typ := binary.BigEndian.Uint16(m[i:])
		l := int(binary.BigEndian.Uint16(m[i+2:]))
		i += 4
		if typ != 0 {
			i += l
			continue
		}
		// server_name_list length (2), name_type (1), host_name length (2).
		if i+5 > len(m) || m[i+2] != 0 {
			return 0, 0, false
		}
		nl := int(binary.BigEndian.Uint16(m[i+3:]))
		lo = i + 5
		if lo+nl > len(m) {
			return 0, 0, false
		}
		return lo, lo + nl, true
	}
	return 0, 0, false
}
