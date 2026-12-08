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
	// Padding places some of the packet's PADDING among its frames instead
	// of all of it at the end.
	Padding *InitialPaddingSpec `json:"padding,omitempty"`

	// Header, ACK and Decoy make the spec engine class: a stock QUIC
	// server closes the connection on each, so the server runs the spec to
	// undo them (normalizeInitial).
	Header *InitialHeaderSpec `json:"header,omitempty"`
	ACK    *InitialACKSpec    `json:"ack,omitempty"`
	Decoy  []InitialDecoySpec `json:"decoy,omitempty"`
}

// InitialHeaderSpec changes long-header bits.
type InitialHeaderSpec struct {
	// ReservedBits is the value, 1–3, of the two reserved bits RFC 9000
	// requires to be zero.
	ReservedBits int `json:"reserved_bits"`
}

// InitialACKSpec puts an ACK frame for packets the server never sent ahead
// of the CRYPTO frames.
type InitialACKSpec struct {
	// Largest is the Largest Acknowledged, at least 65536 so the server can
	// tell it from a real ACK of its own Initials.
	Largest *Dist `json:"largest"`
	// Ranges is how many extra ACK ranges follow the first, 0–4.
	Ranges *Dist `json:"ranges,omitempty"`
}

// InitialDecoySpec is a CRYPTO frame at an offset beyond any real
// ClientHello.
type InitialDecoySpec struct {
	// Offset is 8192 or more, or, at glamour_v1.5, any offset; the decoy
	// moves past the ClientHello's end, where the server's normalizer
	// tells it from real CRYPTO data.
	Offset *Dist `json:"offset"`
	// Size is the content length for random or zero content, 1–1024.
	Size *Dist `json:"size,omitempty"`
	// Fill is random (default) or zero.
	Fill string `json:"fill,omitempty"`
	// ClientHello makes the content a minimal ClientHello carrying only
	// this server_name, in place of Size and Fill.
	ClientHello *DecoyHelloSpec `json:"client_hello,omitempty"`
	// At is first (default: before the real CRYPTO frames) or last.
	At string `json:"at,omitempty"`
}

// DecoyHelloSpec is the server_name a decoy ClientHello carries.
type DecoyHelloSpec struct {
	SNI string `json:"sni"`
}

// InitialPaddingSpec says where PADDING goes. Bytes not placed stay at the
// end of the packet. Placed PADDING spends the PADDING QUIC wrote plus
// whatever of the reserved growth the other operations leave, and a spec
// with placed PADDING reserves the full cap. Draws are filled earliest frame
// first, and those that don't fit that room are trimmed, down to zero for
// the latest gaps, so the frames are always exact and the PADDING before
// them may be shorter than drawn.
type InitialPaddingSpec struct {
	// Lead is how many PADDING bytes go before the first frame, 0–1024.
	Lead *Dist `json:"lead,omitempty"`
	// Between is how many PADDING bytes go before each later frame, drawn
	// for each gap, 0–1024.
	Between *Dist `json:"between,omitempty"`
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
	// OffsetWidth and LengthWidth are the byte widths of every CRYPTO
	// frame's Offset and Length varints, drawn per frame: 1, 2, 4 or 8. A
	// draw in between rounds up, and a value that needs more bytes gets
	// them. Wider than needed is valid QUIC (RFC 9000 §16). Frame types
	// always stay minimal (§12.4). Widths go to the earliest frames while
	// the room lasts: when QUIC cut the ClientHello into more frames than
	// fit, later ones keep minimal varints. The engine fallback drops
	// widths entirely.
	OffsetWidth *Dist `json:"offset_width,omitempty"`
	LengthWidth *Dist `json:"length_width,omitempty"`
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
	capInitialDecoys  = 2
	capDecoySize      = 1024
	capInitialPad     = 1024
	// Bounds that let the server's normalizer tell the engine operations
	// from real frames without any state: no Initial packet number space
	// reaches 65536 packets, and no ClientHello reaches 8192 bytes.
	fakeACKMin     = 1 << 16
	decoyOffsetMin = 8192
	// capACKFrame is the largest fake ACK: type, 4-byte largest, delay,
	// count, first range, and 2 bytes per extra range.
	capACKFrame = 1 + 4 + 1 + 1 + 1 + 2*4
)

const (
	orderKeep = iota
	orderReverse
	orderShuffle
)

type initialCfg struct {
	pieces    *dist // nil: leave CRYPTO frames whole
	splitSNI  bool
	order     uint8
	ping      *dist
	padLead   *dist
	padGap    *dist
	offWidth  *dist // nil: minimal Offset varints
	lenWidth  *dist // nil: minimal Length varints
	frameHdr  int   // the largest CRYPTO frame header these widths allow
	growth    int   // what QUIC is asked to leave room for, at most capInitialGrowth
	maxGrowth int   // the most a rewrite can add; above growth only for engine specs, from PADDING

	reserved   byte // 0 or the reserved-bits value
	ackLargest *dist
	ackRanges  *dist
	decoys     []decoyCfg
	engine     bool // any operation a stock server rejects
}

type decoyCfg struct {
	offset *dist
	size   *dist
	zero   bool
	hello  []byte // a decoy ClientHello; its random field is filled per packet
	last   bool
	low    bool // offsets may fall below decoyOffsetMin (levelLowDecoys)
}

func (p *Program) compileInitial(s *InitialSpec, nextID func() int) error {
	if s == nil {
		return nil
	}
	if p.HasFraming() {
		// The framing hides the Initial from the censor, and its overhead
		// would come on top of the growth the IPv6 budget reserves.
		return errors.New("initial: can't be combined with framing stages, which hide the Initial from the censor anyway")
	}
	if s.Crypto == nil && s.Ping == nil && s.Padding == nil && s.Header == nil && s.ACK == nil && len(s.Decoy) == 0 {
		return errors.New("initial: no operations")
	}
	c := &initialCfg{frameHdr: maxCryptoFrameHdr}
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
		var err error
		if c.offWidth, err = compileWidth(cs.OffsetWidth, "initial.crypto.offset_width", nextID); err != nil {
			return err
		}
		if c.lenWidth, err = compileWidth(cs.LengthWidth, "initial.crypto.length_width", nextID); err != nil {
			return err
		}
		c.frameHdr = 1 + max(2, maxWidth(c.offWidth)) + max(2, maxWidth(c.lenWidth))
		if c.pieces == nil && c.order == orderKeep && !c.splitSNI && c.offWidth == nil && c.lenWidth == nil {
			return errors.New("initial.crypto: no operations")
		}
	}
	if ps := s.Padding; ps != nil {
		if ps.Lead == nil && ps.Between == nil {
			return errors.New("initial.padding: needs lead or between")
		}
		for _, f := range []struct {
			d    *Dist
			what string
			out  **dist
		}{{ps.Lead, "initial.padding.lead", &c.padLead}, {ps.Between, "initial.padding.between", &c.padGap}} {
			if f.d == nil {
				continue
			}
			d, err := compileDist(f.d, f.what, nextID(), false)
			if err != nil {
				return err
			}
			if d.lo < 0 || d.hi > capInitialPad {
				return fmt.Errorf("%s: values must be 0–%d", f.what, capInitialPad)
			}
			*f.out = d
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
	maxEngine, err := c.compileEngine(s, nextID)
	if err != nil {
		return err
	}
	// Each extra piece adds a frame header, and decoy headers are counted
	// in maxEngine, both at the widest the varint widths allow. Wider
	// varints also grow the CRYPTO frame QUIC wrote, whose header is at
	// least 3 bytes. Further frames QUIC cut itself get wide varints only
	// while the room lasts (see rewrite).
	grow := int(maxPieces-1)*c.frameHdr + int(maxPings) + maxEngine
	if c.offWidth != nil || c.lenWidth != nil {
		grow += c.frameHdr - 3
	}
	c.growth, c.maxGrowth = min(grow, capInitialGrowth), grow
	if c.padLead != nil || c.padGap != nil || c.offWidth != nil || c.lenWidth != nil {
		// Placed PADDING and wider varints take whatever of the reserve
		// the other operations leave: a first Initial QUIC filled with
		// CRYPTO data has no PADDING of its own to spend, and QUIC may cut
		// it into more CRYPTO frames than the bound above counts.
		c.growth = capInitialGrowth
		c.maxGrowth = max(grow, c.growth)
	}
	switch {
	case grow > capInitialGrowth && !c.engine:
		return fmt.Errorf("initial: a rewrite may add %d bytes, over the cap of %d that can be reserved from the Initial (§3.4)", grow, capInitialGrowth)
	case grow > capInitialGrowth:
		// A note, not a warning: the engine fallback is the designed answer,
		// and every client_hello decoy is bigger than the reserve.
		p.notes = append(p.notes, fmt.Sprintf(
			"initial: a rewrite may add %d bytes but only %d can be reserved from the Initial (§3.4); the rest must come from the packet's PADDING. A first Initial with little PADDING (QUIC filled it with CRYPTO data, as with an ML-KEM key share) drops the extra CRYPTO cuts, PINGs, varint widths and PADDING placement, and goes out unrewritten if the rest still doesn't fit",
			grow, capInitialGrowth))
	}
	p.init = c
	for _, d := range c.decoys {
		if d.low {
			p.level = max(p.level, levelLowDecoys)
			p.needsKey = true
		}
	}
	return nil
}

// compileEngine compiles the engine-class operations and returns the most
// bytes they add to an Initial.
func (c *initialCfg) compileEngine(s *InitialSpec, nextID func() int) (int, error) {
	grow := 0
	if h := s.Header; h != nil {
		if h.ReservedBits < 1 || h.ReservedBits > 3 {
			return 0, errors.New("initial.header.reserved_bits: must be 1–3")
		}
		c.reserved, c.engine = byte(h.ReservedBits), true
	}
	if a := s.ACK; a != nil {
		d, err := compileDist(a.Largest, "initial.ack.largest", nextID(), false)
		if err != nil {
			return 0, err
		}
		if d.lo < fakeACKMin || d.hi >= 1<<30 {
			return 0, fmt.Errorf("initial.ack.largest: values must be %d to 2^30−1", fakeACKMin)
		}
		c.ackLargest, c.engine = d, true
		if a.Ranges != nil {
			r, err := compileDist(a.Ranges, "initial.ack.ranges", nextID(), false)
			if err != nil {
				return 0, err
			}
			if r.lo < 0 || r.hi > 4 {
				return 0, errors.New("initial.ack.ranges: values must be 0–4")
			}
			c.ackRanges = r
		}
		grow += capACKFrame
	}
	if len(s.Decoy) > capInitialDecoys {
		return 0, fmt.Errorf("initial.decoy: %d decoys, over the cap of %d", len(s.Decoy), capInitialDecoys)
	}
	for i := range s.Decoy {
		ds := &s.Decoy[i]
		what := fmt.Sprintf("initial.decoy[%d]", i)
		dc, maxLen, err := compileDecoy(ds.Offset, ds.Size, ds.Fill, ds.ClientHello, what, nextID)
		if err != nil {
			return 0, err
		}
		switch ds.At {
		case "", "first":
		case "last":
			dc.last = true
		default:
			return 0, fmt.Errorf("%s.at: unknown value %q", what, ds.At)
		}
		c.decoys = append(c.decoys, dc)
		c.engine = true
		grow += c.frameHdr + maxLen
	}
	return grow, nil
}

// compileDecoy compiles a decoy CRYPTO frame's offset and content, for
// initial's decoy list and a rule's insert crypto. maxLen is its longest
// content.
func compileDecoy(offset, size *Dist, fill string, hello *DecoyHelloSpec, what string, nextID func() int) (decoyCfg, int, error) {
	off, err := compileDist(offset, what+".offset", nextID(), false)
	if err != nil {
		return decoyCfg{}, 0, err
	}
	dc := decoyCfg{offset: off}
	maxLen := 0
	if hello != nil {
		if size != nil || fill != "" {
			return dc, 0, fmt.Errorf("%s: client_hello replaces size and fill", what)
		}
		if err := checkHostname(hello.SNI); err != nil {
			return dc, 0, fmt.Errorf("%s.client_hello.sni: %w", what, err)
		}
		dc.hello = decoyHello(hello.SNI)
		maxLen = len(dc.hello)
	} else {
		if size == nil {
			return dc, 0, fmt.Errorf("%s: needs size or client_hello", what)
		}
		sz, err := compileDist(size, what+".size", nextID(), false)
		if err != nil {
			return dc, 0, err
		}
		if sz.lo < 1 || sz.hi > capDecoySize {
			return dc, 0, fmt.Errorf("%s.size: values must be 1–%d", what, capDecoySize)
		}
		switch fill {
		case "", "random":
		case "zero":
			dc.zero = true
		default:
			return dc, 0, fmt.Errorf("%s.fill: unknown value %q", what, fill)
		}
		dc.size, maxLen = sz, int(sz.hi)
	}
	// A decoy moves past the ClientHello's end, where the normalizer
	// strips it (§3.4); offsets below decoyOffsetMin need a server that
	// checks a decoy's tag, levelLowDecoys.
	if off.lo < 0 || off.hi > int64(maxCryptoOffset-maxLen) {
		return dc, 0, fmt.Errorf("%s.offset: values must be 0 or more, and offset plus content at most %d", what, maxCryptoOffset)
	}
	dc.low = off.lo < decoyOffsetMin
	// A decoy below decoyOffsetMin carries a keyed tag the normalizer
	// checks, in bytes that are random anyway (decoyTagAt).
	if dc.low && dc.hello == nil && (dc.zero || dc.size.lo < 8) {
		return dc, 0, fmt.Errorf("%s: a decoy below offset 8192 carries an 8-byte keyed tag, so it needs random fill of 8 bytes or more, or client_hello", what)
	}
	return dc, maxLen, nil
}

// compileWidth compiles a varint width distribution: values 1–8 bytes,
// rounded up to 1, 2, 4 or 8 when drawn.
func compileWidth(d *Dist, what string, nextID func() int) (*dist, error) {
	if d == nil {
		return nil, nil
	}
	w, err := compileDist(d, what, nextID(), false)
	if err != nil {
		return nil, err
	}
	if w.lo < 1 || w.hi > 8 {
		return nil, fmt.Errorf("%s: values must be 1–8", what)
	}
	return w, nil
}

// maxWidth is the widest varint d can draw, or 1 for nil.
func maxWidth(d *dist) int {
	if d == nil {
		return 1
	}
	return roundWidth(int(d.hi))
}

// roundWidth rounds a byte count up to a varint width: 1, 2, 4 or 8.
func roundWidth(n int) int {
	switch {
	case n <= 1:
		return 1
	case n <= 2:
		return 2
	case n <= 4:
		return 4
	}
	return 8
}

func checkHostname(h string) error {
	if len(h) == 0 || len(h) > 253 {
		return errors.New("must be 1–253 bytes")
	}
	for i := 0; i < len(h); i++ {
		b := h[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '.') {
			return fmt.Errorf("byte %q is not a hostname character", b)
		}
	}
	return nil
}

// decoyHello builds a minimal QUIC TLS 1.3 ClientHello: server_name,
// supported_versions (TLS 1.3 only) and empty quic_transport_parameters, so
// a parser that insists on a QUIC ClientHello still reads its SNI. Bytes
// 6–37 are the random field, filled per packet.
func decoyHello(sni string) []byte {
	ext := binary.BigEndian.AppendUint16(nil, 0) // server_name
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)+5))
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)+3))
	ext = append(ext, 0)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)))
	ext = append(ext, sni...)
	ext = append(ext, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04) // supported_versions: TLS 1.3
	ext = append(ext, 0x00, 0x39, 0x00, 0x00)                   // quic_transport_parameters, empty
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // legacy_session_id
	body = append(body, 0, 2, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 1, 0)             // null compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	return append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// initialGrowth is the most a rewrite, by initial or by a quic.initial
// rule, can grow an Initial.
func (p *Program) initialGrowth() int {
	if p.init == nil {
		return p.initRuleGrowth
	}
	return p.init.growth
}

// initialState is a client flow's scratch space for rewriting Initials.
// Only flows whose spec rewrites Initials, by initial or by a quic.initial
// rule, allocate one.
type initialState struct {
	// tagK and dcid tag and check decoys below decoyOffsetMin: the flow's
	// keys and the Initial's destination connection ID.
	tagK     *keys
	dcid     []byte
	reserved byte // quic.initial rules: the reserved bits the tree's tamper steps set
	// quic.initial rules: what the tree's engine steps did, for the
	// fallback that keeps only them (§17.2 item 3).
	eng  [capRuleSteps]engineRec
	neng int

	out     [capWire]byte
	pt      [capWire]byte // the decrypted payload, which frames point into
	np      [capWire]byte // the rebuilt payload
	hdr     [256]byte
	frames  [capInitialFrames]iframe
	items   [capInitialFrames]iframe
	pads    [capInitialFrames]int // PADDING bytes before each item
	zeros   [capWire]byte         // PADDING QUIC wrote can run past capInitialPad
	crypto  [capInitialFrames]iframe
	pieces  [capInitialFrames + capInitialPieces]iframe
	rebuilt [capInitialFrames]iframe
	src     [capInitialFrames + capInitialPieces]uint8 // the CRYPTO frame each of split's pieces came from
	layout  [capInitialFrames]wireLayout               // how QUIC wrote each frame parseFrames found
	cuts    [capInitialPieces]int
	ack     [capACKFrame]byte
	decoy   [capInitialDecoys][capDecoySize]byte
	stream  [capWire]byte
	pos     [capWire]int
}

// wireLayout is how QUIC wrote a frame: the PADDING before it and, for
// CRYPTO, its varint widths. quic.initial rules start from it, so a tree
// that changes nothing sends the Initial as QUIC wrote it; initial's own
// plan doesn't use it.
type wireLayout struct {
	pad    int
	ow, lw uint8
}

type iframe struct {
	kind   byte // 0x01 PING, 0x06 CRYPTO, other: copied verbatim
	off    int  // CRYPTO: stream offset
	data   []byte
	ow, lw uint8 // CRYPTO: Offset and Length varint widths; 0 is minimal
	pad    int   // quic.initial rules: the PADDING before it
	decoy  int8  // quic.initial rules: 1 + the decoy buffer it uses, or 0 for no decoy
}

// rewriteInitial returns pkt with its leading client Initial packet
// rewritten, or pkt itself when it isn't one the engine can rewrite. Short
// header packets, which are nearly all of them, return after one byte test.
// A rewritten packet lives in the next free buffer of out, so a Batch entry
// never aliases the flow's scratch space, which the next Initial reuses.
func (f *flow) rewriteInitial(out *Batch, pkt []byte) []byte {
	version, ok := clientInitial(pkt)
	if !ok {
		return pkt
	}
	if f.ini == nil {
		f.ini = new(initialState)
	}
	f.ini.tagK = f.k
	n, ok := f.ini.rewrite(f.p.init, version, pkt, f.rng, f.peer.seed)
	if !ok {
		return pkt
	}
	b := out.claim()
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
	// The packet must fit the scratch buffers too: a server's caller may
	// read into a buffer larger than any QUIC datagram.
	if length > uint64(len(p)-o) || length < 20 || o+int(length) > capWire {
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
	n, pad := 0, 0
	for i := 0; i < len(pt); {
		t := pt[i]
		start := i
		i++
		var fr iframe
		var ow, lw int
		switch t {
		case 0x00:
			pad++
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
			i, ow = i+m, m
			l, m, ok := readVarint(pt, i)
			if !ok {
				return 0, false
			}
			i, lw = i+m, m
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
		s.layout[n] = wireLayout{pad: pad, ow: uint8(ow), lw: uint8(lw)}
		n, pad = n+1, 0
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
		return 1 + max(int(fr.ow), varintLen(fr.off)) + max(int(fr.lw), varintLen(len(fr.data))) + len(fr.data)
	}
	return len(fr.data)
}

// appendVarintWidth appends v as a varint of at least w bytes.
func appendVarintWidth(b []byte, v, w int) []byte {
	w = max(w, varintLen(v))
	n := len(b)
	b = append(b, make([]byte, w)...)
	putVarintWidth(b[n:], v)
	return b
}

func (fr *iframe) appendTo(b []byte) []byte {
	switch fr.kind {
	case 0x01:
		return append(b, 0x01)
	case 0x06:
		b = append(b, 0x06)
		b = appendVarintWidth(b, fr.off, int(fr.ow))
		b = appendVarintWidth(b, len(fr.data), int(fr.lw))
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
	o, ok := s.open(version, pkt, c.growth)
	if !ok {
		return 0, false
	}
	s.dcid = o.h.dcid
	var items []iframe
	need := 0
	// The full plan first. If it is valid but doesn't fit and the spec has
	// engine operations, the one without extra CRYPTO cuts and PINGs, which
	// keeps them; without engine operations that plan would change nothing.
	// A full plan that fails for any other reason (too few cut positions,
	// the frame cap) leaves the packet alone.
	// The fallback replays the full plan's draws, so it keeps the very
	// engine operations the full plan chose rather than drawing new ones.
	saved := *r
	for _, full := range []bool{true, false} {
		if !full && !c.engine {
			break
		}
		if !full {
			*r = saved
		}
		items, ok = s.plan(c, s.frames[:o.nf], r, seed, full)
		if !ok {
			break
		}
		if need, ok = fitWidths(items, o.room); ok {
			break
		}
	}
	if !ok {
		// Too little PADDING to spare: send the packet as QUIC wrote it.
		return 0, false
	}
	return s.seal(&o, items, need, c.reserved, pkt)
}

// openedInitial is a decrypted client Initial: its header with protection
// removed, its keys and packet number, and the room its frames may fill.
type openedInitial struct {
	h     initialHeader
	keys  *initialKeys
	hdr   []byte
	pt    []byte
	pn    uint64
	pnLen int
	nf    int // frames parsed into s.frames
	room  int
}

// open decrypts the Initial at the start of pkt and parses its frames into
// s.frames. growth is what QUIC was asked to leave room for.
func (s *initialState) open(version uint32, pkt []byte, growth int) (o openedInitial, ok bool) {
	h, ok := parseInitialHeader(pkt)
	if !ok || len(pkt) > capWire-growth {
		return o, false
	}
	keys, err := newInitialKeys(version, h.dcid)
	if err != nil {
		return o, false
	}
	// Work on a copy: open removes header protection in place.
	hdr := s.out[:h.end]
	copy(hdr, pkt[:h.end])
	pt, pnLen, ok := keys.open(hdr, h, s.pt[:])
	if !ok {
		return o, false
	}
	var pn uint64
	for _, b := range hdr[h.pnOff : h.pnOff+pnLen] {
		pn = pn<<8 | uint64(b)
	}
	nf, ok := s.parseFrames(pt)
	if !ok || overlapping(s.frames[:nf]) {
		return o, false
	}
	// Growth is reserved out of the initial packet size QUIC is told to
	// use (§6). A stack that ignores the hint, like Chrome parroting with
	// its fixed 1250 bytes, gets no growth past 1232: the rewrite then
	// spends only PADDING.
	room := len(pt) + min(growth, max(0, capPaddedNoDF-len(pkt)))
	return openedInitial{h: h, keys: keys, hdr: hdr, pt: pt, pn: pn, pnLen: pnLen, nf: nf, room: room}, true
}

// fitWidths returns the bytes items need, after dropping varint widths
// latest frame first until they fit room: QUIC may have cut the
// ClientHello into more CRYPTO frames than the growth bound counts, so
// later frames keep minimal varints rather than stop the rewrite. It
// reports false when they don't fit even then.
func fitWidths(items []iframe, room int) (int, bool) {
	need := 0
	for i := range items {
		need += items[i].size()
	}
	for i := len(items) - 1; i >= 0 && need > room; i-- {
		if items[i].kind == 0x06 && (items[i].ow != 0 || items[i].lw != 0) {
			need -= items[i].size()
			items[i].ow, items[i].lw = 0, 0
			need += items[i].size()
		}
	}
	return need, need <= room
}

// seal writes items, with the PADDING drawn in s.pads before each, as the
// new payload of o and seals it into s.out, followed by whatever pkt
// coalesced after the Initial. PADDING draws are trimmed to the room the
// frames leave, earliest first, so placed PADDING never stops a rewrite.
func (s *initialState) seal(o *openedInitial, items []iframe, need int, reserved byte, pkt []byte) (int, bool) {
	for i := range items {
		s.pads[i] = min(s.pads[i], o.room-need)
		need += s.pads[i]
	}
	newLen := max(need, len(o.pt))
	if newLen > len(s.np) {
		return 0, false
	}
	np := s.np[:0]
	for i := range items {
		np = append(np, s.zeros[:s.pads[i]]...)
		np = items[i].appendTo(np)
	}
	for len(np) < newLen {
		np = append(np, 0)
	}

	// Rebuild the header with the new Length, keeping the varint's width.
	h, pnLen := &o.h, o.pnLen
	length := pnLen + newLen + o.keys.aead.Overhead()
	if varintLen(length) > h.lenLen {
		return 0, false
	}
	hb := s.hdr[:]
	if h.pnOff+pnLen > len(hb) {
		return 0, false
	}
	nh := copy(hb[:], o.hdr[:h.lenOff])
	if reserved != 0 {
		hb[0] = hb[0]&^0x0c | reserved<<2
	}
	putVarintWidth(hb[nh:nh+h.lenLen], length)
	nh += h.lenLen
	nh += copy(hb[nh:], o.hdr[h.pnOff:h.pnOff+pnLen])

	n := o.keys.seal(s.out[:], hb[:nh], pnLen, o.pn, np)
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

// plan returns the frames to send, in this order: a fake ACK, the
// packet's other frames, decoys placed first, the CRYPTO pieces with PINGs
// scattered among them, and decoys placed last. Without full it adds no
// extra CRYPTO cuts and no PINGs. Either way it fails, so the packet goes out
// as QUIC wrote it, rather than send fewer pieces or PINGs than that shape
// calls for. Decoys follow DESIGN §3.4: only in the packet carrying the
// ClientHello's header, past its end and clear of each other, and one that
// then runs past the crypto stream's cap is left out.
func (s *initialState) plan(c *initialCfg, frames []iframe, r *prng, seed uint64, full bool) ([]iframe, bool) {
	clear(s.pads[:])
	items := s.items[:0]
	if c.ackLargest != nil {
		items = append(items, s.fakeACK(c.ackLargest, c.ackRanges, r, seed))
	}
	crypto := s.crypto[:0]
	for _, fr := range frames {
		if fr.kind == 0x06 {
			crypto = append(crypto, fr)
		} else {
			items = append(items, fr)
		}
	}
	// Decoys go only into the Initial carrying the ClientHello's header,
	// at or past the ClientHello's end, which is where the normalizer looks
	// for them. One that no longer fits the crypto stream is left out.
	var last []iframe
	end, first := helloEnd(crypto)
	var spans [capInitialDecoys][2]int
	placed := spans[:0]
	for i := range c.decoys {
		if !first || carriesPastHello(crypto, end) {
			break
		}
		d, ok := placeDecoy(s.decoyFrame(i, &c.decoys[i], r, seed), end, placed)
		if !ok {
			continue
		}
		s.tagDecoy(&d, &c.decoys[i])
		placed = append(placed, [2]int{d.off, d.off + len(d.data)})
		if c.decoys[i].last {
			last = append(last, d)
		} else {
			items = append(items, d)
		}
	}
	lead := len(items)
	pieces := crypto
	if full {
		var ok bool
		if pieces, ok = s.split(c.pieces, c.splitSNI, false, crypto, r, seed); !ok {
			return nil, false
		}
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
	if len(items)+len(pieces)+len(last) > capInitialFrames {
		return nil, false
	}
	items = append(items, pieces...)
	if c.ping != nil && full {
		k := int(c.ping.sample(r, seed))
		if len(items)+len(last)+k > capInitialFrames {
			return nil, false
		}
		for ; k > 0; k-- {
			at := lead + int(r.Uint64()%uint64(len(items)-lead+1))
			items = append(items, iframe{})
			copy(items[at+1:], items[at:])
			items[at] = iframe{kind: 0x01}
		}
	}
	items = append(items, last...)
	if !full {
		return items, true
	}
	// Varint widths and PADDING placement are client_only shaping, like
	// cuts and PINGs, so the engine fallback leaves them out too.
	if c.offWidth != nil || c.lenWidth != nil {
		for i := range items {
			if items[i].kind != 0x06 {
				continue
			}
			if c.offWidth != nil {
				items[i].ow = uint8(roundWidth(int(c.offWidth.sample(r, seed))))
			}
			if c.lenWidth != nil {
				items[i].lw = uint8(roundWidth(int(c.lenWidth.sample(r, seed))))
			}
		}
	}
	if c.padLead != nil || c.padGap != nil {
		for i := range items {
			switch {
			case i == 0 && c.padLead != nil:
				s.pads[i] = int(c.padLead.sample(r, seed))
			case i > 0 && c.padGap != nil:
				s.pads[i] = int(c.padGap.sample(r, seed))
			}
		}
	}
	return items, true
}

// placeDecoy moves a decoy past the ClientHello's end and past the decoys
// already placed, since no QUIC stack sends overlapping CRYPTO data. It
// reports false when the decoy then runs past the crypto stream's cap, so
// it is left out.
func placeDecoy(d iframe, end int, placed [][2]int) (iframe, bool) {
	d.off = max(d.off, end)
	for moved := true; moved; {
		moved = false
		for _, p := range placed {
			if d.off < p[1] && p[0] < d.off+len(d.data) {
				d.off, moved = p[1], true
			}
		}
	}
	return d, d.off+len(d.data) <= maxCryptoOffset
}

// carriesPastHello reports whether frames already carry CRYPTO data at or
// past the ClientHello's end: a second ClientHello, which a retransmission
// can pack beside the first. Such a packet gets no decoys.
func carriesPastHello(frames []iframe, end int) bool {
	for _, fr := range frames {
		if fr.kind == 0x06 && fr.decoy == 0 && fr.off+len(fr.data) > end {
			return true
		}
	}
	return false
}

// decoyTag is a decoy's keyed tag, over its connection ID, offset and
// length. A decoy below decoyOffsetMin carries it, so the normalizer can
// tell it from a second ClientHello, which a stateless rule can't do by
// offset alone.
func decoyTag(k *keys, dcid []byte, off, n int) uint64 {
	var a [64]byte
	x := append(append(a[:0], "glamour decoy "...), dcid...)
	var b [8]byte
	binary.BigEndian.PutUint32(b[:4], uint32(off))
	binary.BigEndian.PutUint32(b[4:], uint32(n))
	return siphash24(k.decoyK0, k.decoyK1, x, b[:])
}

// decoyTagAt is where a decoy's tag goes: the start of random content, or
// the start of a decoy ClientHello's 32-byte random.
func decoyTagAt(hello bool) int {
	if hello {
		return 6
	}
	return 0
}

// tagDecoy writes the tag into a placed decoy below decoyOffsetMin; one at
// or above it needs none.
func (s *initialState) tagDecoy(d *iframe, cfg *decoyCfg) {
	if d.off >= decoyOffsetMin {
		return
	}
	at := decoyTagAt(cfg.hello != nil)
	binary.BigEndian.PutUint64(d.data[at:], decoyTag(s.tagK, s.dcid, d.off, len(d.data)))
}

// taggedDecoy reports whether content at off carries a decoy's tag, at
// either place decoyTagAt puts it.
func (s *initialState) taggedDecoy(off int, content []byte) bool {
	if s.tagK == nil {
		return false
	}
	t := decoyTag(s.tagK, s.dcid, off, len(content))
	for _, at := range []int{decoyTagAt(false), decoyTagAt(true)} {
		if len(content) >= at+8 && binary.BigEndian.Uint64(content[at:]) == t {
			return true
		}
	}
	return false
}

// fakeACK builds an ACK frame for packets the server never sent: Largest
// Acknowledged at least fakeACKMin, then small ranges below it.
func (s *initialState) fakeACK(largest, ranges *dist, r *prng, seed uint64) iframe {
	b := append(s.ack[:0], 0x02)
	b = appendVarint(b, int(largest.sample(r, seed)))
	b = append(b, 0) // ACK Delay
	n := 0
	if ranges != nil {
		n = int(ranges.sample(r, seed))
	}
	b = append(b, byte(n))             // ACK Range Count
	b = append(b, byte(r.Uint64()%32)) // First ACK Range
	for range n {
		b = append(b, byte(r.Uint64()%32), byte(r.Uint64()%32)) // Gap, ACK Range Length
	}
	return iframe{kind: 0x02, data: b}
}

// helloEnd returns the stream offset where the ClientHello ends, when the
// CRYPTO frames carry its 4-byte handshake header.
func helloEnd(crypto []iframe) (int, bool) {
	var h [4]byte
	var seen int
	for _, fr := range crypto {
		if fr.kind != 0x06 {
			continue
		}
		for j := 0; j < len(fr.data) && fr.off+j < len(h); j++ {
			if fr.off+j >= 0 {
				h[fr.off+j] = fr.data[j]
				seen |= 1 << (fr.off + j)
			}
		}
	}
	if seen != 0xf || h[0] != 0x01 {
		return 0, false
	}
	return 4 + (int(h[1])<<16 | int(h[2])<<8 | int(h[3])), true
}

func (s *initialState) decoyFrame(i int, d *decoyCfg, r *prng, seed uint64) iframe {
	var b []byte
	if d.hello != nil {
		b = s.decoy[i][:len(d.hello)]
		copy(b, d.hello)
		r.fill(b[6:38])
	} else {
		b = s.decoy[i][:d.size.sample(r, seed)]
		if d.zero {
			clear(b)
		} else {
			r.fill(b)
		}
	}
	return iframe{kind: 0x06, off: int(d.offset.sample(r, seed)), data: b}
}

// split cuts the CRYPTO frames into at least the drawn number of pieces.
// It fails when the data has too few cut positions to get there.
func (s *initialState) split(pieces *dist, splitSNI, skipBoundary bool, crypto []iframe, r *prng, seed uint64) ([]iframe, bool) {
	if pieces == nil || len(crypto) == 0 {
		return crypto, true
	}
	want := int(pieces.sample(r, seed))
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
	if splitSNI {
		if lo, hi, ok := s.findSNI(crypto); ok && hi-lo >= 2 {
			// findSNI accepts a name across two frames that sit next to
			// each other in the stream. A cut on their boundary makes an
			// empty frame; the name is already cut there, so rules skip it.
			// initial keeps it, so its specs keep sending the same bytes.
			if cut := lo + 1 + int(r.Uint64()%uint64(hi-lo-1)); !skipBoundary || !boundary(crypto, cut) {
				cuts = append(cuts, cut)
			}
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
	for j, fr := range crypto {
		start := 0
		for ci < len(cuts) && cuts[ci] < base+len(fr.data) {
			at := cuts[ci] - base
			s.src[len(out)] = uint8(j)
			out = append(out, iframe{kind: 0x06, off: fr.off + start, data: fr.data[start:at]})
			start = at
			ci++
		}
		s.src[len(out)] = uint8(j)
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

// normalize undoes the engine-class operations in a client Initial at the
// start of d, in place, so a stock QUIC stack accepts it: fake ACKs and
// decoy CRYPTO frames become PADDING of the same length, and the reserved
// bits are cleared. The packet keeps its length, so neither the Length
// field nor the datagram size changes. It needs no state, because the
// compiler bounds what a client sends (fakeACKMin) and the client puts
// decoys only into the packet carrying the ClientHello's header, past its
// end; so CRYPTO frames are stripped only from such a packet, at or past
// the end that header gives, and only at decoyOffsetMin or more or with a
// decoy's tag (decoyTag). A real packet can hold CRYPTO data past that end:
// after a HelloRetryRequest the second ClientHello continues the stream
// from there, and a retransmission can pack it beside the first one's
// header, but below decoyOffsetMin it carries no tag, so it is kept. It
// reports whether it changed anything. A packet it can't parse is left
// for QUIC to judge.
func (s *initialState) normalize(d []byte) bool {
	version, ok := longHeaderVersion(d)
	if !ok {
		return false
	}
	initialType, _, ok := packetTypes(version)
	if !ok || longPacketType(d[0]) != initialType {
		return false
	}
	h, ok := parseInitialHeader(d)
	if !ok {
		return false
	}
	keys, err := newInitialKeys(version, h.dcid)
	if err != nil {
		return false
	}
	hdr := s.out[:h.end]
	copy(hdr, d[:h.end])
	pt, pnLen, ok := keys.open(hdr, h, s.pt[:])
	if !ok {
		return false
	}
	changed := hdr[0]&0x0c != 0
	// CRYPTO frames that may hold the ClientHello's header, and those far
	// enough out to be decoys; which decoys to strip depends on the header.
	heads, cand := s.crypto[:0], s.items[:0]
	for i := 0; i < len(pt); {
		start := i
		t := pt[i]
		i++
		switch t {
		case 0x00, 0x01:
		case 0x02, 0x03:
			largest, _, ok := readVarint(pt, i)
			cnt, ok2 := ackRangeCount(pt, i)
			if !ok || !ok2 {
				return false
			}
			n := 4 + 2*int(cnt)
			if t == 0x03 {
				n += 3
			}
			if i, ok = skipVarints(pt, i, n); !ok {
				return false
			}
			if largest >= fakeACKMin {
				clear(pt[start:i])
				changed = true
			}
		case 0x06:
			off, m, ok := readVarint(pt, i)
			if !ok {
				return false
			}
			l, m2, ok := readVarint(pt, i+m)
			if !ok || l > uint64(len(pt)-i-m-m2) {
				return false
			}
			data := pt[i+m+m2 : i+m+m2+int(l)]
			i += m + m2 + int(l)
			switch {
			case off < 4:
				if len(heads) == cap(heads) {
					return false
				}
				heads = append(heads, iframe{kind: 0x06, off: int(off), data: data})
			default:
				// Any frame past the header may be a decoy; which ones are
				// depends on where the header says the ClientHello ends.
				// data is the whole frame, which stripping clears, and pad
				// where its content starts, which a tag check reads.
				if len(cand) == cap(cand) {
					return false
				}
				cand = append(cand, iframe{off: int(off), data: pt[start:i], pad: i - int(l) - start})
			}
		case 0x1c:
			var ok bool
			if i, ok = skipVarints(pt, i, 2); !ok {
				return false
			}
			rl, m, ok := readVarint(pt, i)
			if !ok || rl > uint64(len(pt)-i-m) {
				return false
			}
			i += m + int(rl)
		default:
			return false
		}
	}
	// A frame at or past the ClientHello's end is a decoy if it is at
	// decoyOffsetMin or more, or if it carries a decoy's tag: a
	// retransmission can pack a second ClientHello, which follows the
	// first, beside its header (§17.5). Only the first rule is untagged; it
	// would strip a second ClientHello's bytes only if the two together
	// passed 8 KiB.
	if end, ok := helloEnd(heads); ok {
		s.dcid = h.dcid
		for _, c := range cand {
			if c.off >= end && (c.off >= decoyOffsetMin || s.taggedDecoy(c.off, c.data[c.pad:])) {
				clear(c.data)
				changed = true
			}
		}
	}
	if !changed {
		return false
	}
	hdr[0] &^= 0x0c
	var pn uint64
	for _, b := range hdr[h.pnOff : h.pnOff+pnLen] {
		pn = pn<<8 | uint64(b)
	}
	if n := keys.seal(s.np[:], hdr[:h.pnOff+pnLen], pnLen, pn, pt); n != h.end {
		return false
	}
	copy(d, s.np[:h.end])
	return true
}
