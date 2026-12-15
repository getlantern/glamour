// Package glamour is a declarative packet-shaping engine for QUIC transports.
//
// A spec, written in JSON, says how datagrams should look on the wire:
// datagrams to inject around QUIC's own (preludes), and stages that frame
// each QUIC datagram (headers, padding, fragmentation and a keystream). A
// spec compiles once into an immutable [Program], which checks every bound
// the engine relies on: overhead, injected bytes, reply sizes and per-peer
// state. A Program wraps a net.Conn (client) or net.PacketConn (server or
// P2P peer), and implements warren's hy2.Shaper through [Shaper].
//
// See DESIGN.md in the repository for the model and its rationale.
package glamour

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Spec is a parsed but not yet validated shaping spec. Compile validates it.
type Spec struct {
	Shaping int           `json:"shaping"`
	Name    string        `json:"name,omitempty"`
	Key     *KeySpec      `json:"key,omitempty"`
	Outer   string        `json:"outer,omitempty"`
	Prelude []PreludeRule `json:"prelude,omitempty"`
	Framing *FramingSpec  `json:"framing,omitempty"`
	// Initial rewrites the frames of the client's QUIC Initials (§3.4).
	Initial *InitialSpec `json:"initial,omitempty"`
	// Rules are Geneva-style rules: a trigger and an action tree (§17.2).
	Rules []RuleSpec `json:"rules,omitempty"`
	// Defs name step lists that rules expand with a use step (§17.3).
	// Compile expands them before hashing, so CanonicalJSON holds neither
	// defs nor use, and the spec a client is sent is the expanded one.
	Defs   map[string]DefSpec `json:"defs,omitempty"`
	Limits *LimitsSpec        `json:"limits,omitempty"`
	// Transport carries the hysteria2 and QUIC knobs (§3.3).
	Transport *TransportSpec `json:"transport,omitempty"`
	// Stream describes a TCP stream's whole wire image: opening flights,
	// record framing and a scripted opening (§18).
	Stream *StreamSpec     `json:"stream,omitempty"`
	Expect *ExpectSpec     `json:"expect,omitempty"`
	Test   json.RawMessage `json:"test,omitempty"`
}

// KeySpec says how the engine derives its keys from the shared secret.
type KeySpec struct {
	// KDF is "raw" (the secret as is), "sha256-prefix" (SHA-256 of info
	// followed by the secret) or "hkdf-sha256".
	KDF  string `json:"kdf"`
	Info string `json:"info,omitempty"`
}

// PreludeRule injects datagrams around QUIC's own (§3.1).
type PreludeRule struct {
	When         Trigger     `json:"when"`
	Count        *Dist       `json:"count,omitempty"`
	GapMS        *Dist       `json:"gap_ms,omitempty"`
	Size         *Dist       `json:"size,omitempty"`
	SizeFallback int         `json:"size_fallback,omitempty"`
	Content      ContentSpec `json:"content"`
	Set          []BitEdit   `json:"set,omitempty"`
}

// Trigger is when a prelude rule fires: a string ("flow_start",
// "client_hello") or an object with one of the other forms.
type Trigger struct {
	Kind          string // flow_start, client_hello, every_packets, after_idle_ms, periodic_ms
	Every         *Dist
	AfterIdleMS   *Dist
	PeriodicMS    *Dist
	WhileActiveMS int
}

func (t Trigger) MarshalJSON() ([]byte, error) {
	switch t.Kind {
	case "every_packets":
		return json.Marshal(map[string]any{"every_packets": t.Every})
	case "after_idle_ms":
		return json.Marshal(map[string]any{"after_idle_ms": t.AfterIdleMS})
	case "periodic_ms":
		return json.Marshal(map[string]any{"periodic_ms": t.PeriodicMS, "while_active_ms": t.WhileActiveMS})
	}
	return json.Marshal(t.Kind)
}

func (t *Trigger) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		t.Kind = s
		return nil
	}
	var o struct {
		EveryPackets  *Dist `json:"every_packets"`
		AfterIdleMS   *Dist `json:"after_idle_ms"`
		PeriodicMS    *Dist `json:"periodic_ms"`
		WhileActiveMS int   `json:"while_active_ms"`
	}
	if err := strictUnmarshal(b, &o); err != nil {
		return fmt.Errorf("when: %w", err)
	}
	n := 0
	if o.EveryPackets != nil {
		t.Kind, t.Every = "every_packets", o.EveryPackets
		n++
	}
	if o.AfterIdleMS != nil {
		t.Kind, t.AfterIdleMS = "after_idle_ms", o.AfterIdleMS
		n++
	}
	if o.PeriodicMS != nil {
		t.Kind, t.PeriodicMS = "periodic_ms", o.PeriodicMS
		n++
	}
	if n != 1 {
		return errors.New("when: object must have exactly one of every_packets, after_idle_ms, periodic_ms")
	}
	if o.WhileActiveMS != 0 && t.Kind != "periodic_ms" {
		return errors.New("when: while_active_ms only applies to periodic_ms")
	}
	t.WhileActiveMS = o.WhileActiveMS
	return nil
}

// ContentSpec is what a prelude datagram contains. Exactly one field is set.
type ContentSpec struct {
	Random             *struct{}           `json:"random,omitempty"`
	Hex                *string             `json:"hex,omitempty"`
	Template           []FieldSpec         `json:"template,omitempty"`
	QUICInvalidInitial *InvalidInitialSpec `json:"quic_invalid_initial,omitempty"`
	DNSQuery           *DNSQuerySpec       `json:"dns_query,omitempty"`
	STUNBindingRequest *struct{}           `json:"stun_binding_request,omitempty"`
	UTPSyn             *struct{}           `json:"utp_syn,omitempty"`
}

// InvalidInitialSpec is the port of outline-sdk quicprelude's invalidInitial.
type InvalidInitialSpec struct {
	// Version is "reserved_random", "draft_random" or a fixed hex codepoint
	// such as "0x6b3343cf".
	Version string `json:"version"`
	DCIDLen int    `json:"dcid_len"`
	SCIDLen int    `json:"scid_len"`
}

// DNSQuerySpec is a DNS query for one of names, chosen per datagram.
type DNSQuerySpec struct {
	Names []string        `json:"names"`
	QType json.RawMessage `json:"qtype,omitempty"`
}

// BitEdit changes one byte after the content is generated.
type BitEdit struct {
	Byte int  `json:"byte"`
	Or   *int `json:"or,omitempty"`
	And  *int `json:"and,omitempty"`
	Xor  *int `json:"xor,omitempty"`
}

// RuleSpec is one rule (§17.2): when it fires, and the steps it applies to
// the unit it fires on.
type RuleSpec struct {
	On OnSpec     `json:"on"`
	Do []StepSpec `json:"do"`
}

// OnSpec is a rule's trigger: a unit with predicates, or the periodic_ms
// timer event, which carries no unit.
type OnSpec struct {
	// Unit is the protocol unit the rule sees: "quic.datagram",
	// "quic.initial", "dns.query" or "tls.client_hello".
	Unit string `json:"unit,omitempty"`
	// Dir is "out", from client to server. "in" is reserved.
	Dir   string     `json:"dir,omitempty"`
	Where *WhereSpec `json:"where,omitempty"`
	// PeriodicMS names the timer event instead of a unit, with
	// WhileActiveMS as in a periodic prelude (§3.1).
	PeriodicMS    *Dist `json:"periodic_ms,omitempty"`
	WhileActiveMS int   `json:"while_active_ms,omitempty"`
	// P is the percent chance the rule fires on a matching unit, 0–100.
	// Absent means always.
	P *Dist `json:"p,omitempty"`
}

// WhereSpec holds a trigger's predicates; a unit must meet all of them.
type WhereSpec struct {
	// FlowStart matches the flow's first unit.
	FlowStart bool `json:"flow_start,omitempty"`
	// ClientHello matches a datagram that may carry a ClientHello (§3.1).
	ClientHello bool `json:"client_hello,omitempty"`
	// EveryPackets matches every n-th unit, n drawn after each match.
	EveryPackets *Dist `json:"every_packets,omitempty"`
	// AfterIdleMS matches the unit that resumes a flow idle this long.
	AfterIdleMS *Dist `json:"after_idle_ms,omitempty"`
	// Nth matches units whose 1-based position in the flow is in range,
	// counting units of the rule's kind that QUIC wrote.
	Nth *Span `json:"nth,omitempty"`
	// Carries "client_hello" matches a quic.initial unit holding the
	// ClientHello's complete 4-byte header at stream offset 0.
	Carries string `json:"carries,omitempty"`
}

// Span is an inclusive integer range, written as a number or [lo, hi].
type Span [2]int64

func (s Span) MarshalJSON() ([]byte, error) { return json.Marshal([2]int64(s)) }

func (s *Span) UnmarshalJSON(b []byte) error {
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		*s = Span{n, n}
		return nil
	}
	var r []int64
	if err := json.Unmarshal(b, &r); err != nil || len(r) != 2 {
		return errors.New("want a number or [lo, hi]")
	}
	*s = Span{r[0], r[1]}
	return nil
}

// StepSpec is one step of an action tree: exactly one action, plus, for a
// branching action, a step list per output.
type StepSpec struct {
	Inject    *InjectSpec  `json:"inject,omitempty"`
	Duplicate *struct{}    `json:"duplicate,omitempty"`
	Drop      *struct{}    `json:"drop,omitempty"`
	Delay     *DelaySpec   `json:"delay,omitempty"`
	Choose    []ChoiceSpec `json:"choose,omitempty"`
	// Split, Reorder, Insert, Pad, Encode and Tamper change a quic.initial
	// unit's frames or header. Insert, Pad, Encode and Tamper also act on a
	// dns.query unit: its records, trailing bytes, question name and header
	// (§17.6). Split reframes a tls.client_hello unit into records.
	Split   *SplitSpec   `json:"split,omitempty"`
	Reorder *ReorderSpec `json:"reorder,omitempty"`
	Insert  *InsertSpec  `json:"insert,omitempty"`
	Pad     *PlaceSpec   `json:"pad,omitempty"`
	Encode  *EncodeSpec  `json:"encode,omitempty"`
	Tamper  *TamperSpec  `json:"tamper,omitempty"`
	// Segment cuts a tls.client_hello unit into TCP writes (§17.6).
	Segment *SegmentSpec `json:"segment,omitempty"`
	// Branches are the step lists for a duplicate's outputs, the original
	// first. The last list also serves any outputs beyond those listed.
	Branches [][]StepSpec `json:"branches,omitempty"`
	// Use names a def to expand in this step's place, with With setting
	// its params; a use step has no action of its own.
	Use  string          `json:"use,omitempty"`
	With map[string]Dist `json:"with,omitempty"`
}

// DefSpec is a named step list. Params declares each parameter with its
// default; the body writes {"param": "name"} wherever a distribution goes.
type DefSpec struct {
	Params map[string]Dist `json:"params,omitempty"`
	Do     []StepSpec      `json:"do"`
}

// InjectSpec sends extra units built like a prelude's datagrams (§3.1),
// before or after the unit.
type InjectSpec struct {
	// At is "before" (the default) or "after".
	At           string      `json:"at,omitempty"`
	Count        *Dist       `json:"count,omitempty"`
	GapMS        *Dist       `json:"gap_ms,omitempty"`
	Size         *Dist       `json:"size,omitempty"`
	SizeFallback int         `json:"size_fallback,omitempty"`
	Content      ContentSpec `json:"content"`
	Set          []BitEdit   `json:"set,omitempty"`
}

// SplitSpec cuts the CRYPTO data of a quic.initial unit into frames, or a
// tls.client_hello unit into TLS records.
type SplitSpec struct {
	// Field is "crypto" on quic.initial, or "records" on tls.client_hello,
	// which reframes the ClientHello into Pieces TLS records, 2–8.
	Field string `json:"field"`
	// Pieces, on tls.client_hello, is how many records the ClientHello is
	// reframed into, 2–8, replacing the stack's own record boundaries.
	// On quic.initial it is how many CRYPTO frames the data ends up in, 1–8. The
	// frames already there count, so a split never merges them; when they
	// already reach the draw, an SNI cut that lands inside a frame still
	// adds one more. Each piece keeps its frame's varint widths, which start
	// as QUIC wrote them. A unit with no CRYPTO frames can't be split, so
	// the tree doesn't apply.
	Pieces *Dist `json:"pieces"`
	// At lists symbolic cut positions: "tls.sni.middle" puts one cut inside
	// the ClientHello's server_name when this unit carries it; on
	// tls.client_hello also "tls.sni.start" (before the SNI extension) and
	// "tls.extensions.start" (before the extensions' length).
	At []string `json:"at,omitempty"`
}

// SegmentSpec cuts a tls.client_hello unit, after any split, into Pieces
// TCP writes, 2–16, at At's named positions where the ClientHello has them
// and random others for the rest, waiting DelayMS between writes.
type SegmentSpec struct {
	Pieces  *Dist    `json:"pieces"`
	At      []string `json:"at,omitempty"`
	DelayMS *Dist    `json:"delay_ms,omitempty"`
}

// ReorderSpec reorders a quic.initial unit's frames.
type ReorderSpec struct {
	// Field is "crypto" (the CRYPTO frames, among the positions they hold)
	// or "frames" (every frame).
	Field string `json:"field"`
	// Order is keep, reverse or shuffle.
	Order string `json:"order"`
}

// InsertSpec adds frames to a quic.initial unit.
type InsertSpec struct {
	// Frame is "ping", or, engine class, "ack" (a fake ACK the server's
	// normalizer strips) or "crypto" (a decoy CRYPTO frame past the
	// ClientHello, likewise stripped).
	Frame string `json:"frame,omitempty"`
	// Count is how many PINGs to insert, 0–4. Absent means 1. An ack or
	// crypto insert adds one frame.
	Count *Dist `json:"count,omitempty"`
	// At is random, start, end, before_crypto or after_crypto. PINGs
	// default to random, an ACK to start and a decoy to before_crypto.
	At string `json:"at,omitempty"`
	// Largest and Ranges are an ack's Largest Acknowledged, at least
	// 65536 so the normalizer can tell it from a real ACK, and its extra
	// ranges, 0–4.
	Largest *Dist `json:"largest,omitempty"`
	Ranges  *Dist `json:"ranges,omitempty"`
	// Offset is a decoy's stream offset, 8192 or more, or, at
	// glamour_v1.5, any offset; it moves past the
	// ClientHello's end and past earlier decoys, as initial's do (§3.4).
	// Size (1–1024) and Fill (random or zero) give its content, or
	// ClientHello makes it a minimal ClientHello for that name.
	Offset      *Dist           `json:"offset,omitempty"`
	Size        *Dist           `json:"size,omitempty"`
	Fill        string          `json:"fill,omitempty"`
	ClientHello *DecoyHelloSpec `json:"client_hello,omitempty"`

	// On dns.query (§17.6), Record is "question" or "opt". A question is
	// the query's own name again, as a compression pointer (Copy
	// "pointer") or spelled out (Copy "labels"), or Name, another name;
	// Type and Class default to the query's, and Count is how many, 1–4.
	// An opt is an EDNS0 OPT record: UDPSize (its class), Version, DO,
	// and Options of random content, each a Code and a Size.
	Record  string       `json:"record,omitempty"`
	Copy    string       `json:"copy,omitempty"`
	Name    string       `json:"name,omitempty"`
	Type    *Dist        `json:"type,omitempty"`
	Class   *Dist        `json:"class,omitempty"`
	UDPSize *Dist        `json:"udp_size,omitempty"`
	Version *Dist        `json:"version,omitempty"`
	DO      bool         `json:"do,omitempty"`
	Options []OptionSpec `json:"options,omitempty"`
}

// OptionSpec is one EDNS0 option of random content.
type OptionSpec struct {
	Code *Dist `json:"code"`
	Size *Dist `json:"size,omitempty"`
}

// TamperSpec changes a header field of a quic.initial unit. The only field
// so far is header.reserved_bits, which a real Initial sends as zero, so
// the server's normalizer clears it: engine class.
type TamperSpec struct {
	Field string `json:"field"`
	// Op is set (the default), or or xor.
	Op    string `json:"op,omitempty"`
	Value *Dist  `json:"value"`
}

// PlaceSpec places a quic.initial unit's PADDING among its frames. It is a
// filler: draws trim to the room the frames leave, earliest first. Frames
// start with the PADDING QUIC wrote before them. Each draw replaces the
// PADDING of the frame it goes before, and later steps keep it there: a
// reorder moves it with its frame, an inserted frame or a split's later
// pieces have none until another pad step, and a split's first piece keeps
// its frame's.
type PlaceSpec struct {
	// Lead is how many PADDING bytes go before the frame that is first
	// when the step runs, 0–1024.
	Lead *Dist `json:"lead,omitempty"`
	// Between is how many go before each later frame, drawn per frame.
	Between *Dist `json:"between,omitempty"`
	// Trail, on dns.query, is how many random bytes follow the message.
	Trail *Dist `json:"trail,omitempty"`
}

// EncodeSpec picks the varint widths of a quic.initial unit's CRYPTO
// frames, drawn per frame and rounded up to 1, 2, 4 or 8 bytes. It is a
// filler: widths that don't fit are dropped, latest frame first.
type EncodeSpec struct {
	// Field is "crypto.offset" or "crypto.length", or on dns.query
	// "question.name".
	Field string `json:"field"`
	Width *Dist  `json:"width,omitempty"`
	// On dns.query: Case "random" draws each letter's case (0x20); Chain,
	// 1–16, writes the name as that many compression pointers in a row
	// ending at its labels, after the records, and Via "answer" starts the
	// chain from a synthetic answer record's name.
	Case  string `json:"case,omitempty"`
	Chain *Dist  `json:"chain,omitempty"`
	Via   string `json:"via,omitempty"`
}

// DelaySpec holds a unit a rule created.
type DelaySpec struct {
	MS *Dist `json:"ms"`
}

// ChoiceSpec is one of a choose step's step lists, picked by weight.
type ChoiceSpec struct {
	Weight int64      `json:"weight"`
	Do     []StepSpec `json:"do"`
}

// FramingSpec lists the framing stages, inner (next to QUIC) to outer.
type FramingSpec struct {
	Stages []StageSpec `json:"stages"`
}

// StageSpec is one framing stage. Which kind it is follows from the keys
// present: cipher, fragment, pad (optionally with its own header holding the
// padding length) or header.
type StageSpec struct {
	Header                 []FieldSpec            `json:"header,omitempty"`
	Messages               map[string]MessageSpec `json:"messages,omitempty"`
	ConnID                 *ConnIDSpec            `json:"conn_id,omitempty"`
	Handshake              *HandshakeSpec         `json:"handshake,omitempty"`
	UnauthenticatedReplies string                 `json:"unauthenticated_replies,omitempty"`

	Pad      *PadSpec      `json:"pad,omitempty"`
	Fragment *FragmentSpec `json:"fragment,omitempty"`

	Cipher string   `json:"cipher,omitempty"`
	IV     *IVSpec  `json:"iv,omitempty"`
	Salt   string   `json:"salt,omitempty"`
	Nonce  []string `json:"nonce,omitempty"`
	// NoncePad fills the nonce bytes the named fields don't cover: "key"
	// (key-derived) or "zero" (the default).
	NoncePad string `json:"nonce_pad,omitempty"`
}

// FieldSpec is one header field (§3.2).
type FieldSpec struct {
	Name  string `json:"name,omitempty"`
	Bytes int    `json:"bytes,omitempty"`
	Bits  int    `json:"bits,omitempty"`
	LE    bool   `json:"le,omitempty"`
	Kind  string `json:"kind"`

	Value   *uint64         `json:"value,omitempty"`   // const
	Start   json.RawMessage `json:"start,omitempty"`   // counter: "zero", "random" or a number
	Step    *uint64         `json:"step,omitempty"`    // counter
	Advance string          `json:"advance,omitempty"` // counter: on_send, per_message
	Unit    string          `json:"unit,omitempty"`    // timestamp: us, ms, s
	Epoch   string          `json:"epoch,omitempty"`   // timestamp: engine_start, unix
	Of      string          `json:"of,omitempty"`      // echo, echo_delta: field; length: payload, padding, datagram, rest
	Adjust  int64           `json:"adjust,omitempty"`  // length

	// Inject templates only (§17.3's format language, glamour_v1.6).
	Mask    *uint64  `json:"mask,omitempty"`    // const: the bits value fixes; the rest stay random
	Varint  bool     `json:"varint,omitempty"`  // length: a QUIC variable-length integer of the field's width
	Hex     string   `json:"hex,omitempty"`     // hex: the bytes
	Options []string `json:"options,omitempty"` // choice: byte strings, one drawn per datagram
}

// MessageSpec is one message type carried in the header's message field.
type MessageSpec struct {
	Value   uint64 `json:"value"`
	Payload bool   `json:"payload"`
	// ConnID overrides which connection ID the message carries: "recv" for
	// the sender's own receive ID (uTP's SYN), or "send" (the default).
	ConnID string `json:"conn_id,omitempty"`
}

// ConnIDSpec gives the rules for the conn_id field. Only uTP's scheme and a
// symmetric one are supported.
type ConnIDSpec struct {
	InitiatorRecv string `json:"initiator_recv"`           // "random"
	Send          string `json:"send"`                     // "recv+1" or "recv"
	ResponderSend string `json:"responder_send,omitempty"` // "peer_conn_id"
}

// HandshakeSpec is the control-message state machine. It has no loops: the
// initiator sends a fixed list, and each received message draws at most one
// reply.
type HandshakeSpec struct {
	Initiator []struct {
		Send   string `json:"send"`
		Before string `json:"before"`
	} `json:"initiator,omitempty"`
	Responder []struct {
		On    string `json:"on"`
		Reply string `json:"reply"`
	} `json:"responder,omitempty"`
	// AdoptOn names a message that establishes a peer whose opening message
	// was lost.
	AdoptOn string `json:"adopt_on,omitempty"`
}

// PadSpec pads datagrams to an on-wire size.
type PadSpec struct {
	WireSize    *Dist  `json:"wire_size"`
	Fill        string `json:"fill,omitempty"`         // random (default) or zero
	LengthField string `json:"length_field,omitempty"` // the length-of-padding field; inferred when absent
	After       string `json:"after,omitempty"`        // header (default) or payload
}

// IVSpec builds a counter-mode IV: header bytes, then key-derived or zero
// padding, then a block counter starting at zero.
type IVSpec struct {
	HeaderBytes  Ranges `json:"header_bytes"`
	BlockCounter int    `json:"block_counter"`
	Pad          string `json:"pad,omitempty"` // key or zero (default)
}

// Ranges is a list of half-open [start, end) byte ranges. A single range
// may be written without the outer list.
type Ranges [][2]int

func (r *Ranges) UnmarshalJSON(b []byte) error {
	var one [2]int
	if err := json.Unmarshal(b, &one); err == nil {
		*r = Ranges{one}
		return nil
	}
	var many [][2]int
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("header_bytes: want [start, end] or a list of them")
	}
	*r = many
	return nil
}

// FragmentSpec splits datagrams that match Select into pieces.
type FragmentSpec struct {
	Select     SelectSpec     `json:"select"`
	Count      *Dist          `json:"count"`
	Header     []FieldSpec    `json:"header"`
	Pad        *PadSpec       `json:"pad,omitempty"`
	Reassembly ReassemblySpec `json:"reassembly"`
}

// SelectSpec matches datagrams whose byte at Byte, masked, equals Equals.
type SelectSpec struct {
	Byte   int  `json:"byte"`
	Mask   byte `json:"mask"`
	Equals byte `json:"equals"`
}

// ReassemblySpec bounds fragment reassembly.
type ReassemblySpec struct {
	TTLMS      int `json:"ttl_ms"`
	MaxPerPeer int `json:"max_per_peer"`
	MaxTotal   int `json:"max_total"`
}

// LimitsSpec may tighten the built-in caps, never loosen them.
type LimitsSpec struct {
	MaxOverhead            *int `json:"max_overhead,omitempty"`
	MaxWire                *int `json:"max_wire,omitempty"`
	MaxPreludePerTrigger   *int `json:"max_prelude_per_trigger,omitempty"`
	MaxPreludePerFlow      *int `json:"max_prelude_per_flow,omitempty"`
	MaxPreludeBytesPerFlow *int `json:"max_prelude_bytes_per_flow,omitempty"`
	MaxGapMS               *int `json:"max_gap_ms,omitempty"`
	MinPeriodicMS          *int `json:"min_periodic_ms,omitempty"`
	MaxFragments           *int `json:"max_fragments,omitempty"`
}

// StreamSpec is the stream section (§18.4).
type StreamSpec struct {
	Flights  []FlightSpec    `json:"flights"`
	Opening  []OpeningSpec   `json:"opening,omitempty"`
	Keys     *StreamKeysSpec `json:"keys"`
	Records  *RecordsSpec    `json:"records"`
	Classify *ClassifySpec   `json:"classify"`
}

// FlightSpec is one side's flight of the handshake. After names the field
// of the peer's flights this one waits for; the first flight has none.
type FlightSpec struct {
	By     string            `json:"by"`
	After  string            `json:"after,omitempty"`
	Fields []StreamFieldSpec `json:"fields"`
}

// StreamFieldSpec is one field of a flight: random, tag, terminator or
// record.
type StreamFieldSpec struct {
	Name string `json:"name,omitempty"`
	Kind string `json:"kind"`
	// Bytes is the field's width: fixed, or a distribution for a random
	// field the receiver delimits with until.
	Bytes *Dist `json:"bytes,omitempty"`
	// PRF and Over are a tag's: hmac-sha256, over the named fields of its
	// own side and epoch.
	PRF  string   `json:"prf,omitempty"`
	Over []string `json:"over,omitempty"`
	// Until is "terminator": the receiver finds the field's end by
	// scanning for its side's terminator.
	Until string `json:"until,omitempty"`
	// Empty marks a record with no contents, the only kind a flight holds.
	Empty bool `json:"empty,omitempty"`
}

// OpeningSpec is one entry of the scripted opening: records of these
// content sizes, with random contents, sent before any inner bytes.
// WaitsFor names the side whose previous entry must arrive first.
type OpeningSpec struct {
	By       string `json:"by"`
	WaitsFor string `json:"waits_for,omitempty"`
	Records  []int  `json:"records"`
}

// StreamKeysSpec derives the session keys: HKDF over the spec's key, with
// the named fields as salt, in order.
type StreamKeysSpec struct {
	KDF  string   `json:"kdf"`
	Salt []string `json:"salt"`
	Info string   `json:"info,omitempty"`
}

// RecordsSpec is the record framing: an enciphered length, a header byte,
// and an AEAD over the header and contents.
type RecordsSpec struct {
	Length      RecordLengthSpec `json:"length"`
	Header      RecordHeaderSpec `json:"header"`
	AEAD        string           `json:"aead"`
	MaxContents int              `json:"max_contents"`
}

// RecordLengthSpec is a record's length field.
type RecordLengthSpec struct {
	Bytes  int    `json:"bytes"`
	LE     bool   `json:"le,omitempty"`
	Cipher string `json:"cipher"`
}

// RecordHeaderSpec is a record's header. DecoyBit is the bit that marks a
// decoy, which the receiver drops.
type RecordHeaderSpec struct {
	Bytes    int  `json:"bytes"`
	DecoyBit *int `json:"decoy_bit,omitempty"`
}

// ClassifySpec holds the server's deadlines, the tag's epoch length, and
// the replay cache's size per epoch (§18.6).
type ClassifySpec struct {
	AcceptMS       int `json:"accept_ms"`
	DeadlineMS     int `json:"deadline_ms"`
	EpochS         int `json:"epoch_s"`
	ReplayPerEpoch int `json:"replay_per_epoch"`
}

// ExpectSpec holds assertions the compiler checks.
type ExpectSpec struct {
	Overhead *int   `json:"overhead,omitempty"`
	Class    string `json:"class,omitempty"`
}

// Parse decodes a spec strictly: unknown fields, duplicate keys, trailing
// data and specs over the size cap are errors. It does not validate the
// spec's semantics; Compile does.
func Parse(specJSON []byte) (*Spec, error) {
	if len(specJSON) > capSpecBytes {
		return nil, fmt.Errorf("glamour: spec is %d bytes, over the %d-byte cap", len(specJSON), capSpecBytes)
	}
	if err := checkDuplicateKeys(specJSON); err != nil {
		return nil, fmt.Errorf("glamour: %w", err)
	}
	var s Spec
	if err := strictUnmarshal(specJSON, &s); err != nil {
		return nil, fmt.Errorf("glamour: %w", err)
	}
	if s.Shaping != 1 {
		return nil, fmt.Errorf("glamour: unsupported spec version %d (this build reads version 1)", s.Shaping)
	}
	return &s, nil
}

func strictUnmarshal(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// checkDuplicateKeys rejects objects that repeat a key, and keys that are
// not lowercase snake_case. encoding/json keeps the last of two values and
// matches field names case-insensitively, so "name" and "Name" would
// collapse silently and two readers of one spec could disagree. Message
// names, which the spec author chooses, are exempt from the case rule.
func checkDuplicateKeys(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 32 {
			return errors.New("spec nests too deeply")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				key := k.(string)
				if seen[key] {
					return fmt.Errorf("duplicate key %q", key)
				}
				if !snakeCase(key) {
					return fmt.Errorf("key %q: keys are lowercase snake_case", key)
				}
				seen[key] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		}
		_, err = d.Token() // closing delimiter
		return err
	}
	return walk(0)
}

func snakeCase(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}
