package glamour

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// The dns.query unit (§17.6): a client's own plaintext DNS query, which a
// spec's dns.query rules reshape before it leaves, to slip past an on-path
// injector while the resolver it is sent to still answers. Every change is
// client_only: the receiver is someone else's resolver. The query to shape
// is what a stub resolver writes: one question, an optional EDNS0 OPT
// record, no compression. Anything else passes through unchanged.

const (
	dnsHeaderLen = 12
	dnsTypeOPT   = 41
	// capDNSMessage is the size a shaped query may reach: the classic UDP
	// limit every resolver accepts. A larger one is sent unshaped.
	capDNSMessage = 512
	// capDNSGrowth bounds what a tree adds beyond copies of the query's
	// own name, whose length the compiler can't know; capDNSNameCopies
	// bounds those.
	capDNSGrowth     = 240
	capDNSNameCopies = 2
	capDNSQuestions  = 4  // per insert
	capDNSChain      = 16 // pointers before the name's labels
	capDNSTrail      = 64
	capDNSOptions    = 4
	capDNSOptSize    = 64
	// dnsMaxHops bounds how many pointers the response matcher follows.
	dnsMaxHops = 32
)

// DNS step kinds, in step.dns.
const (
	dnsQuestion = iota
	dnsOPT
	dnsCase
	dnsChain
	dnsTamper
	dnsTrail
)

// DNS header fields a tamper may set.
const (
	dnsFlags = iota
	dnsQDCount
	dnsANCount
	dnsNSCount
	dnsARCount
)

var dnsHeaderFields = map[string]uint8{
	"header.flags": dnsFlags, "header.qdcount": dnsQDCount, "header.ancount": dnsANCount,
	"header.nscount": dnsNSCount, "header.arcount": dnsARCount,
}

// dnsStep is a compiled dns.query action.
type dnsStep struct {
	kind uint8
	// question: copy is copyPointer, copyLabels or copyName (name, in
	// wire labels); qtype and qclass are nil for the query's own.
	copy          uint8
	name          []byte
	qtype, qclass *dist
	count         *dist
	// opt.
	udpSize, version *dist
	do               bool
	options          []dnsOptCfg
	// chain: depth; via an answer record.
	depth *dist
	via   bool
	// tamper.
	field, op uint8
	value     *dist
	// trail: count is the size.
}

type dnsOptCfg struct{ code, size *dist }

const (
	copyPointer = iota
	copyLabels
	copyName
)

// dnsName is a name as written: a pointer to the query's own name wherever
// that lands, the query's own labels spelled out (own, read at write time,
// so a later case step reaches them), or other labels.
type dnsName struct {
	ptr, own bool
	labels   []byte
}

type dnsQ struct {
	name          dnsName
	qtype, qclass uint16
}

// dnsRR is a record: a synthetic answer (whose name starts a chain) or an
// OPT (whose name is the root).
type dnsRR struct {
	typ, class uint16
	ttl        uint32
	rdata      []byte
	chainHead  bool
}

type dnsTamperOp struct {
	field, op uint8
	v         uint16
}

// dnsQuery is a query being reshaped.
type dnsQuery struct {
	id, flags uint16
	qname     []byte // the query's own name, in labels, with its case
	qs        []dnsQ
	an, ar    []dnsRR
	chain     int  // pointers in a row before qname's labels, 0 for none
	via       bool // the chain starts in a synthetic answer's name
	trail     []byte
	tampers   []dnsTamperOp
}

// parseDNSQuery reads a stub resolver's query: a header with QR clear, one
// question with an uncompressed name, no answer or authority records, at
// most one additional record, an OPT, and nothing after.
func parseDNSQuery(b []byte) (*dnsQuery, bool) {
	if len(b) < dnsHeaderLen {
		return nil, false
	}
	q := &dnsQuery{id: binary.BigEndian.Uint16(b), flags: binary.BigEndian.Uint16(b[2:])}
	qd, an, ns, ar := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), binary.BigEndian.Uint16(b[8:]), binary.BigEndian.Uint16(b[10:])
	if q.flags&0x8000 != 0 || qd != 1 || an != 0 || ns != 0 || ar > 1 {
		return nil, false
	}
	off := dnsHeaderLen
	start := off
	for {
		if off >= len(b) {
			return nil, false
		}
		n := int(b[off])
		if n == 0 {
			off++
			break
		}
		if n > 63 || off+1+n > len(b) {
			return nil, false // a pointer, or past the end
		}
		off += 1 + n
	}
	if off-start > 255 || off+4 > len(b) {
		return nil, false
	}
	q.qname = append([]byte(nil), b[start:off]...)
	q.qs = []dnsQ{{qtype: binary.BigEndian.Uint16(b[off:]), qclass: binary.BigEndian.Uint16(b[off+2:])}}
	off += 4
	if ar == 1 {
		if off+11 > len(b) || b[off] != 0 || binary.BigEndian.Uint16(b[off+1:]) != dnsTypeOPT {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b[off+9:]))
		if off+11+n > len(b) {
			return nil, false
		}
		q.ar = []dnsRR{{typ: dnsTypeOPT, class: binary.BigEndian.Uint16(b[off+3:]), ttl: binary.BigEndian.Uint32(b[off+5:]),
			rdata: append([]byte(nil), b[off+11:off+11+n]...)}}
		off += 11 + n
	}
	if off != len(b) {
		return nil, false
	}
	return q, true
}

// write lays the query out in wire format: the header, the questions, the
// answers, the additional records, then the chain and the name's labels
// when the name is chained, and the trailing bytes. A pointer's target is
// known only once the target is written, so pointers are patched after.
func (q *dnsQuery) write() []byte {
	b := make([]byte, dnsHeaderLen, capDNSMessage*2)
	var toName []int // slots pointing at qname's labels
	nameAt, chainAt, headAt := -1, -1, -1
	headSlot := -1 // the first question's pointer, when chained
	ansSlot := -1  // the synthetic answer's name, when via
	slot := func() int {
		b = append(b, 0xc0, 0)
		return len(b) - 2
	}
	for i, qq := range q.qs {
		switch {
		case i == 0 && q.chain > 0:
			headSlot = slot()
		case i == 0:
			nameAt = len(b)
			b = append(b, q.qname...)
		case qq.name.ptr:
			toName = append(toName, slot())
		case qq.name.own:
			b = append(b, q.qname...)
		default:
			b = append(b, qq.name.labels...)
		}
		b = binary.BigEndian.AppendUint16(b, qq.qtype)
		b = binary.BigEndian.AppendUint16(b, qq.qclass)
	}
	rr := func(r *dnsRR) {
		if r.chainHead {
			headAt = len(b)
			ansSlot = slot()
		} else {
			b = append(b, 0) // the root
		}
		b = binary.BigEndian.AppendUint16(b, r.typ)
		b = binary.BigEndian.AppendUint16(b, r.class)
		b = binary.BigEndian.AppendUint32(b, r.ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.rdata)))
		b = append(b, r.rdata...)
	}
	for i := range q.an {
		rr(&q.an[i])
	}
	for i := range q.ar {
		rr(&q.ar[i])
	}
	if q.chain > 0 {
		// The chain is q.chain pointers in a row: the first in the first
		// question, or with via in the answer's name, which the question
		// points at; the links after the records make up the rest, then
		// the labels.
		links := q.chain - 1
		chainAt = len(b)
		for k := 0; k < links; k++ {
			slot()
		}
		nameAt = len(b)
		b = append(b, q.qname...)
		for k := 0; k < links; k++ {
			to := nameAt
			if k+1 < links {
				to = chainAt + 2*(k+1)
			}
			putPtr(b, chainAt+2*k, to)
		}
		first := nameAt
		if links > 0 {
			first = chainAt
		}
		if q.via {
			putPtr(b, ansSlot, first)
			putPtr(b, headSlot, headAt)
		} else {
			putPtr(b, headSlot, first)
		}
	}
	for _, s := range toName {
		putPtr(b, s, nameAt)
	}
	b = append(b, q.trail...)
	counts := [4]uint16{uint16(len(q.qs)), uint16(len(q.an)), 0, uint16(len(q.ar))}
	binary.BigEndian.PutUint16(b, q.id)
	h := [5]uint16{q.flags, counts[0], counts[1], counts[2], counts[3]}
	for _, t := range q.tampers {
		switch t.op {
		case opSet:
			h[t.field] = t.v
		case opOr:
			h[t.field] |= t.v
		case opXor:
			h[t.field] ^= t.v
		}
	}
	for i, v := range h {
		binary.BigEndian.PutUint16(b[2+2*i:], v)
	}
	return b
}

func putPtr(b []byte, at, to int) { binary.BigEndian.PutUint16(b[at:], 0xc000|uint16(to)) }

// run applies a step list to the query.
func (q *dnsQuery) run(l []step, r *prng, seed uint64) {
	for i := range l {
		st := &l[i]
		if st.kind == sChoose {
			v := int64(r.Uint64() % uint64(st.wsum))
			k := 0
			for ; k < len(st.weights)-1 && v >= st.weights[k]; k++ {
				v -= st.weights[k]
			}
			q.run(st.branches[k], r, seed)
			return
		}
		d := st.dns
		switch d.kind {
		case dnsQuestion:
			n := int(d.count.sample(r, seed))
			for range n {
				qq := dnsQ{qtype: q.qs[0].qtype, qclass: q.qs[0].qclass}
				if d.qtype != nil {
					qq.qtype = uint16(d.qtype.sample(r, seed))
				}
				if d.qclass != nil {
					qq.qclass = uint16(d.qclass.sample(r, seed))
				}
				switch d.copy {
				case copyPointer:
					qq.name.ptr = true
				case copyLabels:
					qq.name.own = true
				case copyName:
					qq.name.labels = d.name
				}
				q.qs = append(q.qs, qq)
			}
		case dnsOPT:
			rd := []byte(nil)
			for _, o := range d.options {
				sz := int(o.size.sample(r, seed))
				rd = binary.BigEndian.AppendUint16(rd, uint16(o.code.sample(r, seed)))
				rd = binary.BigEndian.AppendUint16(rd, uint16(sz))
				at := len(rd)
				rd = append(rd, make([]byte, sz)...)
				r.fill(rd[at:])
			}
			ttl := uint32(d.version.sample(r, seed)) << 16
			if d.do {
				ttl |= 1 << 15
			}
			q.ar = append(q.ar, dnsRR{typ: dnsTypeOPT, class: uint16(d.udpSize.sample(r, seed)), ttl: ttl, rdata: rd})
		case dnsCase:
			// 0x20: each letter's case from a random bit, in place, so
			// every copy and pointer carries it.
			c := append([]byte(nil), q.qname...)
			for at := 0; at < len(c) && c[at] != 0; at += 1 + int(c[at]) {
				for k := at + 1; k <= at+int(c[at]); k++ {
					if ch := c[k] | 0x20; ch >= 'a' && ch <= 'z' {
						c[k] = ch &^ (byte(r.Uint64()&1) << 5) // a set bit makes it upper case
					}
				}
			}
			q.qname = c
		case dnsChain:
			// The last chain step decides, via included: a synthetic A
			// record whose name starts the chain, as the evolved programs
			// place it, or none.
			q.chain = int(d.depth.sample(r, seed))
			switch {
			case d.via && !q.via:
				q.an = append(q.an, dnsRR{typ: 1, class: 1, ttl: 60, rdata: []byte{127, 0, 0, 1}, chainHead: true})
			case !d.via && q.via:
				q.an = slices.DeleteFunc(q.an, func(r dnsRR) bool { return r.chainHead })
			}
			q.via = d.via
		case dnsTamper:
			q.tampers = append(q.tampers, dnsTamperOp{field: d.field, op: d.op, v: uint16(d.value.sample(r, seed))})
		case dnsTrail:
			n := int(d.count.sample(r, seed))
			at := len(q.trail)
			q.trail = append(q.trail, make([]byte, n)...)
			r.fill(q.trail[at:])
		}
	}
}

// DNSShaper reshapes a client's own plaintext DNS queries by a spec's
// dns.query rules (§17.6). It is safe for concurrent use.
type DNSShaper struct {
	p    *Program
	mu   sync.Mutex
	r    *prng
	seed uint64
}

// HasDNSRules reports whether the spec has dns.query rules.
func (p *Program) HasDNSRules() bool { return len(p.dnsRules) > 0 }

// NewDNSShaper returns a shaper for the spec's dns.query rules. Env.Seed,
// when set, makes it deterministic, for tests. A shaper is one flow: a
// distribution drawn per_flow, p included, keeps its value for the shaper's
// life, so make one per resolver session for a fresh draw.
func (p *Program) NewDNSShaper(env Env) (*DNSShaper, error) {
	var s [32]byte
	if env.Seed != nil {
		s = *env.Seed
	} else if _, err := rand.Read(s[:]); err != nil {
		return nil, fmt.Errorf("glamour: seeding the DNS shaper: %w", err)
	}
	return &DNSShaper{p: p, r: newPRNG(s), seed: binary.LittleEndian.Uint64(s[8:])}, nil
}

// Shape returns query as the first matching dns.query rule reshapes it. It
// returns query itself when no rule fires, when query isn't a plain stub
// query (one question, at most an OPT record), or when the result would
// pass 512 bytes. The shaped query keeps query's ID, so a response still
// matches it (DNSResponseMatches).
func (s *DNSShaper) Shape(query []byte) []byte {
	if s == nil || len(s.p.dnsRules) == 0 {
		return query
	}
	q, ok := parseDNSQuery(query)
	if !ok {
		return query
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.p.dnsRules {
		if r.p != nil && int64(s.r.Uint64()%100) >= r.p.sample(s.r, s.seed) {
			continue
		}
		q.run(r.do, s.r, s.seed)
		out := q.write()
		if len(out) > capDNSMessage {
			return query
		}
		return out
	}
	return query
}

// DNSResponseMatches reports whether resp answers query, the query as the
// client built it before shaping: the same ID, QR set, and, if resp echoes
// any questions, one of them asks query's question, its name compared
// without regard to case (a resolver may echo the 0x20 case it was sent, or
// a question a shaped query added). A query that isn't a stub's, which
// Shape sends unchanged, is matched by ID and QR alone. A refusal such as
// FORMERR matches too, so read the rcode. It follows compression pointers,
// at most 32, so any response is safe to give it.
func DNSResponseMatches(query, resp []byte) bool {
	if len(query) < dnsHeaderLen || len(resp) < dnsHeaderLen ||
		binary.BigEndian.Uint16(resp) != binary.BigEndian.Uint16(query) || resp[2]&0x80 == 0 {
		return false
	}
	q, ok := parseDNSQuery(query)
	if !ok {
		return true
	}
	qd := int(binary.BigEndian.Uint16(resp[4:]))
	if qd == 0 {
		return true
	}
	want := lowerLabels(q.qname)
	off := dnsHeaderLen
	for i := 0; i < qd; i++ {
		name, next, ok := readDNSName(resp, off)
		if !ok || next+4 > len(resp) {
			return false
		}
		if string(lowerLabels(name)) == string(want) &&
			binary.BigEndian.Uint16(resp[next:]) == q.qs[0].qtype && binary.BigEndian.Uint16(resp[next+2:]) == q.qs[0].qclass {
			return true
		}
		off = next + 4
	}
	return false
}

// readDNSName reads the name at off, following compression pointers, and
// returns it as uncompressed labels with the root, and where the name ends
// at off (after its first pointer, if any).
func readDNSName(b []byte, off int) ([]byte, int, bool) {
	var out []byte
	next, hops := -1, 0
	for {
		if off >= len(b) {
			return nil, 0, false
		}
		n := int(b[off])
		switch {
		case n == 0:
			out = append(out, 0)
			if next < 0 {
				next = off + 1
			}
			if len(out) > 255 {
				return nil, 0, false
			}
			return out, next, true
		case n&0xc0 == 0xc0:
			if off+1 >= len(b) || hops >= dnsMaxHops {
				return nil, 0, false
			}
			hops++
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
		case n > 63 || off+1+n > len(b):
			return nil, 0, false
		default:
			out = append(out, b[off:off+1+n]...)
			if len(out) > 255 {
				return nil, 0, false
			}
			off += 1 + n
		}
	}
}

// lowerLabels returns labels with their letters in lower case.
func lowerLabels(l []byte) []byte {
	c := append([]byte(nil), l...)
	for at := 0; at < len(c) && c[at] != 0; at += 1 + int(c[at]) {
		for k := at + 1; k <= at+int(c[at]) && k < len(c); k++ {
			if c[k] >= 'A' && c[k] <= 'Z' {
				c[k] |= 0x20
			}
		}
	}
	return c
}

// errDNSUnit is the error for an action dns.query doesn't take.
var errDNSUnit = errors.New("dns.query takes insert (question, opt), encode (question.name), tamper (header fields), pad (trail) and choose")
