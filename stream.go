package glamour

import (
	"errors"
	"fmt"
	"slices"
)

// The stream section (§18): a TCP stream's whole wire image, framed by
// WrapStream. A side's fields, across its flights, run: its opening bytes
// (a fixed random field, its half of the salt), then a window of fixed
// fields and at most one random field delimited by the terminator that
// follows it, then the terminator, then empty records. The window is what
// BIP324 calls garbage: the receiver scans it for the terminator, and the
// side's first record authenticates it.
const (
	// maxStreamGarbage is the most window bytes before a terminator, as
	// Core allows (net.cpp, MAX_GARBAGE_LEN).
	maxStreamGarbage   = 4095
	streamTermLen      = 16
	streamAEADTag      = 16
	capStreamFlights   = 8
	capStreamFields    = 8
	capStreamTagOver   = 8
	capStreamOpening   = 8
	capStreamRecords   = 8
	capStreamContents  = 1<<16 - 1
	capStreamInfo      = 128
	minStreamSaltBytes = 16
)

const (
	sideClient = iota
	sideServer
)

var sideNames = [2]string{"client", "server"}

const (
	sfRandom = iota
	sfTag
	sfTerminator
	sfRecord
)

// sfield is one compiled field of a side's flights.
type sfield struct {
	name  string
	kind  uint8
	width int   // fixed width; 0 for an until field
	size  *dist // an until field's width
	over  []int // a tag's inputs: indexes into its side's fields, or -1 for epoch
}

// streamFlight is a flight: fields [start, end) of side's, sent once the
// peer's field after (-1 for none) has arrived.
type streamFlight struct {
	side, after, start, end int
}

type streamOpening struct {
	side  int
	waits bool
	sizes []int
}

// streamCfg is a compiled stream section.
type streamCfg struct {
	fields   [2][]sfield
	term     [2]int // each side's terminator
	flights  []streamFlight
	opening  []streamOpening
	saltSide []int // the salt's fields, in order: each a side's opening bytes
	info     string
	lenBytes int
	lenLE    bool
	decoy    byte // the header bit that marks a decoy
	max      int  // contents per record
	epochS   int64
	classify ClassifySpec
}

func (p *Program) compileStream(s *Spec, nextID func() int) error {
	ss := s.Stream
	switch {
	case p.HasTLSRules():
		return errors.New("stream: a stream spec can't also have tls.client_hello rules: there is no TLS on the wire to shape")
	case len(s.Rules) > 0:
		return errors.New("stream: a stream spec can't also have rules")
	case len(s.Prelude) > 0 || s.Framing != nil || s.Initial != nil || s.Transport != nil:
		return errors.New("stream: a stream spec frames a TCP stream, so it can't also have prelude, framing, initial or transport, which shape QUIC")
	}
	c := &streamCfg{}
	if err := c.compileRecords(ss.Records); err != nil {
		return err
	}
	if err := c.compileFlights(ss.Flights, nextID); err != nil {
		return err
	}
	if err := c.compileKeys(ss.Keys); err != nil {
		return err
	}
	if err := c.compileOpening(ss.Opening); err != nil {
		return err
	}
	if err := c.compileClassify(ss.Classify); err != nil {
		return err
	}
	p.stream = c
	p.needsKey = true
	p.level = max(p.level, levelStream)
	return nil
}

func (c *streamCfg) compileRecords(r *RecordsSpec) error {
	if r == nil {
		return errors.New("stream.records: missing")
	}
	if r.Length.Bytes != 2 && r.Length.Bytes != 3 {
		return fmt.Errorf("stream.records.length.bytes: %d, not 2 or 3", r.Length.Bytes)
	}
	if r.Length.Cipher != "chacha20" {
		return fmt.Errorf("stream.records.length.cipher: %q, not chacha20", r.Length.Cipher)
	}
	if r.Header.Bytes != 1 {
		return fmt.Errorf("stream.records.header.bytes: %d, not 1", r.Header.Bytes)
	}
	if r.Header.DecoyBit == nil || *r.Header.DecoyBit < 0 || *r.Header.DecoyBit > 7 {
		return errors.New("stream.records.header.decoy_bit: needs a bit, 0–7")
	}
	if r.AEAD != "chacha20-poly1305" {
		return fmt.Errorf("stream.records.aead: %q, not chacha20-poly1305", r.AEAD)
	}
	lim := min(capStreamContents, 1<<(8*r.Length.Bytes)-1)
	if r.MaxContents < 1 || r.MaxContents > lim {
		return fmt.Errorf("stream.records.max_contents: %d, not 1–%d", r.MaxContents, lim)
	}
	c.lenBytes, c.lenLE, c.decoy, c.max = r.Length.Bytes, r.Length.LE, 1<<*r.Header.DecoyBit, r.MaxContents
	return nil
}

func sideOf(name string) (int, bool) {
	switch name {
	case "client":
		return sideClient, true
	case "server":
		return sideServer, true
	}
	return 0, false
}

func (c *streamCfg) find(side int, name string) int {
	return slices.IndexFunc(c.fields[side], func(f sfield) bool { return f.name == name && name != "" })
}

func (c *streamCfg) compileFlights(fs []FlightSpec, nextID func() int) error {
	if len(fs) == 0 || len(fs) > capStreamFlights {
		return fmt.Errorf("stream.flights: %d flights, not 1–%d", len(fs), capStreamFlights)
	}
	tags := 0
	for i, f := range fs {
		where := fmt.Sprintf("stream.flights[%d]", i)
		side, ok := sideOf(f.By)
		if !ok {
			return fmt.Errorf("%s.by: %q, not client or server", where, f.By)
		}
		if len(f.Fields) == 0 || len(f.Fields) > capStreamFields {
			return fmt.Errorf("%s: %d fields, not 1–%d", where, len(f.Fields), capStreamFields)
		}
		fl := streamFlight{side: side, after: -1, start: len(c.fields[side])}
		for j := range f.Fields {
			sf, err := c.compileField(&f.Fields[j], side, i, nextID)
			if err != nil {
				return fmt.Errorf("%s.fields[%d]: %w", where, j, err)
			}
			if sf.kind == sfTag {
				tags++
			}
			c.fields[side] = append(c.fields[side], sf)
		}
		fl.end = len(c.fields[side])
		switch {
		case i == 0 && (side != sideClient || f.After != ""):
			return fmt.Errorf("%s: the first flight is the client's, and waits for nothing", where)
		case i > 0 && f.After == "":
			return fmt.Errorf("%s: needs after, the peer's field it waits for", where)
		case i > 0:
			peer := 1 - side
			fl.after = c.find(peer, f.After)
			if fl.after < 0 {
				return fmt.Errorf("%s.after: %q is no field the %s sent before", where, f.After, sideNames[peer])
			}
			// A field delimited by its terminator arrives with it.
			if c.fields[peer][fl.after].size != nil {
				if fl.after+1 >= len(c.fields[peer]) {
					return fmt.Errorf("%s.after: %q ends at the %s's terminator, which no earlier flight sends", where, f.After, sideNames[peer])
				}
				fl.after++
			}
			for _, prev := range c.flights {
				if prev.side == side && prev.after >= fl.after {
					return fmt.Errorf("%s.after: %q isn't past the field an earlier %s flight waits for", where, f.After, sideNames[side])
				}
			}
		}
		for _, sf := range c.fields[side][fl.start:fl.end] {
			if (sf.kind == sfTerminator || sf.kind == sfRecord) && fl.after < 0 {
				return fmt.Errorf("%s: a terminator or record needs the session keys, so its flight must wait for a field of the peer's", where)
			}
		}
		c.flights = append(c.flights, fl)
	}
	if tags != 1 {
		return fmt.Errorf("stream.flights: %d tags; the client's first flight carries exactly one, so the server classifies from the opening (§18.6)", tags)
	}
	for side := range 2 {
		if err := c.checkSide(side); err != nil {
			return err
		}
	}
	tag := slices.IndexFunc(c.fields[sideClient], func(f sfield) bool { return f.kind == sfTag })
	if tag >= c.flights[0].end {
		return errors.New("stream.flights: the tag must be in the client's first flight")
	}
	first := slices.IndexFunc(c.flights, func(f streamFlight) bool { return f.side == sideServer })
	if first < 0 || c.flights[first].after != tag {
		return errors.New("stream.flights: the server's first flight must wait for the client's tag")
	}
	return nil
}

func (c *streamCfg) compileField(f *StreamFieldSpec, side, flight int, nextID func() int) (sfield, error) {
	sf := sfield{name: f.Name}
	if f.Name == "epoch" {
		return sf, errors.New("name: epoch is reserved for the tag's epoch")
	}
	if f.Name != "" && c.find(side, f.Name) >= 0 {
		return sf, fmt.Errorf("name: the %s already has a field %q", sideNames[side], f.Name)
	}
	fixed := func(lo, hi int) (int, error) {
		if f.Bytes == nil || f.Bytes.Fixed == nil {
			return 0, fmt.Errorf("bytes: needs a fixed width, %d–%d", lo, hi)
		}
		if n := *f.Bytes.Fixed; n < int64(lo) || n > int64(hi) {
			return 0, fmt.Errorf("bytes: %d, not %d–%d", n, lo, hi)
		}
		return int(*f.Bytes.Fixed), nil
	}
	only := func(kind string, ok bool) error {
		if !ok {
			return fmt.Errorf("%s takes none of bytes, prf, over, until or empty but its own", kind)
		}
		return nil
	}
	var err error
	switch f.Kind {
	case "random":
		if err := only("random", f.PRF == "" && f.Over == nil && !f.Empty); err != nil {
			return sf, err
		}
		sf.kind = sfRandom
		switch f.Until {
		case "":
			sf.width, err = fixed(1, maxStreamGarbage)
		case "terminator":
			if f.Bytes == nil {
				return sf, errors.New("bytes: missing")
			}
			if sf.size, err = compileDist(f.Bytes, "bytes", nextID(), false); err != nil {
				return sf, err
			}
			if sf.size.lo < 0 || sf.size.hi > maxStreamGarbage {
				return sf, fmt.Errorf("bytes: [%d, %d], not within 0–%d", sf.size.lo, sf.size.hi, maxStreamGarbage)
			}
		default:
			return sf, fmt.Errorf("until: %q, not terminator", f.Until)
		}
	case "tag":
		if err := only("tag", f.Until == "" && !f.Empty); err != nil {
			return sf, err
		}
		sf.kind = sfTag
		if side != sideClient || flight != 0 {
			return sf, errors.New("a tag sits only in the client's first flight")
		}
		if f.PRF != "hmac-sha256" {
			return sf, fmt.Errorf("prf: %q, not hmac-sha256", f.PRF)
		}
		if sf.width, err = fixed(16, 32); err != nil {
			return sf, err
		}
		if len(f.Over) == 0 || len(f.Over) > capStreamTagOver {
			return sf, fmt.Errorf("over: %d inputs, not 1–%d", len(f.Over), capStreamTagOver)
		}
		for _, name := range f.Over {
			in := -1
			if name != "epoch" {
				if in = c.find(side, name); in < 0 {
					return sf, fmt.Errorf("over: %q is no field before the tag", name)
				}
				if c.fields[side][in].kind != sfRandom || c.fields[side][in].size != nil {
					return sf, fmt.Errorf("over: %q isn't a fixed random field", name)
				}
			}
			if slices.Contains(sf.over, in) {
				return sf, fmt.Errorf("over: %q twice", name)
			}
			sf.over = append(sf.over, in)
		}
		// The server's replay cache keys on the bytes the tag covers, the
		// opening bytes among them, for as long as the epoch lets the tag
		// check out (§18.6).
		if !slices.Contains(sf.over, 0) || !slices.Contains(sf.over, -1) {
			return sf, errors.New("over: must cover the client's opening bytes and epoch")
		}
	case "terminator":
		if err := only("terminator", f.Bytes == nil && f.PRF == "" && f.Over == nil && f.Until == "" && !f.Empty); err != nil {
			return sf, err
		}
		sf.kind, sf.width = sfTerminator, streamTermLen
	case "record":
		if err := only("record", f.Bytes == nil && f.PRF == "" && f.Over == nil && f.Until == ""); err != nil {
			return sf, err
		}
		if !f.Empty {
			return sf, errors.New("a flight's record is empty: inner bytes wait for the opening")
		}
		sf.kind = sfRecord
	default:
		return sf, fmt.Errorf("kind: %q, not random, tag, terminator or record", f.Kind)
	}
	return sf, err
}

// checkSide checks a side's fields run opening bytes, window, terminator,
// records.
func (c *streamCfg) checkSide(side int) error {
	fs := c.fields[side]
	who := "stream.flights: the " + sideNames[side]
	if len(fs) == 0 {
		return fmt.Errorf("%s sends nothing", who)
	}
	if fs[0].kind != sfRandom || fs[0].size != nil || fs[0].width < minStreamSaltBytes {
		return fmt.Errorf("%s's first field must be its opening bytes: fixed random, at least %d bytes", who, minStreamSaltBytes)
	}
	term := slices.IndexFunc(fs, func(f sfield) bool { return f.kind == sfTerminator })
	if term < 0 {
		return fmt.Errorf("%s sends no terminator", who)
	}
	window := 0
	for i, f := range fs[1:term] {
		switch {
		case f.kind == sfRecord:
			return fmt.Errorf("%s sends a record before its terminator", who)
		case f.size != nil && 1+i != term-1:
			return fmt.Errorf("%s's field %q ends at its terminator, so the terminator must follow it", who, f.name)
		case f.size != nil:
			window += int(f.size.hi)
		default:
			window += f.width
		}
	}
	if window > maxStreamGarbage {
		return fmt.Errorf("%s's garbage, tag included, may reach %d bytes, over %d", who, window, maxStreamGarbage)
	}
	for _, f := range fs[term+1:] {
		if f.kind != sfRecord {
			return fmt.Errorf("%s sends only records after its terminator", who)
		}
	}
	c.term[side] = term
	return nil
}

func (c *streamCfg) compileKeys(k *StreamKeysSpec) error {
	if k == nil {
		return errors.New("stream.keys: missing")
	}
	if k.KDF != "hkdf-sha256" {
		return fmt.Errorf("stream.keys.kdf: %q, not hkdf-sha256", k.KDF)
	}
	if len(k.Info) > capStreamInfo {
		return fmt.Errorf("stream.keys.info: %d bytes, over %d", len(k.Info), capStreamInfo)
	}
	if len(k.Salt) != 2 {
		return errors.New("stream.keys.salt: names each side's opening bytes, so two fields")
	}
	for _, name := range k.Salt {
		cl, sv := c.find(sideClient, name), c.find(sideServer, name)
		switch {
		case cl == 0 && sv != 0:
			c.saltSide = append(c.saltSide, sideClient)
		case sv == 0 && cl != 0:
			c.saltSide = append(c.saltSide, sideServer)
		default:
			return fmt.Errorf("stream.keys.salt: %q is neither side's opening bytes alone", name)
		}
	}
	if c.saltSide[0] == c.saltSide[1] {
		return errors.New("stream.keys.salt: needs a random field from each side")
	}
	c.info = k.Info
	return nil
}

func (c *streamCfg) compileOpening(es []OpeningSpec) error {
	if len(es) > capStreamOpening {
		return fmt.Errorf("stream.opening: %d entries, over %d", len(es), capStreamOpening)
	}
	var seen [2]bool
	for i, o := range es {
		where := fmt.Sprintf("stream.opening[%d]", i)
		side, ok := sideOf(o.By)
		if !ok {
			return fmt.Errorf("%s.by: %q, not client or server", where, o.By)
		}
		e := streamOpening{side: side}
		if o.WaitsFor != "" {
			w, ok := sideOf(o.WaitsFor)
			switch {
			case !ok:
				return fmt.Errorf("%s.waits_for: %q, not client or server", where, o.WaitsFor)
			case w == side:
				return fmt.Errorf("%s.waits_for: a side waits for its peer, not itself", where)
			case !seen[w]:
				return fmt.Errorf("%s.waits_for: the %s has no earlier entry to wait for", where, o.WaitsFor)
			}
			e.waits = true
		}
		if len(o.Records) == 0 || len(o.Records) > capStreamRecords {
			return fmt.Errorf("%s.records: %d records, not 1–%d", where, len(o.Records), capStreamRecords)
		}
		for _, n := range o.Records {
			if n < 0 || n > c.max {
				return fmt.Errorf("%s.records: %d content bytes, not 0–%d", where, n, c.max)
			}
		}
		e.sizes = slices.Clone(o.Records)
		seen[side] = true
		c.opening = append(c.opening, e)
	}
	return nil
}

func (c *streamCfg) compileClassify(k *ClassifySpec) error {
	switch {
	case k == nil:
		return errors.New("stream.classify: missing")
	case k.AcceptMS < 1 || k.AcceptMS > 10000:
		return fmt.Errorf("stream.classify.accept_ms: %d, not 1–10000", k.AcceptMS)
	case k.DeadlineMS < 1 || k.DeadlineMS > k.AcceptMS:
		return fmt.Errorf("stream.classify.deadline_ms: %d, not 1–accept_ms", k.DeadlineMS)
	case k.EpochS < 60 || k.EpochS > 86400:
		return fmt.Errorf("stream.classify.epoch_s: %d, not 60–86400", k.EpochS)
	case k.ReplayPerEpoch < 1 || k.ReplayPerEpoch > 1<<20:
		return fmt.Errorf("stream.classify.replay_per_epoch: %d, not 1–%d", k.ReplayPerEpoch, 1<<20)
	}
	c.epochS, c.classify = int64(k.EpochS), *k
	return nil
}
