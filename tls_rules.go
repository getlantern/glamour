package glamour

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The tls.client_hello unit (§17.6): a TLS-over-TCP ClientHello, reframed
// into records and cut into TCP writes on its way out, never changed, so
// the handshake transcript both sides hash stays the same.
const (
	capTLSRecords = 8
	capTLSWrites  = 16
	// capTLSHello bounds the ClientHello message WrapStream shapes, its
	// header included: one TLS record's plaintext, so any piece a split
	// cuts fits a record. A longer one goes out as the stack wrote it.
	capTLSHello = 16384
)

var errTLSUnit = errors.New("tls.client_hello takes split (field records), segment and choose")

// tlsPos is a named cut position in a ClientHello.
type tlsPos uint8

const (
	posSNIMiddle tlsPos = iota // inside the server name
	posSNIStart                // before the server_name extension
	posExtStart                // before the extensions' length
)

var tlsPosNames = []string{"tls.sni.middle", "tls.sni.start", "tls.extensions.start"}

// tlsStep is a tls.client_hello split or segment.
type tlsStep struct {
	pieces *dist
	at     []tlsPos
	delay  *dist // segment: ms between writes
}

// tlsStep compiles a step that acts on a tls.client_hello unit.
func (c *treeCompiler) tlsStep(s *StepSpec, at string) (step, error) {
	var st step
	pieces := func(v *Dist, path string, hi int64, nat int) (*dist, error) {
		if v == nil {
			return nil, fmt.Errorf("%s: missing", path)
		}
		d, err := compileDist(v, path, c.nextID(), false)
		if err != nil {
			return nil, err
		}
		if d.lo < 2 || d.hi > hi {
			return nil, fmt.Errorf("%s: values must be 2–%d", path, hi)
		}
		if d.lo < int64(nat)+1 {
			return nil, fmt.Errorf("%s: at least %d, a piece past each at position", path, nat+1)
		}
		return d, nil
	}
	positions := func(names []string, path string) ([]tlsPos, error) {
		var out []tlsPos
		for _, n := range names {
			k := slices.Index(tlsPosNames, n)
			if k < 0 {
				return nil, fmt.Errorf("%s: %s, not %q", path, strings.Join(tlsPosNames, ", "), n)
			}
			if slices.Contains(out, tlsPos(k)) {
				return nil, fmt.Errorf("%s: %s twice", path, n)
			}
			out = append(out, tlsPos(k))
		}
		return out, nil
	}
	switch {
	case s.Split != nil:
		sp := s.Split
		if sp.Field != "records" {
			return st, fmt.Errorf("%s.split.field: records on tls.client_hello, not %q", at, sp.Field)
		}
		ps, err := positions(sp.At, at+".split.at")
		if err != nil {
			return st, err
		}
		d, err := pieces(sp.Pieces, at+".split.pieces", capTLSRecords, len(ps))
		if err != nil {
			return st, err
		}
		st.kind, st.tls = sSplit, &tlsStep{pieces: d, at: ps}
	case s.Segment != nil:
		sg := s.Segment
		ps, err := positions(sg.At, at+".segment.at")
		if err != nil {
			return st, err
		}
		d, err := pieces(sg.Pieces, at+".segment.pieces", capTLSWrites, len(ps))
		if err != nil {
			return st, err
		}
		st.kind, st.tls = sSegment, &tlsStep{pieces: d, at: ps}
		if sg.DelayMS != nil {
			if st.tls.delay, err = compileDist(sg.DelayMS, at+".segment.delay_ms", c.nextID(), false); err != nil {
				return st, err
			}
			if st.tls.delay.lo < 0 || st.tls.delay.hi > capGapMS {
				return st, fmt.Errorf("%s.segment.delay_ms: values must be 0–%d", at, capGapMS)
			}
		}
	default:
		return st, fmt.Errorf("%s: %w", at, errTLSUnit)
	}
	return st, nil
}

// tlsBound is the most a list's ClientHello writes wait between them, over
// every path. A path has at most one segment (tlsCheckPaths), and a choose
// ends its list, as tlsPlan.run walks it.
func tlsBound(l []step) int64 { return tlsPathBound(l, nil) }

func tlsPathBound(l []step, last *tlsStep) int64 {
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sChoose:
			var worst int64
			for _, br := range st.branches {
				worst = max(worst, tlsPathBound(br, last))
			}
			return worst
		case sSegment:
			last = st.tls
		}
	}
	if last == nil || last.delay == nil {
		return 0
	}
	return (last.pieces.hi - 1) * last.delay.hi
}

// tlsPlan is what a tls.client_hello tree decided: the split and the
// segment on the path it took, at most one of each, and their pieces.
type tlsPlan struct {
	split, segment   *tlsStep
	splitN, segmentN int
}

// run walks a step list, choosing and drawing in tree order.
func (pl *tlsPlan) run(l []step, r *prng, seed uint64) {
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sChoose:
			v := int64(r.Uint64() % uint64(st.wsum))
			k := 0
			for ; k < len(st.weights)-1 && v >= st.weights[k]; k++ {
				v -= st.weights[k]
			}
			pl.run(st.branches[k], r, seed)
			return
		case sSplit:
			pl.split, pl.splitN = st.tls, int(st.tls.pieces.sample(r, seed))
		case sSegment:
			pl.segment, pl.segmentN = st.tls, int(st.tls.pieces.sample(r, seed))
		}
	}
}

// tlsCheckPaths refuses a second split, or a second segment, on one path
// of a tree: the second would undo the first.
func tlsCheckPaths(l []step, split, segment bool) error {
	for i := range l {
		st := &l[i]
		switch st.kind {
		case sChoose:
			for _, br := range st.branches {
				if err := tlsCheckPaths(br, split, segment); err != nil {
					return err
				}
			}
			return nil
		case sSplit:
			if split {
				return errors.New("do: a second split on one path; a path takes one split and one segment")
			}
			split = true
		case sSegment:
			if segment {
				return errors.New("do: a second segment on one path; a path takes one split and one segment")
			}
			segment = true
		}
	}
	return nil
}

// tlsStepString describes a tls.client_hello step, for Explain.
func tlsStepString(st *step) string {
	t := st.tls
	var at []string
	for _, p := range t.at {
		at = append(at, tlsPosNames[p])
	}
	where := ""
	if len(at) > 0 {
		where = ", cutting at " + strings.Join(at, " and ")
	}
	if st.kind == sSplit {
		return "split the ClientHello into " + distString(t.pieces) + " records" + where
	}
	s := "segment the ClientHello into " + distString(t.pieces) + " TCP writes" + where
	if t.delay != nil {
		s += ", " + distString(t.delay) + " ms apart"
	}
	return s
}
