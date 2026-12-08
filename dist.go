package glamour

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
)

// Dist is a count, size or duration: a fixed integer, a uniform range, a
// weighted choice, a clamped normal, or (for sizes) "match_next".
type Dist struct {
	Fixed     *int64
	Uniform   *[2]int64
	Choice    [][2]int64 // value, weight
	Normal    *NormalSpec
	MatchNext bool
	// PerFlow draws the value once per flow (per peer on a server) and
	// reuses it.
	PerFlow bool
	// Param names one of a def's parameters, written {"param": "name"}.
	// Only a def's body may hold one; expansion replaces it (§17.3).
	Param string
}

// NormalSpec is a normal distribution clamped to [Min, Max].
type NormalSpec struct {
	Mean float64 `json:"mean"`
	SD   float64 `json:"sd"`
	Min  int64   `json:"min"`
	Max  int64   `json:"max"`
}

func (d Dist) MarshalJSON() ([]byte, error) {
	o := map[string]any{}
	switch {
	case d.Param != "":
		return json.Marshal(map[string]string{"param": d.Param})
	case d.Fixed != nil:
		return json.Marshal(*d.Fixed)
	case d.MatchNext:
		return json.Marshal("match_next")
	case d.Uniform != nil:
		o["uniform"] = d.Uniform
	case d.Choice != nil:
		o["choice"] = d.Choice
	case d.Normal != nil:
		o["normal"] = d.Normal
	default:
		return nil, errors.New("distribution: empty")
	}
	if d.PerFlow {
		o["resample"] = "per_flow"
	}
	return json.Marshal(o)
}

func (d *Dist) UnmarshalJSON(b []byte) error {
	// Each form sets only its own fields, so clear what an earlier decode
	// into the same Dist left.
	*d = Dist{}
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		d.Fixed = &n
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if s != "match_next" {
			return fmt.Errorf("distribution: unknown form %q", s)
		}
		d.MatchNext = true
		return nil
	}
	var o struct {
		Uniform  *[2]int64   `json:"uniform"`
		Choice   [][2]int64  `json:"choice"`
		Normal   *NormalSpec `json:"normal"`
		Resample string      `json:"resample"`
		Param    *string     `json:"param"`
	}
	if err := strictUnmarshal(b, &o); err != nil {
		return fmt.Errorf("distribution: %w", err)
	}
	if o.Param != nil {
		if o.Uniform != nil || o.Choice != nil || o.Normal != nil || o.Resample != "" {
			return errors.New("distribution: a param stands alone")
		}
		if *o.Param == "" {
			return errors.New("distribution: param needs a name")
		}
		d.Param = *o.Param
		return nil
	}
	forms := 0
	if o.Uniform != nil {
		forms++
	}
	if o.Choice != nil {
		forms++
	}
	if o.Normal != nil {
		forms++
	}
	if forms != 1 {
		return errors.New("distribution: object must have exactly one of uniform, choice, normal")
	}
	d.Uniform, d.Choice, d.Normal = o.Uniform, o.Choice, o.Normal
	switch o.Resample {
	case "", "per_packet":
	case "per_flow":
		d.PerFlow = true
	default:
		return fmt.Errorf("distribution: resample must be per_packet or per_flow, not %q", o.Resample)
	}
	return nil
}

// dist is a compiled distribution.
type dist struct {
	kind     uint8 // distFixed, distUniform, distChoice, distNormal, distMatchNext
	lo, hi   int64 // bounds of every value the distribution can produce
	vals     []int64
	cum      []uint64 // cumulative weights for choice
	total    uint64
	mean, sd float64
	perFlow  bool
	id       uint64 // distinguishes per-flow draws of different distributions
}

const (
	distFixed = iota
	distUniform
	distChoice
	distNormal
	distMatchNext
)

func compileDist(d *Dist, what string, id int, allowMatchNext bool) (*dist, error) {
	if d == nil {
		return nil, fmt.Errorf("%s: missing", what)
	}
	if d.Param != "" {
		return nil, fmt.Errorf("%s: param %q is outside a def", what, d.Param)
	}
	out := &dist{perFlow: d.PerFlow, id: uint64(id)*0x9e3779b97f4a7c15 + 1}
	switch {
	case d.Fixed != nil:
		out.kind, out.lo, out.hi = distFixed, *d.Fixed, *d.Fixed
	case d.Uniform != nil:
		lo, hi := d.Uniform[0], d.Uniform[1]
		if lo > hi {
			return nil, fmt.Errorf("%s: uniform range [%d, %d] is empty", what, lo, hi)
		}
		out.kind, out.lo, out.hi = distUniform, lo, hi
	case d.Choice != nil:
		if len(d.Choice) == 0 || len(d.Choice) > 32 {
			return nil, fmt.Errorf("%s: choice needs 1 to 32 entries", what)
		}
		out.kind = distChoice
		out.lo, out.hi = math.MaxInt64, math.MinInt64
		for _, c := range d.Choice {
			if c[1] <= 0 || c[1] > 1<<20 {
				return nil, fmt.Errorf("%s: choice weight %d out of range", what, c[1])
			}
			out.total += uint64(c[1])
			out.vals = append(out.vals, c[0])
			out.cum = append(out.cum, out.total)
			out.lo, out.hi = min(out.lo, c[0]), max(out.hi, c[0])
		}
	case d.Normal != nil:
		n := d.Normal
		if n.Min > n.Max || n.SD < 0 || math.IsNaN(n.Mean) || math.IsInf(n.Mean, 0) || math.IsInf(n.SD, 0) {
			return nil, fmt.Errorf("%s: invalid normal distribution", what)
		}
		out.kind, out.lo, out.hi, out.mean, out.sd = distNormal, n.Min, n.Max, n.Mean, n.SD
	case d.MatchNext:
		if !allowMatchNext {
			return nil, fmt.Errorf("%s: match_next only applies to prelude sizes", what)
		}
		out.kind = distMatchNext
	default:
		return nil, fmt.Errorf("%s: empty distribution", what)
	}
	return out, nil
}

// src is the randomness a draw uses: the flow's PRNG, or for per-flow
// distributions a splitmix64 stream seeded from the flow seed and the
// distribution's id, so the same flow always draws the same value without
// storing it.
type src struct {
	r  *prng
	sm uint64
}

func (s *src) next() uint64 {
	if s.r != nil {
		return s.r.Uint64()
	}
	s.sm += 0x9e3779b97f4a7c15
	z := s.sm
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// below returns a uniform value in [0, n).
func (s *src) below(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	// Lemire's multiply-shift; the tiny bias is irrelevant for shaping.
	hi, _ := bits.Mul64(s.next(), n)
	return hi
}

// sample draws a value. flowSeed seeds per-flow draws.
func (d *dist) sample(r *prng, flowSeed uint64) int64 {
	s := src{r: r}
	if d.perFlow {
		s = src{sm: flowSeed ^ d.id}
	}
	return d.draw(&s, d.lo)
}

// sampleAtLeast draws a value of at least lo where the form allows it: a
// uniform range is narrowed to start at lo (as Gecko's padding does), and
// other forms that draw below lo return lo. It returns false when lo is
// above everything the distribution can produce.
func (d *dist) sampleAtLeast(r *prng, flowSeed uint64, lo int64) (int64, bool) {
	if lo > d.hi {
		return 0, false
	}
	s := src{r: r}
	if d.perFlow {
		s = src{sm: flowSeed ^ d.id}
	}
	v := d.draw(&s, max(lo, d.lo))
	return max(v, lo), true
}

func (d *dist) draw(s *src, uniformLo int64) int64 {
	switch d.kind {
	case distFixed:
		return d.lo
	case distUniform:
		return uniformLo + int64(s.below(uint64(d.hi-uniformLo)+1))
	case distChoice:
		w := s.below(d.total)
		for i, c := range d.cum {
			if w < c {
				return d.vals[i]
			}
		}
		return d.vals[len(d.vals)-1]
	case distNormal:
		// Box–Muller from two uniforms in (0, 1].
		u1 := (float64(s.next()>>11) + 1) / (1 << 53)
		u2 := float64(s.next()>>11) / (1 << 53)
		z := math.Sqrt(-2*math.Log(u1)) * math.Cos(2*math.Pi*u2)
		// Clamp in floating point first: converting an out-of-range float to
		// int64 is undefined and can land on the wrong side of the bounds.
		v := math.Round(d.mean + d.sd*z)
		switch {
		case !(v > float64(d.lo)): // also catches NaN
			return d.lo
		case v >= float64(d.hi):
			return d.hi
		}
		return min(max(int64(v), d.lo), d.hi)
	}
	return 0
}
