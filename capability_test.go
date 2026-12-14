package glamour

import (
	"strconv"
	"testing"
)

func TestCapabilityRoundTrips(t *testing.T) {
	if Capability != "glamour_v1."+strconv.Itoa(LevelMax) {
		t.Fatalf("Capability = %q, want glamour_v1.%d", Capability, LevelMax)
	}
	for _, n := range []int{1, 9, 10, 123} {
		if got := ClientLevel([]string{CapabilityAt(n)}); got != n {
			t.Errorf("ClientLevel(%q) = %d, want %d", CapabilityAt(n), got, n)
		}
	}
}

func TestClientLevel(t *testing.T) {
	for _, tc := range []struct {
		name string
		caps []string
		want int
	}{
		{"none", nil, 0},
		{"other capabilities", []string{"ipv6", "non_selectable_outbounds"}, 0},
		{"one", []string{"ipv6", "glamour_v1.9"}, 9},
		{"numeric, not lexical", []string{"glamour_v1.10", "glamour_v1.9"}, 10},
		{"highest wins", []string{"glamour_v1.3", "glamour_v1.7", "glamour_v1.5"}, 7},
		{"another major version", []string{"glamour_v2.4"}, 0},
		{"no level", []string{"glamour_v1."}, 0},
		{"zero", []string{"glamour_v1.0"}, 0},
		{"leading zero", []string{"glamour_v1.09"}, 0},
		{"sign", []string{"glamour_v1.+9", "glamour_v1.-9"}, 0},
		{"trailing junk", []string{"glamour_v1.9x", "glamour_v1.9 "}, 0},
		{"overflow", []string{"glamour_v1.99999999999999999999999"}, 0},
		{"malformed beside valid", []string{"glamour_v1.x", "glamour_v1.4"}, 4},
	} {
		if got := ClientLevel(tc.caps); got != tc.want {
			t.Errorf("%s: ClientLevel(%q) = %d, want %d", tc.name, tc.caps, got, tc.want)
		}
	}
}

// A spec is assignable to a client exactly when its level is at most the
// client's, the comparison lantern-cloud makes (§8.4), and this build's
// client takes every builtin.
func TestClientLevelGatesSpecs(t *testing.T) {
	for _, name := range BuiltinNames() {
		prog, err := Builtin(name)
		if err != nil {
			t.Fatal(name, err)
		}
		need := prog.Level()
		if ClientLevel([]string{CapabilityAt(need - 1)}) >= need {
			t.Errorf("%s: a level-%d client would take a level-%d spec", name, need-1, need)
		}
		if ClientLevel([]string{CapabilityAt(need)}) < need || ClientLevel([]string{Capability}) < need {
			t.Errorf("%s: a level-%d spec is refused to a client at its level", name, need)
		}
	}
}
