package glamour

import "strconv"

// capabilityPrefix starts every capability token of glamour's first major
// version. A major version change (§8.4) is a new family, which this never
// reads as a level.
const capabilityPrefix = "glamour_v1."

// Capability is the token a client advertises for this build, so the server
// can assign it any spec whose Level is at most LevelMax (§8.4).
var Capability = CapabilityAt(LevelMax)

// CapabilityAt returns the capability token for client level n.
func CapabilityAt(n int) string {
	return capabilityPrefix + strconv.Itoa(n)
}

// ClientLevel returns the highest level among a client's glamour capability
// tokens, or 0 if it advertises none, so a client that predates glamour gets
// no spec (§8.4); a token below 1 counts as none. Only canonical tokens
// count, as CapabilityAt writes them, so a level never reads as two
// different values; levels compare as numbers, so glamour_v1.10 outranks
// glamour_v1.9.
func ClientLevel(capabilities []string) int {
	level := 0
	for _, c := range capabilities {
		if len(c) <= len(capabilityPrefix) || c[:len(capabilityPrefix)] != capabilityPrefix {
			continue
		}
		digits := c[len(capabilityPrefix):]
		n, err := strconv.Atoi(digits)
		if err != nil || strconv.Itoa(n) != digits {
			continue
		}
		level = max(level, n)
	}
	return level
}
