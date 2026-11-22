package glamour

import "encoding/binary"

// Ported from outline-sdk x/quicprelude (initial.go), which explains the
// rule at length: a datagram may carry a ClientHello if it is at least 1200
// bytes, a client Initial of a known version, parses, and is not coalesced
// with a Handshake packet.

const (
	quicVersion1      uint32 = 0x00000001
	quicVersion2      uint32 = 0x6b3343cf
	quicDraftPrefix   uint32 = 0xff000000
	minInitialLength         = 1200
	lastAssignedDraft        = 34

	v1InitialType   = 0b00
	v1HandshakeType = 0b10
	v2InitialType   = 0b01
	v2HandshakeType = 0b11
)

func mayCarryClientHello(p []byte) bool {
	if len(p) < minInitialLength {
		return false
	}
	version, ok := longHeaderVersion(p)
	if !ok {
		return false
	}
	initialType, handshakeType, ok := packetTypes(version)
	if !ok || longPacketType(p[0]) != initialType {
		return false
	}
	end, ok := longPacketEnd(p)
	if !ok {
		return false
	}
	if end == len(p) {
		return true
	}
	next := p[end:]
	nextVersion, ok := longHeaderVersion(next)
	if !ok || nextVersion != version {
		return true
	}
	return longPacketType(next[0]) != handshakeType
}

func longHeaderVersion(p []byte) (uint32, bool) {
	if len(p) < 5 || p[0]&0x80 == 0 {
		return 0, false
	}
	return binary.BigEndian.Uint32(p[1:5]), true
}

func packetTypes(version uint32) (initial, handshake byte, ok bool) {
	switch {
	case version == quicVersion1, version&0xffffff00 == quicDraftPrefix:
		return v1InitialType, v1HandshakeType, true
	case version == quicVersion2:
		return v2InitialType, v2HandshakeType, true
	}
	return 0, 0, false
}

func longPacketType(b byte) byte { return (b >> 4) & 0b11 }

func longPacketEnd(p []byte) (int, bool) {
	offset := 5
	for range 2 {
		if offset >= len(p) {
			return 0, false
		}
		offset += 1 + int(p[offset])
	}
	tokenLength, n, ok := readVarint(p, offset)
	if !ok {
		return 0, false
	}
	offset += n
	if tokenLength > uint64(len(p)-offset) {
		return 0, false
	}
	offset += int(tokenLength)
	length, n, ok := readVarint(p, offset)
	if !ok {
		return 0, false
	}
	offset += n
	if length > uint64(len(p)-offset) {
		return 0, false
	}
	return offset + int(length), true
}

func readVarint(p []byte, offset int) (uint64, int, bool) {
	if offset >= len(p) {
		return 0, 0, false
	}
	n := 1 << (p[offset] >> 6)
	if len(p)-offset < n {
		return 0, 0, false
	}
	v := uint64(p[offset] & 0x3f)
	for _, b := range p[offset+1 : offset+n] {
		v = v<<8 | uint64(b)
	}
	return v, n, true
}

const (
	versionReservedRandom = iota
	versionDraftRandom
	versionFixed
)

func invalidInitialHeaderLen(dcid, scid int) int { return 1 + 4 + 1 + dcid + 1 + scid + 1 + 2 }

// writeInvalidInitial fills p (already random) as an Initial-shaped datagram
// that no server can decrypt: the port of quicprelude's invalidInitial,
// generalised to any connection ID lengths.
func writeInvalidInitial(p []byte, version uint32, dcid, scid int) {
	typeBits := byte(0xc0)
	if version == quicVersion2 {
		typeBits = 0xd0
	}
	p[0] = typeBits | (p[0] & 0x0f)
	binary.BigEndian.PutUint32(p[1:5], version)
	o := 5
	p[o] = byte(dcid)
	o += 1 + dcid
	p[o] = byte(scid)
	o += 1 + scid
	p[o] = 0 // zero-length token
	o++
	binary.BigEndian.PutUint16(p[o:], uint16(len(p)-o-2)|(1<<14))
}

func randomReservedVersion(r *prng) uint32 {
	v := uint32(r.Uint64())
	return v&0xf0f0f0f0 | 0x0a0a0a0a
}

func randomDraftVersion(r *prng) uint32 {
	span := uint64(0xff - lastAssignedDraft)
	return quicDraftPrefix | uint32(lastAssignedDraft+1+r.Uint64()%span)
}
