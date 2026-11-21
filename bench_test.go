package glamour

import (
	"crypto/cipher"
	"testing"
)

// BenchmarkEncode and BenchmarkDecode cost one 1200-byte QUIC datagram per
// spec (§9: utpshape costs 243 ns).
func BenchmarkEncode(b *testing.B) {
	for _, name := range BuiltinNames() {
		b.Run(name, func(b *testing.B) {
			pr := newPair(b, mustBuiltin(b, name))
			pkt := shortHeader(1200, 9)
			var out Batch
			b.SetBytes(int64(len(pkt)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				out.Reset()
				pr.c.Encode(&out, pkt, pr.clk.now())
			}
		})
	}
}

func BenchmarkDecode(b *testing.B) {
	for _, name := range BuiltinNames() {
		b.Run(name, func(b *testing.B) {
			pr := newPair(b, mustBuiltin(b, name))
			var out Batch
			for i := 0; i < 3; i++ {
				out.Reset()
				pr.c.Encode(&out, shortHeader(1200, 9), pr.clk.now())
			}
			w := append([]byte(nil), out.d[out.Len()-1].B...)
			buf := make([]byte, capWire+16)
			b.SetBytes(int64(len(w)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				n := copy(buf, w)
				pr.s.Decode(buf[:n], pr.clk.now())
			}
		})
	}
}

// BenchmarkCTR compares the engine's allocation-free AES-CTR with
// crypto/cipher's, which allocates per packet.
func BenchmarkCTR(b *testing.B) {
	k, _ := mustBuiltin(b, "utp-bt").deriveKeys(testKey)
	var iv [16]byte
	b.Run("glamour", func(b *testing.B) {
		buf, sc := make([]byte, 1200, 1216), new(scratch)
		b.SetBytes(1200)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			xorCTR(k, &iv, buf, sc)
		}
	})
	b.Run("stdlib", func(b *testing.B) {
		buf := make([]byte, 1200)
		b.SetBytes(1200)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			cipher.NewCTR(k.block, iv[:]).XORKeyStream(buf, buf)
		}
	})
}
