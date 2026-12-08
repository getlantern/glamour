package glamour

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	mrand "math/rand/v2"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

// scratch holds the counter and keystream blocks for AES-CTR. They live on
// the heap, once per flow or shard, because passing stack arrays through the
// cipher.Block interface would make them escape on every packet.
type scratch struct {
	ctr, ks, tail [16]byte
	nonce         [12]byte
}

// prng is the per-flow randomness: ChaCha8, seeded once from crypto/rand (or
// Env.Seed in tests), so production never calls getrandom per packet.
type prng struct{ c mrand.ChaCha8 }

func newPRNG(seed [32]byte) *prng {
	p := &prng{}
	p.c.Seed(seed)
	return p
}

func (p *prng) Uint64() uint64 { return p.c.Uint64() }

func (p *prng) fill(b []byte) {
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, p.c.Uint64())
		b = b[8:]
	}
	if len(b) > 0 {
		v := p.c.Uint64()
		for i := range b {
			b[i] = byte(v >> (8 * i))
		}
	}
}

// child derives an independent generator.
func (p *prng) child() *prng {
	var s [32]byte
	p.fill(s[:])
	return newPRNG(s)
}

func seedFrom(s *[32]byte) [32]byte {
	if s != nil {
		return *s
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("glamour: crypto/rand failed: " + err.Error())
	}
	return b
}

// keys holds everything derived from Env.Key.
type keys struct {
	master       []byte
	block        cipher.Block
	gcm          cipher.AEAD // keystream fast path; see xorCTR
	chachaKey    []byte
	tagK0, tagK1 uint64
	// decoyK0, decoyK1 key a low decoy's tag apart from framing and
	// template tags: a decoy's tag is public, as anyone can open an Initial.
	decoyK0, decoyK1 uint64
	ivPad            [16]byte
}

func (p *Program) deriveKeys(secret []byte) (*keys, error) {
	if !p.needsKey {
		return &keys{}, nil
	}
	if len(secret) == 0 {
		return nil, errors.New("glamour: spec needs a key and none was given")
	}
	k := &keys{}
	switch p.kdf {
	case "raw":
		k.master = append([]byte(nil), secret...)
	case "sha256-prefix":
		h := sha256.Sum256(append([]byte(p.info), secret...))
		k.master = h[:]
	case "hkdf-sha256":
		m, err := hkdf.Key(sha256.New, secret, nil, p.info, 32)
		if err != nil {
			return nil, err
		}
		k.master = m
	}
	tk, err := hkdf.Key(sha256.New, k.master, nil, "glamour/tag", 16)
	if err != nil {
		return nil, err
	}
	k.tagK0, k.tagK1 = binary.LittleEndian.Uint64(tk), binary.LittleEndian.Uint64(tk[8:])
	dk, err := hkdf.Key(sha256.New, k.master, nil, "glamour/decoy-tag", 16)
	if err != nil {
		return nil, err
	}
	k.decoyK0, k.decoyK1 = binary.LittleEndian.Uint64(dk), binary.LittleEndian.Uint64(dk[8:])
	ivp, err := hkdf.Key(sha256.New, k.master, nil, "glamour/iv-pad", 16)
	if err != nil {
		return nil, err
	}
	copy(k.ivPad[:], ivp)
	if c := p.cipher; c != nil {
		switch c.kind {
		case cipherAESCTR:
			if len(k.master) != 32 {
				return nil, fmt.Errorf("glamour: aes-256-ctr needs a 32-byte key; with kdf raw the secret is %d bytes", len(k.master))
			}
			k.block, _ = aes.NewCipher(k.master)
			if c.blockCounter == 4 {
				k.gcm, _ = cipher.NewGCM(k.block)
			}
		case cipherChaCha20:
			if len(k.master) != 32 {
				return nil, fmt.Errorf("glamour: chacha20 needs a 32-byte key; with kdf raw the secret is %d bytes", len(k.master))
			}
			k.chachaKey = k.master
		case cipherBlake2bXor:
			if len(k.master) > 64 {
				return nil, errors.New("glamour: blake2b256-xor keys are at most 64 bytes")
			}
		}
	}
	return k, nil
}

// xorCTR applies AES-CTR with a 16-byte initial counter block, without
// allocating: cipher.NewCTR allocates on every call, which utpshape pays on
// every packet.
//
// A block-at-a-time loop through cipher.Block is about 4× slower than the
// stdlib's pipelined CTR. GCM's encryption is CTR mode with a 32-bit counter
// that starts at 2 for the first plaintext block, so when the IV ends in a
// zero 4-byte block counter, blocks 0 and 1 are computed here and a reused
// AEAD generates the rest in its fast path, allocation-free. The tag GCM
// appends lands in 16 bytes past the payload, which are saved and restored.
func xorCTR(k *keys, iv *[16]byte, buf []byte, sc *scratch) {
	if k.gcm != nil && len(buf) > 64 && cap(buf)-len(buf) >= 16 && iv[12]|iv[13]|iv[14]|iv[15] == 0 {
		head, body := buf[:32], buf[32:]
		copy(sc.nonce[:], iv[:12])
		tail := body[len(body) : len(body)+16]
		copy(sc.tail[:], tail)
		k.gcm.Seal(body[:0], sc.nonce[:], body, nil)
		copy(tail, sc.tail[:])
		buf = head
	}
	ctrBlocks(k.block, iv, buf, sc)
}

func ctrBlocks(b cipher.Block, iv *[16]byte, buf []byte, sc *scratch) {
	ctr, ks := &sc.ctr, &sc.ks
	*ctr = *iv
	for len(buf) > 0 {
		b.Encrypt(ks[:], ctr[:])
		n := min(16, len(buf))
		for i := 0; i < n; i++ {
			buf[i] ^= ks[i]
		}
		buf = buf[n:]
		for i := 15; i >= 0; i-- {
			ctr[i]++
			if ctr[i] != 0 {
				break
			}
		}
	}
}

// xorBlake2b is Salamander's transform: key = BLAKE2b-256(password ‖ salt),
// repeated over the payload.
func xorBlake2b(password, salt, buf []byte) {
	var in [96]byte
	n := copy(in[:], password)
	n += copy(in[n:], salt)
	key := blake2b.Sum256(in[:n])
	for i := range buf {
		buf[i] ^= key[i%32]
	}
}

func xorChaCha20(key []byte, nonce *[12]byte, buf []byte) {
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce[:])
	if err != nil {
		return
	}
	c.XORKeyStream(buf, buf)
}

// siphash24 computes SipHash-2-4 over a ‖ b without copying.
func siphash24(k0, k1 uint64, a, b []byte) uint64 {
	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573
	total := len(a) + len(b)
	compress := func(m uint64) {
		v3 ^= m
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
		v0 ^= m
	}
	// Whole words of a, the word straddling a and b, then whole words of b.
	for len(a) >= 8 {
		compress(binary.LittleEndian.Uint64(a))
		a = a[8:]
	}
	var w [8]byte
	n := copy(w[:], a)
	k := copy(w[n:], b)
	b = b[k:]
	if n+k == 8 {
		compress(binary.LittleEndian.Uint64(w[:]))
		for len(b) >= 8 {
			compress(binary.LittleEndian.Uint64(b))
			b = b[8:]
		}
		w = [8]byte{}
		copy(w[:], b)
	}
	w[7] = byte(total)
	compress(binary.LittleEndian.Uint64(w[:]))
	v2 ^= 0xff
	for range 4 {
		v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	}
	return v0 ^ v1 ^ v2 ^ v3
}

func sipRound(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13) ^ v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16) ^ v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21) ^ v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17) ^ v2
	v2 = bits.RotateLeft64(v2, 32)
	return v0, v1, v2, v3
}
