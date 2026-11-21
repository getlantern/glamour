package glamour

import "crypto/cipher"

func stdCTR(k *keys, iv [16]byte, buf []byte) {
	cipher.NewCTR(k.block, iv[:]).XORKeyStream(buf, buf)
}
