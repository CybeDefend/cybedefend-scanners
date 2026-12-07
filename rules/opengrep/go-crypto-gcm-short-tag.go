//go:build ignore

// Annotated test file for go-crypto-gcm-short-tag. Deliberately vulnerable: do not run.
package sealer

import "crypto/cipher"

const tagSize = 16

func tags(block cipher.Block, n int) {
	// ruleid: go-crypto-gcm-short-tag
	a, _ := cipher.NewGCMWithTagSize(block, 8)
	// ruleid: go-crypto-gcm-short-tag
	b, _ := cipher.NewGCMWithTagSize(block, 12)
	// ok: go-crypto-gcm-short-tag
	c, _ := cipher.NewGCMWithTagSize(block, 16)
	// ok: go-crypto-gcm-short-tag
	d, _ := cipher.NewGCMWithTagSize(block, tagSize)
	// ok: go-crypto-gcm-short-tag
	e, _ := cipher.NewGCMWithTagSize(block, n)
	// ok: go-crypto-gcm-short-tag
	f, _ := cipher.NewGCM(block)
	_, _, _, _, _, _ = a, b, c, d, e, f
}
