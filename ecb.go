// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// The source code in this file is a modified copy of
// https://go.dev/src/crypto/cipher/cbc.go
// and has been adapted for ECB mode.
// All changes are released under the same license.

// Package ecb implements the Electronic Codebook (ECB) block cipher mode.
//
// ECB is a legacy mode and its deterministic nature makes it vulnerable to
// pattern leakage and identical-block disclosure (see NIST SP 800-38A, pp 08-09). It should only be used
// where compatibility with legacy systems, not security, is the goal.
//
// Deprecated: any new system should use AES (from crypto/aes, if necessary in
// an AEAD mode like crypto/cipher.NewGCM) or XChaCha20-Poly1305 (from
// golang.org/x/crypto/chacha20poly1305).

package ecb2go

import (
	"crypto/cipher"

	"github.com/antoniorauso/ecb2go/internal/alias"
)

type ecb struct {
	b         cipher.Block
	blockSize int
}

func newECB(b cipher.Block) *ecb {
	return &ecb{
		b:         b,
		blockSize: b.BlockSize(),
	}
}

type encrypter ecb

// NewEncrypter returns a cipher.BlockMode which encrypts in electronic codebook
// mode, using the given Block.
func NewEncrypter(b cipher.Block) cipher.BlockMode {
	return (*encrypter)(newECB(b))
}

var _ cipher.BlockMode = (*encrypter)(nil)

func (x *encrypter) BlockSize() int { return x.blockSize }

func (x *encrypter) CryptBlocks(dst, src []byte) {
	if len(src)%x.blockSize != 0 {
		panic("ecb2go: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("ecb2go: output smaller than input")
	}
	if alias.InexactOverlap(dst[:len(src)], src) {
		panic("ecb2go: invalid buffer overlap")
	}

	for len(src) > 0 {
		x.b.Encrypt(dst[:x.blockSize], src[:x.blockSize])
		src = src[x.blockSize:]
		dst = dst[x.blockSize:]
	}
}

type decrypter ecb

// NewDecrypter returns a cipher.BlockMode which decrypts in electronic codebook
// mode, using the given Block.
func NewDecrypter(b cipher.Block) cipher.BlockMode {
	return (*decrypter)(newECB(b))
}

var _ cipher.BlockMode = (*decrypter)(nil)

func (x *decrypter) BlockSize() int { return x.blockSize }

func (x *decrypter) CryptBlocks(dst, src []byte) {
	if len(src)%x.blockSize != 0 {
		panic("ecb2go: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("ecb2go: output smaller than input")
	}
	if alias.InexactOverlap(dst[:len(src)], src) {
		panic("ecb2go: invalid buffer overlap")
	}
	if len(src) == 0 {
		return
	}

	for len(src) > 0 {
		x.b.Decrypt(dst[:x.blockSize], src[:x.blockSize])
		src = src[x.blockSize:]
		dst = dst[x.blockSize:]
	}
}
