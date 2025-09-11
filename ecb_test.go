// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// The source code in this file is a modified copy of
// https://go.dev/src/crypto/cipher/cbc_test.go
// and has been adapted for ECB mode.
// All changes are released under the same license.

package ecb2go_test

import (
	"crypto/aes"
	"crypto/des"
	"fmt"
	"io"
	"math/rand"
	"testing"
	"time"

	"github.com/antoniorauso/ecb2go"
	"github.com/antoniorauso/ecb2go/internal/cryptotest"
)

// Test ECB block mode against the general cipher.BlockMode interface tester
func TestBlockMode(t *testing.T) {
	for _, keylen := range []int{128, 192, 256} {
		t.Run(fmt.Sprintf("AES-%d", keylen), func(t *testing.T) {
			rng := newRandReader(t)

			key := make([]byte, keylen/8)
			rng.Read(key)

			block, err := aes.NewCipher(key)
			if err != nil {
				panic(err)
			}

			cryptotest.TestBlockMode(t, block, ecb2go.NewEncrypter, ecb2go.NewDecrypter)
		})
	}

	t.Run("DES", func(t *testing.T) {
		rng := newRandReader(t)

		key := make([]byte, 8)
		rng.Read(key)

		block, err := des.NewCipher(key)
		if err != nil {
			panic(err)
		}

		cryptotest.TestBlockMode(t, block, ecb2go.NewEncrypter, ecb2go.NewDecrypter)
	})
}

func newRandReader(t *testing.T) io.Reader {
	seed := time.Now().UnixNano()
	t.Logf("Deterministic RNG seed: 0x%x", seed)
	return rand.New(rand.NewSource(seed))
}
