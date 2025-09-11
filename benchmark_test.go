// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// The source code in this file is a modified copy of
// https://go.dev/src/crypto/cipher/benchmark_test.go
// and has been adapted for ECB mode.
// All changes are released under the same license.

package ecb2go_test

import (
	"crypto/aes"
	"testing"

	"github.com/antoniorauso/ecb2go"
)

func BenchmarkAESEncrypt1K(b *testing.B) {
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))

	var key [16]byte
	aes, _ := aes.NewCipher(key[:])
	cbc := ecb2go.NewEncrypter(aes)
	for i := 0; i < b.N; i++ {
		cbc.CryptBlocks(buf, buf)
	}
}

func BenchmarkAESDecrypt1K(b *testing.B) {
	buf := make([]byte, 1024)
	b.SetBytes(int64(len(buf)))

	var key [16]byte
	aes, _ := aes.NewCipher(key[:])
	cbc := ecb2go.NewDecrypter(aes)
	for i := 0; i < b.N; i++ {
		cbc.CryptBlocks(buf, buf)
	}
}
