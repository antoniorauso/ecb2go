# Electronic Codebook (ECB) mode in Go

[![Go Reference](https://pkg.go.dev/badge/github.com/antoniorauso/ecb2go.svg)](https://pkg.go.dev/github.com/antoniorauso/ecb2go)
[![License](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)
![Security](https://img.shields.io/badge/security-insecure-red)

`ecb2go` is a Go implementation of the Electronic Codebook (ECB) block cipher mode.

This package provides an interface compatible with Go’s standard library `cipher.BlockMode`.

### Security warning

> The **Electronic Codebook (ECB)** mode is considered **insecure** and should be used only for compatibility with legacy systems, not for security.

## Installation

```bash
go get github.com/antoniorauso/ecb2go
```

## Examples

For complete examples, see the tests in this package.

## License

Distributed under the BSD-3-Clause license. See [LICENSE](./LICENSE) for details.