<p align="center">
  <img src="logo.svg" height="140" />
  <h3 align="center">MemGuard (Fork)</h3>
  <p align="center">
    Software enclave for storage of sensitive information in memory, hardened with Go <code>runtime/secret</code> and modern AEAD cryptography.
    <br><br>
    <a href="https://github.com/gh0stErr0r/memguard/actions/workflows/ci.yml">
      <img src="https://github.com/gh0stErr0r/memguard/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a>
    <a href="https://pkg.go.dev/github.com/gh0stErr0r/memguard">
      <img src="https://pkg.go.dev/badge/github.com/gh0stErr0r/memguard.svg" alt="Go Reference"></a>
  </p>
</p>

---

This package is a security-hardened fork of [awnumar/memguard](https://github.com/awnumar/memguard), featuring `runtime/secret` integration, `XChaCha20-Poly1305` encryption, `Argon2id` KDF, `NewBufferFromTerminal`, and kernel-level memory protections.

## Key Features
* **CPU Register & Stack Erasure:** Uses `runtime/secret.Do` to automatically wipe sensitive data from CPU registers and stack frames.
* **Modern Cryptography:** Replaces legacy encryption with `XChaCha20-Poly1305` and `Argon2id` key derivation.
* **Secure Input & Memory Management:** Includes `NewBufferFromTerminal`, direct system calls (`mmap`), `mlock`, guard pages, and process signal handlers (`CatchInterrupt`, `Purge`, `SafeExit`).

## Installation & Quick Start

```bash
go get github.com/gh0stErr0r/memguard
GOEXPERIMENT=runtimesecret go build ./...
```

For detailed usage, build flags, and license information, please refer to the repository documentation on [GitHub](https://github.com/gh0stErr0r/memguard).
