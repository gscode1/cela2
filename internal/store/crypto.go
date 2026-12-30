package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/gscode1/cela2/internal/pki"
)

const (
	sealedPrefix   = "enc:v1:"
	rawSealedMagic = "CELAENC1"
)

// IsRawSealed reports whether data carries the binary AES-256-GCM envelope prefix.
func IsRawSealed(data []byte) bool {
	return bytes.HasPrefix(data, []byte(rawSealedMagic))
}

// Sealer encrypts whole etcd records with AES-256-GCM bound to their etcd key as AAD.
type Sealer struct {
	aead cipher.AEAD
}

func GenerateSecretsKey() (string, error) {
	return pki.GenerateSecretsKey()
}

// LoadSecretsKey reads a 32-byte hex key from path, failing if it is missing.
func LoadSecretsKey(path string) ([]byte, error) {
	return pki.LoadSecretsKey(path)
}

// LoadOrCreateSecretsKey reads a 32-byte hex key from path, creating it (0600) only if missing.
func LoadOrCreateSecretsKey(path string) ([]byte, error) {
	return pki.LoadOrCreateSecretsKey(path)
}

func ParseSecretsKey(raw string) ([]byte, error) {
	return pki.ParseSecretsKey(raw)
}

func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("secrets key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

func (s *Sealer) Seal(aad string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := s.aead.Seal(nonce, nonce, plaintext, []byte(aad))
	return []byte(sealedPrefix + base64.StdEncoding.EncodeToString(ct)), nil
}

func (s *Sealer) Open(aad string, stored []byte) ([]byte, error) {
	if !bytes.HasPrefix(stored, []byte(sealedPrefix)) {
		return nil, errors.New("stored secret is not encrypted with enc:v1")
	}
	raw, err := base64.StdEncoding.DecodeString(string(stored[len(sealedPrefix):]))
	if err != nil {
		return nil, fmt.Errorf("decode sealed secret: %w", err)
	}
	ns := s.aead.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("sealed secret truncated")
	}
	return s.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
}

// SealRaw encrypts binary blobs (such as state archives) without base64 overhead,
// binding the ciphertext to aad.
func (s *Sealer) SealRaw(aad string, plaintext []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	out := make([]byte, len(rawSealedMagic)+ns, len(rawSealedMagic)+ns+len(plaintext)+s.aead.Overhead())
	copy(out, rawSealedMagic)
	nonce := out[len(rawSealedMagic):]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(out, nonce, plaintext, []byte(aad)), nil
}

// OpenRaw decrypts a blob produced by SealRaw.
func (s *Sealer) OpenRaw(aad string, stored []byte) ([]byte, error) {
	if !IsRawSealed(stored) {
		return nil, errors.New("stored blob is not encrypted with CELAENC1")
	}
	payload := stored[len(rawSealedMagic):]
	ns := s.aead.NonceSize()
	if len(payload) < ns {
		return nil, errors.New("sealed blob truncated")
	}
	return s.aead.Open(nil, payload[:ns], payload[ns:], []byte(aad))
}
