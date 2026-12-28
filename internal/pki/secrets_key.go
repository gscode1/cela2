package pki

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GenerateSecretsKey returns a random 32-byte key as 64 hex chars.
func GenerateSecretsKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// ParseSecretsKey decodes a 64-char hex key, ignoring surrounding whitespace.
func ParseSecretsKey(raw string) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(key) != 32 {
		return nil, errors.New("secrets key must be 32 bytes (64 hex chars)")
	}
	return key, nil
}

// LoadSecretsKey reads a 32-byte hex key from path and never creates it: a node joining an
// existing cluster could not decrypt anything with a new key.
func LoadSecretsKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := ParseSecretsKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// LoadOrCreateSecretsKey reads a 32-byte hex key from path, creating it (0600) only if missing.
func LoadOrCreateSecretsKey(path string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		return ParseSecretsKey(string(data))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	hexKey, err := GenerateSecretsKey()
	if err != nil {
		return nil, err
	}
	// O_EXCL: a key created since the read above must never be overwritten.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, writeErr := f.WriteString(hexKey + "\n")
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return nil, err
	}
	return ParseSecretsKey(hexKey)
}
