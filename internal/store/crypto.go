package store

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/gscode1/cela2/internal/pki"
)

const (
	sealedPrefix    = "enc:v1:"
	rawSealedMagic  = "CELAENC1"
	rawStreamMagic  = "CELAENC2"
	streamChunkSize = 64 << 10
)

// ErrSizeLimitExceeded is returned when streaming decryption or unsealed copy exceeds maxBytes.
var ErrSizeLimitExceeded = errors.New("size limit exceeded")

// SealedStreamOverhead bounds the header, nonce, length prefix, and GCM tag bytes
// added by CELAENC1 or CELAENC2 over a plaintext of maxPlaintextBytes.
func SealedStreamOverhead(maxPlaintextBytes int64) int64 {
	if maxPlaintextBytes <= 0 {
		return 64
	}
	return max(int64(64), 20+(maxPlaintextBytes/streamChunkSize+2)*20)
}

// IsRawSealed reports whether data carries a binary AES-256-GCM envelope prefix.
func IsRawSealed(data []byte) bool {
	return bytes.HasPrefix(data, []byte(rawSealedMagic)) || bytes.HasPrefix(data, []byte(rawStreamMagic))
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

// OpenRaw decrypts a blob produced by SealRaw (CELAENC1) or SealStream (CELAENC2).
func (s *Sealer) OpenRaw(aad string, stored []byte) ([]byte, error) {
	if bytes.HasPrefix(stored, []byte(rawStreamMagic)) {
		var buf bytes.Buffer
		if err := s.OpenStream(aad, bytes.NewReader(stored), &buf, 0); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return s.openLegacyRaw(aad, stored)
}

func (s *Sealer) openLegacyRaw(aad string, stored []byte) ([]byte, error) {
	if !bytes.HasPrefix(stored, []byte(rawSealedMagic)) {
		return nil, errors.New("stored blob is not encrypted with CELAENC1")
	}
	payload := stored[len(rawSealedMagic):]
	ns := s.aead.NonceSize()
	if len(payload) < ns {
		return nil, errors.New("sealed blob truncated")
	}
	return s.aead.Open(nil, payload[:ns], payload[ns:], []byte(aad))
}

func streamChunkAAD(aad string, idx uint64, final bool) []byte {
	out := make([]byte, len(aad)+10)
	copy(out, aad)
	out[len(aad)] = 0
	binary.BigEndian.PutUint64(out[len(aad)+1:], idx)
	if final {
		out[len(out)-1] = 1
	}
	return out
}

func streamChunkNonce(base []byte, idx uint64) []byte {
	nonce := bytes.Clone(base)
	off := len(nonce) - 8
	binary.BigEndian.PutUint64(nonce[off:], binary.BigEndian.Uint64(nonce[off:])^idx)
	return nonce
}

// SealStream encrypts r to w using chunked AES-256-GCM (CELAENC2), authenticating
// each chunk's index, aad, and final-chunk marker so truncation, reordering, and
// trailing bytes are all rejected.
func (s *Sealer) SealStream(aad string, r io.Reader, w io.Writer) error {
	ns := s.aead.NonceSize()
	baseNonce := make([]byte, ns)
	if _, err := rand.Read(baseNonce); err != nil {
		return err
	}
	if _, err := w.Write([]byte(rawStreamMagic)); err != nil {
		return err
	}
	if _, err := w.Write(baseNonce); err != nil {
		return err
	}
	br := bufio.NewReaderSize(r, streamChunkSize)
	buf := make([]byte, streamChunkSize)
	var ctBuf []byte
	var lenBuf [4]byte

	for idx := uint64(0); ; idx++ {
		n, err := io.ReadFull(br, buf)
		final := false
		switch {
		case errors.Is(err, io.EOF):
			// Emit a final empty chunk on 0-byte input so truncation to 0 chunks fails.
			final = true
			n = 0
		case errors.Is(err, io.ErrUnexpectedEOF):
			final = true
		case err != nil:
			return err
		default:
			_, peekErr := br.Peek(1)
			if errors.Is(peekErr, io.EOF) {
				final = true
			} else if peekErr != nil {
				return peekErr
			}
		}
		ctBuf = s.aead.Seal(ctBuf[:0], streamChunkNonce(baseNonce, idx), buf[:n], streamChunkAAD(aad, idx, final))
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ctBuf)))
		if _, err := w.Write(lenBuf[:]); err != nil {
			return err
		}
		if _, err := w.Write(ctBuf); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

// OpenStream decrypts a CELAENC2 or legacy CELAENC1 stream from r to w while enforcing
// maxPlaintextBytes (when > 0).
func (s *Sealer) OpenStream(aad string, r io.Reader, w io.Writer, maxPlaintextBytes int64) error {
	br := bufio.NewReaderSize(r, streamChunkSize+64)
	var magic [8]byte
	if _, err := io.ReadFull(br, magic[:]); err != nil {
		return errors.New("sealed stream truncated")
	}
	if string(magic[:]) == rawSealedMagic {
		var rest []byte
		var err error
		if maxPlaintextBytes > 0 {
			limit := maxPlaintextBytes + 64
			rest, err = io.ReadAll(io.LimitReader(br, limit+1))
			if err != nil {
				return err
			}
			if int64(len(rest)) > limit {
				return ErrSizeLimitExceeded
			}
		} else {
			rest, err = io.ReadAll(br)
			if err != nil {
				return err
			}
		}
		full := make([]byte, len(magic)+len(rest))
		copy(full, magic[:])
		copy(full[len(magic):], rest)
		plain, err := s.openLegacyRaw(aad, full)
		if err != nil {
			return err
		}
		if maxPlaintextBytes > 0 && int64(len(plain)) > maxPlaintextBytes {
			return ErrSizeLimitExceeded
		}
		_, err = w.Write(plain)
		return err
	}
	if string(magic[:]) != rawStreamMagic {
		return errors.New("stored blob is not encrypted with CELAENC1 or CELAENC2")
	}

	ns := s.aead.NonceSize()
	baseNonce := make([]byte, ns)
	if _, err := io.ReadFull(br, baseNonce); err != nil {
		return errors.New("sealed stream truncated")
	}
	overhead := uint32(s.aead.Overhead())
	maxCT := uint32(streamChunkSize) + overhead
	ctBuf := make([]byte, maxCT)
	var plainBuf []byte
	var lenBuf [4]byte
	var written int64

	for idx := uint64(0); ; idx++ {
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return errors.New("sealed stream truncated")
		}
		ctLen := binary.BigEndian.Uint32(lenBuf[:])
		if ctLen < overhead || ctLen > maxCT {
			return fmt.Errorf("sealed stream invalid chunk length %d", ctLen)
		}
		if _, err := io.ReadFull(br, ctBuf[:ctLen]); err != nil {
			return errors.New("sealed stream truncated")
		}
		final := false
		_, peekErr := br.Peek(1)
		if errors.Is(peekErr, io.EOF) {
			final = true
		} else if peekErr != nil {
			return peekErr
		}
		plain, err := s.aead.Open(plainBuf[:0], streamChunkNonce(baseNonce, idx), ctBuf[:ctLen], streamChunkAAD(aad, idx, final))
		if err != nil {
			return err
		}
		plainBuf = plain
		if maxPlaintextBytes > 0 && int64(len(plain)) > maxPlaintextBytes-written {
			return ErrSizeLimitExceeded
		}
		if len(plain) > 0 {
			if _, err := w.Write(plain); err != nil {
				return err
			}
			written += int64(len(plain))
		}
		if final {
			return nil
		}
	}
}
