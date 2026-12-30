// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// cacheAADLabel opens the additional authenticated data of every sealed
// record, so a box made for anything else never opens here.
const cacheAADLabel = "iya-token-cache/v1"

// recordSealer is the random keys of one in-memory table: an AES-256-GCM
// key that seals its records and an HMAC-SHA-256 key that makes its slot
// keys. Both are made with the table, held only in its memory, never
// exported and never printed.
type recordSealer struct {
	namespace string
	aead      cipher.AEAD
	index     []byte
}

func newRecordSealer(namespace string) (*recordSealer, error) {
	key := make([]byte, 32)
	index := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if _, err := rand.Read(index); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	wipe(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &recordSealer{namespace: namespace, aead: aead, index: index}, nil
}

func (s *recordSealer) String() string { return "saml.recordSealer{[redacted]}" }

func (s *recordSealer) GoString() string { return s.String() }

func (s *recordSealer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }

// slot is the table key for an identifier: never the identifier.
func (s *recordSealer) slot(id string) string {
	mac := hmac.New(sha256.New, s.index)
	mac.Write([]byte(s.namespace + "\x00" + id))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *recordSealer) aad(slot string) []byte {
	var out []byte
	for _, part := range []string{cacheAADLabel, s.namespace, slot} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

// seal is the nonce (fresh per call) and the ciphertext of value's JSON.
func (s *recordSealer) seal(slot string, value any) ([]byte, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	defer wipe(plain)
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, s.aead.Seal(nil, nonce, plain, s.aad(slot))...), nil
}

var errSealedRecord = errors.New("a sealed record did not open")

func (s *recordSealer) open(slot string, box []byte) (*SessionRecord, error) {
	size := s.aead.NonceSize()
	if len(box) < size {
		return nil, errSealedRecord
	}
	plain, err := s.aead.Open(nil, box[:size], box[size:], s.aad(slot))
	if err != nil {
		return nil, errSealedRecord
	}
	defer wipe(plain)
	var record SessionRecord
	if json.Unmarshal(plain, &record) != nil {
		return nil, errSealedRecord
	}
	return &record, nil
}

// wipe overwrites b. Go copies strings and may move memory, so this is a
// best effort: it shortens the time a plaintext buffer lives, no more.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
