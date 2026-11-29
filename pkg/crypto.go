package covertdns

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// AesKeySize is the required key length for the AES-GCM helpers below.
// We standardise on AES-256.
const AesKeySize = 32

// ErrInvalidKey is returned when a caller supplies a key that is not a valid
// AES key length.
var ErrInvalidKey = errors.New("covertdns: AES key must be 16, 24 or 32 bytes")

// encodeCiphertext base64-encodes raw ciphertext bytes using the DNS-safe
// URL alphabet without padding.
//
// Standard base64 uses '+' and '/', neither of which are legal characters in a
// DNS label. Because the encrypted payload is ultimately carried inside DNS
// question/answer names, we MUST use an alphabet that survives that transport.
// RawURLEncoding (base64url, no padding) only emits [A-Za-z0-9-_], all of which
// are valid DNS label bytes.
func encodeCiphertext(b []byte) []byte {
	return base64.RawURLEncoding.AppendEncode(nil, b)
}

// decodeCiphertext reverses encodeCiphertext. It tolerates the padded form too
// so that payloads produced by naive callers still decode.
func decodeCiphertext(b []byte) ([]byte, error) {
	if out, err := base64.RawURLEncoding.AppendDecode(nil, b); err == nil {
		return out, nil
	}
	// Fall back to the padded URL alphabet.
	return base64.URLEncoding.AppendDecode(nil, b)
}

// newGCM builds an AES-GCM AEAD from the supplied key and validates the key
// length up front so errors surface at construction time rather than mid-send.
func newGCM(key []byte) (cipher.AEAD, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("covertdns: creating AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("covertdns: creating GCM: %w", err)
	}
	return gcm, nil
}

// encryptAES seals plaintext with AES-GCM under key and returns a single byte
// slice of the form: nonce || ciphertext || tag.
//
// A fresh, cryptographically random 96-bit nonce is generated for every call.
// Reusing a nonce with GCM is catastrophic (it leaks the authentication key and
// plaintext XOR relationships), which is why the nonce is generated internally
// and never derived from the message or a counter that a caller could reset.
func encryptAES(plaintext, key []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("covertdns: generating nonce: %w", err)
	}

	// Seal appends ciphertext||tag to the nonce slice, so the returned slice is
	// exactly nonce || ciphertext || tag.
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return sealed, nil
}

// decryptAES opens a blob produced by encryptAES. It splits off the nonce,
// verifies the GCM tag, and returns the recovered plaintext.
func decryptAES(blob, key []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(blob) < nonceSize {
		return nil, errors.New("covertdns: ciphertext shorter than nonce")
	}
	nonce, ciphertext := blob[:nonceSize], blob[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		// This is what a wrong key or tampered ciphertext surfaces as. We do not
		// leak which one it was.
		return nil, errors.New("covertdns: decryption failed (bad key or tampered data)")
	}
	return plaintext, nil
}

// EncryptPayload marshals-and-encrypts in one step: it takes a raw JSON payload
// (as produced by callers before encoding), encrypts it, and returns a DNS-safe
// base64 string ready to be chunked into DNS questions/answers.
//
// This is the counterpart to the existing Encode64 but produces AES-GCM
// ciphertext instead of plaintext JSON. Use it on the wire in place of
// Encode64 when the AES_KEY is configured.
func EncryptPayload(plaintext, key []byte) ([]byte, error) {
	blob, err := encryptAES(plaintext, key)
	if err != nil {
		return nil, err
	}
	return encodeCiphertext(blob), nil
}

// DecryptPayload reverses EncryptPayload: it decodes the DNS-safe base64, then
// decrypts, returning the original plaintext JSON bytes.
func DecryptPayload(encoded, key []byte) ([]byte, error) {
	blob, err := decodeCiphertext(encoded)
	if err != nil {
		return nil, fmt.Errorf("covertdns: decoding ciphertext: %w", err)
	}
	return decryptAES(blob, key)
}

// GenerateAESKey returns a cryptographically random 32-byte key suitable for
// AES-256. Useful for provisioning real keys instead of the demo constant.
func GenerateAESKey() ([]byte, error) {
	key := make([]byte, AesKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("covertdns: generating key: %w", err)
	}
	return key, nil
}
