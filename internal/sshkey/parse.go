package sshkey

import (
	_base64 "encoding/base64"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
)

var allowedTypes = map[string]bool{
	"ssh-ed25519":         true,
	"ssh-rsa":             true,
	"ecdsa-sha2-nistp256": true,
	"ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true,
}

const (
	maxLineLen = 16384
	maxB64Len  = 8192
	rsaMinBits = 2048
)

// ParsePublicKey parses one OpenSSH public-key line, rejecting any options
// prefix, weak algorithms, and type/blob mismatch.
func ParsePublicKey(line string) (*PublicKey, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("empty public key")
	}
	if len(line) > maxLineLen {
		return nil, errors.New("public key too long")
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return nil, ErrInvalidPubkey
	}
	keyType, b64 := parts[0], parts[1]
	comment := ""
	if len(parts) == 3 {
		comment = strings.TrimSpace(parts[2])
	}
	// First token must be exactly a whitelisted type — rejects any options prefix.
	if !allowedTypes[keyType] {
		return nil, ErrInvalidPubkey
	}
	if len(b64) > maxB64Len {
		return nil, ErrInvalidPubkey
	}
	blob, err := _base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, ErrInvalidPubkey
	}
	if blobType(blob) != keyType {
		return nil, ErrInvalidPubkey
	}
	if keyType == "ssh-rsa" && rsaModulusBits(blob) < rsaMinBits {
		return nil, ErrInvalidPubkey
	}
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + strings.TrimRight(_base64.StdEncoding.EncodeToString(sum[:]), "=")
	return &PublicKey{Type: keyType, Base64: b64, Comment: comment, Fingerprint: fp}, nil
}

// blobType reads the first length-prefixed string from the SSH key blob.
func blobType(blob []byte) string {
	s, _, ok := readString(blob, 0)
	if !ok {
		return ""
	}
	return string(s)
}

func readString(blob []byte, off int) (s []byte, next int, ok bool) {
	if off+4 > len(blob) {
		return nil, 0, false
	}
	n := binary.BigEndian.Uint32(blob[off:])
	off += 4
	if off+int(n) > len(blob) {
		return nil, 0, false
	}
	return blob[off : off+int(n)], off + int(n), true
}

// rsaModulusBits: ssh-rsa blob = string("ssh-rsa") + mpint(e) + mpint(n).
func rsaModulusBits(blob []byte) int {
	off := 0
	_, off, ok := readString(blob, off)
	if !ok {
		return 0
	}
	_, off, ok = readString(blob, off) // e
	if !ok {
		return 0
	}
	nBytes, _, ok := readString(blob, off) // n
	if !ok {
		return 0
	}
	// trim leading zero (sign octet), count bits
	v := nBytes
	for len(v) > 0 && v[0] == 0 {
		v = v[1:]
	}
	bits := len(v) * 8
	if len(v) > 0 {
		for b := uint(7); b >= 0; b-- {
			if v[0]&(1<<b) != 0 {
				break
			}
			bits--
		}
	}
	return bits
}
