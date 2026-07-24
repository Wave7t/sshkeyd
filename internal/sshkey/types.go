package sshkey

import "errors"

// PublicKey represents one parsed OpenSSH public-key line.
type PublicKey struct {
	Type        string // ssh-ed25519 / ssh-rsa / ecdsa-sha2-nistp*
	Base64      string // base64 key blob
	Comment     string
	Fingerprint string // SHA256:<base64 nopad>
}

// User is a resolved system account.
type User struct {
	Username string
	UID      int
	GID      int
	HomeDir  string
}

// UserResolver maps a username to a system account (abstracted for testing).
type UserResolver interface {
	Lookup(username string) (*User, error)
}

// 哨兵错误（与契约错误码一一映射，见 internal/api）
var (
	ErrInvalidPubkey = errors.New("invalid public key")
	ErrKeyExists     = errors.New("key already exists")
	ErrKeyNotFound   = errors.New("key not found")
	ErrInvalidUser   = errors.New("invalid or unauthorized username")
	ErrBadOwner      = errors.New("home directory owner/permissions unsafe")
)
