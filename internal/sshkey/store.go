package sshkey

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

var usernameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Store writes/removes SSH public keys into per-user authorized_keys files.
// All file operations are serialized by a mutex and made atomic via temp+rename.
type Store struct {
	homeRoot string
	minUID   int
	resolve  UserResolver
	mu       sync.Mutex
}

// NewStore builds a Store rooted at homeRoot. minUID is the inclusive lower
// bound for acceptable account uids (rejects system accounts / root).
func NewStore(homeRoot string, minUID int, resolve UserResolver) *Store {
	return &Store{homeRoot: homeRoot, minUID: minUID, resolve: resolve}
}

// ValidateUser checks the username shape and resolves it via UserResolver,
// enforcing uid floor, non-root, home dir under homeRoot, and home dir ownership.
func (s *Store) ValidateUser(username string) (*User, error) {
	if username == "root" || !usernameRe.MatchString(username) {
		return nil, ErrInvalidUser
	}
	u, err := s.resolve.Lookup(username)
	if err != nil || u == nil {
		return nil, ErrInvalidUser
	}
	if u.UID < s.minUID {
		return nil, ErrInvalidUser
	}
	// Home dir must be <homeRoot>/<username> and exist.
	expected := filepath.Join(s.homeRoot, username)
	if !samePath(u.HomeDir, expected) {
		return nil, ErrInvalidUser
	}
	info, err := os.Stat(u.HomeDir)
	if err != nil {
		return nil, ErrInvalidUser
	}
	if !info.IsDir() {
		return nil, ErrBadOwner
	}
	// Home dir owner must be the account uid.
	if stat, ok := owner(info); ok && stat != u.UID {
		return nil, ErrBadOwner
	}
	return u, nil
}

// WriteKey appends a public key, refusing duplicates.
func (s *Store) WriteKey(u *User, pub *PublicKey, label string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeLocked(u, pub, label)
}

// RemoveKey removes a key by fingerprint; missing key is ErrKeyNotFound.
func (s *Store) RemoveKey(u *User, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeLocked(u, fingerprint)
}

// ListKeys returns the fingerprints of all currently-installed keys.
func (s *Store) ListKeys(u *User) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pubs, err := s.readAuthorizedKeys(u)
	if err != nil {
		return nil, err
	}
	fps := make([]string, 0, len(pubs))
	for _, p := range pubs {
		fps = append(fps, p.Fingerprint)
	}
	return fps, nil
}

// --- locked helpers ---

func (s *Store) writeLocked(u *User, pub *PublicKey, label string) error {
	pubs, err := s.readAuthorizedKeys(u)
	if err != nil {
		return err
	}
	for _, p := range pubs {
		if p.Fingerprint == pub.Fingerprint {
			return ErrKeyExists
		}
	}
	pubs = append(pubs, pub)
	return s.writeAuthorizedKeys(u, pubs, label)
}

func (s *Store) removeLocked(u *User, fingerprint string) error {
	pubs, err := s.readAuthorizedKeys(u)
	if err != nil {
		return err
	}
	kept := pubs[:0]
	found := false
	for _, p := range pubs {
		if p.Fingerprint == fingerprint {
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return ErrKeyNotFound
	}
	return s.writeAuthorizedKeys(u, kept, "")
}

// readAuthorizedKeys parses ~/.ssh/authorized_keys; missing file => empty.
func (s *Store) readAuthorizedKeys(u *User) ([]*PublicKey, error) {
	path := filepath.Join(u.HomeDir, ".ssh", "authorized_keys")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []*PublicKey
	for _, line := range splitLines(string(data)) {
		if line == "" {
			continue
		}
		p, err := ParsePublicKey(line)
		if err != nil {
			continue // skip malformed lines (defensive)
		}
		out = append(out, p)
	}
	return out, nil
}

// writeAuthorizedKeys atomically rewrites ~/.ssh/authorized_keys with mode 0600,
// owner = u.UID, via temp file + fsync + rename. label is applied to keys that
// have no comment.
func (s *Store) writeAuthorizedKeys(u *User, pubs []*PublicKey, label string) error {
	dir := filepath.Join(u.HomeDir, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// .ssh dir owner must be u.UID (refuse otherwise).
	if info, err := os.Stat(dir); err == nil {
		if ownerUID, ok := owner(info); ok && ownerUID != u.UID {
			return ErrBadOwner
		}
	}
	var buf []byte
	for _, p := range pubs {
		comment := p.Comment
		if comment == "" {
			comment = label
		}
		if comment == "" {
			comment = "sshkeyd"
		}
		buf = append(buf, []byte(p.Type+" "+p.Base64+" "+comment+"\n")...)
	}
	tmp, err := os.CreateTemp(dir, ".authorized_keys.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if _, err := tmp.Write(buf); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Chown(tmpName, u.UID, u.GID); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(dir, "authorized_keys"))
}

// --- helpers ---

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			line := s[start:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			out = append(out, line)
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func samePath(a, b string) bool {
	aa, _ := filepath.Abs(filepath.Clean(a))
	bb, _ := filepath.Abs(filepath.Clean(b))
	return aa == bb
}

// owner returns the uid of a FileInfo (delegates to the platform helper).
func owner(info os.FileInfo) (int, bool) {
	return fileOwner(info)
}

// OSResolver is the production UserResolver backed by os/user.Lookup.
type OSResolver struct{}

// Lookup resolves a username via the system passwd database.
func (OSResolver) Lookup(username string) (*User, error) {
	u, err := lookupUser(username)
	if err != nil {
		return nil, err
	}
	return u, nil
}
