package sshkey

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeResolver returns a fixed user whose HomeDir is under a temp root and
// whose UID/GID match the running test process (so chown/chmod succeed without root).
type fakeResolver struct {
	root string
}

func (f fakeResolver) Lookup(username string) (*User, error) {
	uid := os.Getuid()
	gid := os.Getgid()
	home := filepath.Join(f.root, "home", username)
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chown(home, uid, gid); err != nil {
		return nil, err
	}
	return &User{Username: username, UID: uid, GID: gid, HomeDir: home}, nil
}

// newTestStore builds a store whose minUID is 0 so the fake user (running as
// the test process uid, often 501 on macOS) passes the uid floor. The non-root
// guard is still exercised because ValidateUser rejects username=="root".
func newTestStore(t *testing.T) (*Store, *User) {
	t.Helper()
	root := t.TempDir()
	s := NewStore(filepath.Join(root, "home"), 0, fakeResolver{root: root})
	u, err := s.ValidateUser("alice")
	if err != nil {
		t.Fatalf("ValidateUser: %v", err)
	}
	return s, u
}

func TestWriteAndList(t *testing.T) {
	s, u := newTestStore(t)
	pub, _ := ParsePublicKey(ed25519Pub)
	if err := s.WriteKey(u, pub, "laptop"); err != nil {
		t.Fatalf("WriteKey: %v", err)
	}
	keys, err := s.ListKeys(u)
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != 1 || keys[0].Fingerprint != pub.Fingerprint {
		t.Errorf("keys=%v", keys)
	}
	// authorized_keys mode 0600, owned by uid
	st, _ := os.Stat(filepath.Join(u.HomeDir, ".ssh", "authorized_keys"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode=%v", st.Mode().Perm())
	}
}

func TestWriteDuplicateIsIdempotent(t *testing.T) {
	s, u := newTestStore(t)
	pub, _ := ParsePublicKey(ed25519Pub)
	if err := s.WriteKey(u, pub, "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteKey(u, pub, "x"); err != ErrKeyExists {
		t.Errorf("second WriteKey err=%v want ErrKeyExists", err)
	}
	if keys, _ := s.ListKeys(u); len(keys) != 1 {
		t.Errorf("expected 1 key, got %d", len(keys))
	}
}

func TestRemove(t *testing.T) {
	s, u := newTestStore(t)
	pub, _ := ParsePublicKey(ed25519Pub)
	s.WriteKey(u, pub, "x")
	if err := s.RemoveKey(u, pub.Fingerprint); err != nil {
		t.Fatalf("RemoveKey: %v", err)
	}
	if keys, _ := s.ListKeys(u); len(keys) != 0 {
		t.Errorf("expected 0 keys, got %d", len(keys))
	}
}

func TestRemoveMissingIsIdempotent(t *testing.T) {
	s, u := newTestStore(t)
	if err := s.RemoveKey(u, "SHA256:unknown"); err != ErrKeyNotFound {
		t.Errorf("err=%v want ErrKeyNotFound", err)
	}
}

func TestValidateUserRejectsBadUsername(t *testing.T) {
	root := t.TempDir()
	s := NewStore(filepath.Join(root, "home"), 0, fakeResolver{root: root})
	for _, bad := range []string{"root", "../etc", "a b", "UPPER", ""} {
		if _, err := s.ValidateUser(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestValidateUserRejectsLowUID confirms the uid floor is enforced even for a
// well-shaped username + valid home dir (the production non-root invariant).
func TestValidateUserRejectsLowUID(t *testing.T) {
	root := t.TempDir()
	// minUID above the running uid => the fake user is rejected.
	s := NewStore(filepath.Join(root, "home"), os.Getuid()+1, fakeResolver{root: root})
	if _, err := s.ValidateUser("alice"); err == nil {
		t.Error("accepted uid below floor")
	}
}
