package sshkey

import (
	"os"
	"path/filepath"
)

// newTestStoreShared backs both the internal/sshkey tests and the cross-package
// (internal/api) tests via the exported wrapper NewTestStore.
//
// Why a regular (non _test.go) file? Go's `export_test.go` mechanism only
// exposes internal symbols to the *same* package's external test binary
// (`package foo_test`); it does NOT make them visible to other packages'
// tests (e.g. internal/api), which link the non-test build of internal/sshkey.
// To share test scaffolding across packages we therefore provide a real,
// exported helper. It is never called from production code (dead-code-eliminated
// from the sshkeyd binary).
//
// It does NOT take *testing.T because os.MkdirTemp is used instead, so the
// exported wrapper NewTestStore can call it without a test context.
func newTestStoreShared() (*Store, *User, string) {
	root, err := os.MkdirTemp("", "sshkeyd-store-")
	if err != nil {
		panic(err)
	}
	s := NewStore(filepath.Join(root, "home"), 0, fakeResolverForShared{root: root})
	u, err := s.ValidateUser("alice")
	if err != nil {
		// fakeResolverForShared creates the dir on Lookup; if ValidateUser still
		// fails for any reason, surface a clear panic so tests fail loudly.
		panic("newTestStoreShared: ValidateUser(alice): " + err.Error())
	}
	return s, u, root
}

// NewTestStore is the cross-package test entry point. It builds a Store over a
// fresh temp home_root with a fake resolver that creates a "alice" home dir
// owned by the running test process. Returns (store, validated-alice-user,
// tempRoot). The tempRoot is NOT auto-cleaned (callers that want cleanup can
// os.RemoveAll it themselves).
func NewTestStore() (*Store, *User, string) {
	return newTestStoreShared()
}

// fakeResolverForShared mirrors the fakeResolver in store_test.go but lives in
// a non-test file so the cross-package helper can use it. Both produce the
// same shape; kept separate to avoid perturbing store_test.go's fixture.
type fakeResolverForShared struct {
	root string
}

func (f fakeResolverForShared) Lookup(username string) (*User, error) {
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
