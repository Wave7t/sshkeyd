package sshkey

import (
	"os/user"
	"strconv"
)

// lookupUser resolves a username via the system passwd database.
func lookupUser(username string) (*User, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, err
	}
	return &User{Username: username, UID: uid, GID: gid, HomeDir: u.HomeDir}, nil
}
