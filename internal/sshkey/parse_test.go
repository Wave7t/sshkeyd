package sshkey

import (
	"strings"
	"testing"
)

const (
	ed25519Pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEp9EKh/lQPQ0Z4l078xPXibMagjkseCAGkiANU5ILMw alice@laptop"
	ed25519FP  = "SHA256:P6SnK6crDlDwlxZK1Agoyp0YprIa7uhgjnx3zu0qYXM"
	rsa2048Pub = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC2s5Gtn+/EjTJd/pcRPdrnd5YajGa4/gKmX3xkgWGDxsGzVnQd8UtyiIVCvECSNiLCb55hmpT0RDkaddu4z0DD7h+ccs9DoK+VrhlU3NZN0xttrEw2jxg4xiDzF5fjMlvBGE5M2IADxsGpCufKXzUu+VRvclVtkHGCITJJqKaolevc0B7p44bSDCqwOp3L2jQJWX4iBYZfgZ1UR1m8SLQ3CKo1OiGnKT33EnLJMvWRQBY2m0JxFLWxHx1bLECkRlejF7GkQOUmjO/YSThd6yu2p1azuLBC+xSpaioJDC1k1W2Lr1NG6UaYmxBRABZcN2zjEobvJCj3rL6MH1moPosR bob@desktop"
	ecdsaPub   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKjr8oK4kEnw2rGX1LZ7w7LudXQAaEdocniJ+55p5zeCTFKHiwsFJtBrrV0HmNTvbaZagV4zO8rLCGL6nLF/RyY= carol@phone"
	ecdsaFP    = "SHA256:7KPeVZA5SQs92fRLBcIfrc8+HZeMILS4724PuGbcn5E"
	rsa1024Pub = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDno99bX1iXypCyBUlVPZIbHnxxQvOeU6eVxeg5iJawhsZ8an+wKQmQpZcp2E7k3WCh+bG1P67oGMgxWRQZ/SPAtf2i3Aj823NFIVX+L5304okkP66xo4149X90y3XndvG9qokLSULW+VN2tCmRg6D0HZ9qCpou1TgB40yDAzpK0w== weak@old"
	dsaPub     = "ssh-dss AAAAC3NzaC1kc3MAAACBAJ test@host"
)

func TestParseEd25519(t *testing.T) {
	k, err := ParsePublicKey(ed25519Pub)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if k.Type != "ssh-ed25519" || k.Fingerprint != ed25519FP || k.Comment != "alice@laptop" {
		t.Errorf("bad: %+v", k)
	}
}

func TestParseRSA2048(t *testing.T) {
	k, err := ParsePublicKey(rsa2048Pub)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if k.Type != "ssh-rsa" {
		t.Errorf("type=%s", k.Type)
	}
}

func TestParseECDSA(t *testing.T) {
	k, err := ParsePublicKey(ecdsaPub)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if k.Type != "ecdsa-sha2-nistp256" || k.Fingerprint != ecdsaFP {
		t.Errorf("bad: %+v", k)
	}
}

func TestParseRejectsOptions(t *testing.T) {
	line := `command="echo hacked" ` + ed25519Pub
	if _, err := ParsePublicKey(line); err == nil {
		t.Error("accepted options prefix")
	}
}

func TestParseRejectsDSA(t *testing.T) {
	if _, err := ParsePublicKey(dsaPub); err == nil {
		t.Error("accepted dss")
	}
}

func TestParseRejectsRSA1024(t *testing.T) {
	if _, err := ParsePublicKey(rsa1024Pub); err == nil {
		t.Error("accepted rsa1024")
	}
}

func TestParseRejectsTooLong(t *testing.T) {
	line := "ssh-ed25519 " + strings.Repeat("A", 20000) + " x@y"
	if _, err := ParsePublicKey(line); err == nil {
		t.Error("accepted huge")
	}
}

func TestParseRejectsTypeMismatch(t *testing.T) {
	// declare ed25519 but body is rsa's
	fields := strings.Fields(rsa2048Pub)
	forged := "ssh-ed25519 " + fields[1] + " x@y"
	if _, err := ParsePublicKey(forged); err == nil {
		t.Error("accepted type/blob mismatch")
	}
}
