package policy

import (
	"slices"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

const (
	devA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	devB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// onDevice is hwDev with an ID (owner u1, active, attested).
func onDevice(id string, prot registry.KeyProtection) *registry.Device {
	d := hwDev(prot)
	d.ID = id
	return d
}

// A device grant goes only into certificates for that very device, never
// to another device of the same owner, and never without a device.
func TestDeviceGrantOnlyForThatDevice(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "deploy")
	grants := []registry.Access{grant("g1", s, "deploy", registry.SubjectDevice, devA, nil)}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}

	d, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), nil, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"sshd-1:deploy"}) || d.TTL != 8*time.Hour {
		t.Fatalf("own device: %+v %v", d, err)
	}
	acc := cfg().ServerAccessOn(id, onDevice(devA, registry.KeyTPM), grants, t0)
	if len(acc) != 1 || acc[0].Via != "device" || !slices.Equal(acc[0].GrantIDs, []string{"g1"}) {
		t.Fatalf("access on device: %+v", acc)
	}
	if _, err := cfg().DecideAccess(id, onDevice(devB, registry.KeyTPM), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("other device of the same owner: want ErrNoPrincipals, got %v", err)
	}
	if _, err := cfg().DecideAccess(id, onDevice(devB, registry.KeyTPM), []string{"sshd-1:deploy"}, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("other device asking explicitly: want ErrNoPrincipals, got %v", err)
	}
	if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
		t.Fatalf("no device: %+v", acc)
	}
	// Device record without an ID never matches (defensive).
	if acc := cfg().ServerAccessOn(id, hwDev(registry.KeyTPM), []registry.Access{grant("g2", s, "deploy", registry.SubjectDevice, "", nil)}, t0); len(acc) != 0 {
		t.Fatalf("empty device ID matched: %+v", acc)
	}
	// Exact match only.
	for _, subj := range []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*", devA[:31]} {
		g := []registry.Access{grant("g3", s, "deploy", registry.SubjectDevice, subj, nil)}
		if acc := cfg().ServerAccessOn(id, onDevice(devA, registry.KeyTPM), g, t0); len(acc) != 0 {
			t.Fatalf("subject %q matched: %+v", subj, acc)
		}
	}
	// A user or group grant whose subject equals the device ID is not a
	// device grant.
	g := []registry.Access{
		grant("g4", s, "deploy", registry.SubjectUser, devA, nil),
		grant("g5", s, "deploy", registry.SubjectGroup, devA, nil),
	}
	if acc := cfg().ServerAccessOn(id, onDevice(devA, registry.KeyTPM), g, t0); len(acc) != 0 {
		t.Fatalf("user/group grant named like the device matched: %+v", acc)
	}
}

// The device must be the caller's own and active.
func TestDeviceGrantDeviceStateAndOwner(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "deploy")
	grants := []registry.Access{grant("g1", s, "deploy", registry.SubjectDevice, devA, nil)}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}
	for _, st := range []registry.DeviceStatus{registry.StatusPending, registry.StatusRevoked} {
		d := onDevice(devA, registry.KeyTPM)
		d.Status = st
		if _, err := cfg().DecideAccess(id, d, nil, grants, t0); err != ErrDeviceInactive {
			t.Fatalf("%s: got %v", st, err)
		}
		if acc := cfg().ServerAccessOn(id, d, grants, t0); len(acc) != 0 {
			t.Fatalf("%s device listed: %+v", st, acc)
		}
	}
	other := onDevice(devA, registry.KeyTPM)
	other.OwnerSub = "u2"
	if _, err := cfg().DecideAccess(id, other, nil, grants, t0); err != ErrDeviceOwner {
		t.Fatalf("someone else's device: got %v", err)
	}
	if acc := cfg().ServerAccessOn(id, other, grants, t0); len(acc) != 0 {
		t.Fatalf("someone else's device listed: %+v", acc)
	}
	// Identity without a subject never matches (no "" == "" owner match).
	anon := &authn.Identity{PreferredUsername: "kien"}
	d := onDevice(devA, registry.KeyTPM)
	d.OwnerSub = ""
	if acc := cfg().ServerAccessOn(anon, d, grants, t0); len(acc) != 0 {
		t.Fatalf("empty subject matched: %+v", acc)
	}
}

func TestDeviceGrantExpiry(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "deploy", "app")
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}
	expired := []registry.Access{
		grant("g1", s, "deploy", registry.SubjectDevice, devA, at(-time.Second)),
		grant("g2", s, "app", registry.SubjectDevice, devA, at(0)),
	}
	if _, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), nil, expired, t0); err != ErrNoPrincipals {
		t.Fatalf("expired: want ErrNoPrincipals, got %v", err)
	}
	live := []registry.Access{grant("g3", s, "deploy", registry.SubjectDevice, devA, at(20*time.Minute))}
	d, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), nil, live, t0)
	if err != nil || d.TTL != 20*time.Minute {
		t.Fatalf("TTL capped at grant expiry: %+v %v", d, err)
	}
}

// prod / root / step-up MFA / software-key rules apply to device grants
// exactly as to user grants.
func TestDeviceGrantSensitiveRules(t *testing.T) {
	prod := srv("s1", "db1", registry.EnvProd, "app")
	dev1 := srv("s2", "sshd-1", registry.EnvDev, "root", "deploy")
	grants := []registry.Access{
		grant("g1", prod, "app", registry.SubjectDevice, devA, nil),
		grant("g2", dev1, "root", registry.SubjectDevice, devA, nil),
		grant("g3", dev1, "deploy", registry.SubjectDevice, devA, nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "1"}
	if _, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), []string{"db1:app"}, grants, t0); err != ErrStepUp {
		t.Fatalf("prod without MFA: got %v", err)
	}
	if _, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), []string{"sshd-1:root"}, grants, t0); err != ErrStepUp {
		t.Fatalf("root without MFA: got %v", err)
	}
	d, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), []string{"sshd-1:deploy"}, grants, t0)
	if err != nil || d.TTL != 8*time.Hour {
		t.Fatalf("non-sensitive: %+v %v", d, err)
	}
	id.ACR = "2"
	d, err = cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != time.Hour || len(d.Principals) != 3 {
		t.Fatalf("with MFA: %+v %v", d, err)
	}
	acc := cfg().ServerAccessOn(id, onDevice(devA, registry.KeyTPM), grants, t0)
	if len(acc) != 3 || !acc[0].Sensitive || !acc[0].HardwareKeyRequired || !acc[2].Sensitive || acc[2].HardwareKeyRequired || acc[1].Sensitive {
		t.Fatalf("flags: %+v", acc)
	}
	// Software key (or unattested hardware claim): prod dropped, TTL capped.
	sw := dev(registry.KeySoftware)
	sw.ID = devA
	d, err = cfg().DecideAccess(id, sw, nil, grants, t0)
	if err != nil || slices.Contains(d.Principals, "db1:app") || d.TTL != time.Hour {
		t.Fatalf("software key: %+v %v", d, err)
	}
	if _, err := cfg().DecideAccess(id, sw, []string{"db1:app"}, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("software key asking prod: got %v", err)
	}
}

// Device grants add to user/group grants (union); "user" wins as Via, then
// "device", then roles.
func TestDeviceGrantUnionWithUserAndGroup(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "deploy", "ubuntu-dev", "app")
	grants := []registry.Access{
		grant("g1", s, "ubuntu-dev", registry.SubjectUser, "kien", nil),
		grant("g2", s, "deploy", registry.SubjectDevice, devA, at(time.Hour)),
		grant("g3", s, "deploy", registry.SubjectGroup, "dev-team", at(3*time.Hour)),
		grant("g4", s, "ubuntu-dev", registry.SubjectDevice, devA, nil),
		grant("g5", s, "app", registry.SubjectDevice, devB, nil), // another device
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}
	d, err := cfg().DecideAccess(id, onDevice(devA, registry.KeyTPM), nil, grants, t0)
	want := []string{"dev-team", "sshd-1:deploy", "sshd-1:ubuntu-dev"}
	if err != nil || !slices.Equal(d.Principals, want) {
		t.Fatalf("union: %+v %v", d, err)
	}
	acc := cfg().ServerAccessOn(id, onDevice(devA, registry.KeyTPM), grants, t0)
	if len(acc) != 2 {
		t.Fatalf("access: %+v", acc)
	}
	if acc[0].Account != "deploy" || acc[0].Via != "device" || !slices.Equal(acc[0].GrantIDs, []string{"g2", "g3"}) ||
		!acc[0].ExpiresAt.Equal(t0.Add(3*time.Hour)) {
		t.Fatalf("deploy: %+v", acc[0])
	}
	if acc[1].Account != "ubuntu-dev" || acc[1].Via != "user" || acc[1].ExpiresAt != nil || !slices.Equal(acc[1].GrantIDs, []string{"g1", "g4"}) {
		t.Fatalf("ubuntu-dev: %+v", acc[1])
	}
	// On device B: user and group grants still apply, A's device grants do not.
	acc = cfg().ServerAccessOn(id, onDevice(devB, registry.KeyTPM), grants, t0)
	if len(acc) != 3 || acc[0].Account != "app" || acc[0].Via != "device" || acc[1].Via != "group:dev-team" ||
		!slices.Equal(acc[1].GrantIDs, []string{"g3"}) || !slices.Equal(acc[2].GrantIDs, []string{"g1"}) {
		t.Fatalf("device B: %+v", acc)
	}
}
