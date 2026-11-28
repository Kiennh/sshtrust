package registry

import (
	"context"
	"errors"
	"testing"
	"time"
)

// R2-04: serial 0 breaks `ssh-keygen -k`, so neither cert kind is recorded
// with it.
func TestStoreRejectsSerialZero(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			mustDevice(t, s, hexID(1), "u1", "kien")
			err := s.RecordCert(ctx, &IssuedCert{Serial: 0, KeyID: "kien@" + hexID(1), OwnerSub: "u1", DeviceID: hexID(1),
				Principals: []string{"p"}, ValidAfter: t0, ValidUntil: t0.Add(time.Hour), CreatedAt: t0})
			if !errors.Is(err, ErrInvalidSerial) {
				t.Fatalf("RecordCert serial 0: %v", err)
			}
			err = s.RecordHostCert(ctx, &HostCert{Serial: 0, KeyID: "h", Hostnames: []string{"h"}, HostKeyFP: "SHA256:x",
				NodeClient: "n", NodeSub: "s", ValidAfter: t0, ValidUntil: t0.Add(time.Hour), CreatedAt: t0})
			if !errors.Is(err, ErrInvalidSerial) {
				t.Fatalf("RecordHostCert serial 0: %v", err)
			}
			mustCert(t, s, 1, "kien", "u1", hexID(1), t0.Add(time.Hour), t0, "p")
			mustHostCert(t, s, 1, "n", t0.Add(time.Hour), "h")
		})
	}
}
