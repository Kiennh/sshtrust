package registry

import (
	"context"
	"testing"
	"time"
)

// Address is stored and returned; changing it revokes no host certificate
// (it is not a principal), unlike hostname.
func TestStoreServerAddress(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sv := &Server{ID: hexID(1), Name: "web", Hostname: "web.dev", Address: "10.0.0.7", Port: 22, Env: EnvDev,
				NodeClient: "node-web", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			got, err := s.GetServer(ctx, sv.ID)
			if err != nil || got.Address != "10.0.0.7" {
				t.Fatalf("get: %+v %v", got, err)
			}
			mustHostCert(t, s, 1, "node-web", t0.Add(24*time.Hour), "web.dev")

			upd := *got
			upd.Address, upd.UpdatedAt = "10.0.0.8", t0.Add(time.Minute)
			res, err := s.UpdateServer(ctx, &upd, t0, nil)
			if err != nil || res.RevokedHostCerts != 0 || len(hostSerials(t, s, t0)) != 0 {
				t.Fatalf("address change: %+v %v %v", res, err, hostSerials(t, s, t0))
			}
			upd.Address = ""
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			svs, _ := s.ListServers(ctx)
			if len(svs) != 1 || svs[0].Address != "" {
				t.Fatalf("list: %+v", svs)
			}
		})
	}
}
