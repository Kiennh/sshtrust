package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// seedActor is recorded as CreatedBy for seeded grants.
const seedActor = "seed"

// ApplySeed creates the configured servers and grants that do not exist yet.
// It is idempotent and safe to run from several CA replicas at once: an
// existing server (same name) is left untouched even if its fields differ,
// and duplicate grants are skipped. Entries are validated like admin input.
func (s *Server) ApplySeed(ctx context.Context, seed config.Seed) error {
	s.defaults()
	for i, ss := range seed.Servers {
		sv, err := serverFromRequest(&api.ServerRequest{
			Name: ss.Name, Hostname: ss.Hostname, Port: ss.Port, Env: ss.Env,
			Description: ss.Description, Accounts: ss.Accounts, NodeClient: ss.NodeClient,
		})
		if err != nil {
			return fmt.Errorf("seed.servers[%d]: %w", i, err)
		}
		sv.ID = registry.NewID()
		sv.CreatedAt, sv.UpdatedAt = s.Now(), s.Now()
		switch err := s.Store.CreateServer(ctx, sv); {
		case errors.Is(err, registry.ErrExists):
			s.Log.Info("seed: server already exists, skipped", "server", sv.Name)
		case err != nil:
			return fmt.Errorf("seed.servers[%d]: %w", i, err)
		default:
			s.Log.Info("seed: server created", "server", sv.Name, "server_id", sv.ID, "accounts", sv.Accounts)
		}
	}
	if len(seed.Grants) == 0 {
		return nil
	}
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		return err
	}
	byName := map[string]*registry.Server{}
	for _, sv := range svs {
		byName[sv.Name] = sv
	}
	for i, sg := range seed.Grants {
		sv, ok := byName[sg.Server]
		if !ok {
			return fmt.Errorf("seed.grants[%d]: không có server %q", i, sg.Server)
		}
		req := api.GrantRequest{ServerID: sv.ID, Account: sg.Account, SubjectType: sg.SubjectType, Subject: sg.Subject, Reason: sg.Reason}
		if err := validateGrantRequest(&req, s.Now()); err != nil {
			return fmt.Errorf("seed.grants[%d]: %w", i, err)
		}
		if !sv.HasAccount(sg.Account) {
			return fmt.Errorf("seed.grants[%d]: account %q không có trên server %q", i, sg.Account, sg.Server)
		}
		g := &registry.Grant{
			ID: registry.NewID(), ServerID: sv.ID, Account: sg.Account,
			SubjectType: registry.SubjectType(sg.SubjectType), Subject: sg.Subject,
			Reason: sg.Reason, CreatedBy: seedActor, CreatedAt: s.Now(),
		}
		switch err := s.Store.CreateGrant(ctx, g); {
		case errors.Is(err, registry.ErrExists):
			s.Log.Info("seed: grant already exists, skipped", "principal", api.ServerPrincipal(sv.Name, g.Account),
				"subject_type", g.SubjectType, "subject", g.Subject)
		case err != nil:
			return fmt.Errorf("seed.grants[%d]: %w", i, err)
		default:
			s.Log.Info("seed: grant created", "grant_id", g.ID, "principal", api.ServerPrincipal(sv.Name, g.Account),
				"subject_type", g.SubjectType, "subject", g.Subject)
		}
	}
	return nil
}
