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
	if !seed.Enabled {
		if len(seed.Servers) > 0 || len(seed.Grants) > 0 {
			return errors.New("seed: có servers/grants nhưng thiếu seed.enabled: true")
		}
		return nil
	}
	s.Log.Warn("seed enabled — development only")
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
		case errors.Is(err, registry.ErrNodeClientInUse):
			// Seed must never stop the CA: an admin may have moved the node.
			s.Log.Warn("seed: node_client already assigned to another server, server skipped",
				"server", sv.Name, "node_client", sv.NodeClient)
		case err != nil:
			return fmt.Errorf("seed.servers[%d]: %w", i, err)
		default:
			s.seedAudit(ctx, registry.AuditEvent{Action: api.ActionServerCreate, TargetType: "server", TargetID: sv.ID,
				Server: sv.Name, Detail: map[string]any{"hostname": sv.Hostname, "port": sv.Port, "env": sv.Env,
					"accounts": sv.Accounts, "node_client": sv.NodeClient}})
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
		if req.SubjectType == api.SubjectDevice {
			// Device IDs only exist after enrollment; grant them in the portal.
			return fmt.Errorf("seed.grants[%d]: seed không hỗ trợ subject_type=device; cấp quyền thiết bị qua admin portal", i)
		}
		if req.SubjectType == api.SubjectEveryone {
			// Granting the whole realm stays an explicit admin action.
			return fmt.Errorf("seed.grants[%d]: seed không hỗ trợ subject_type=everyone; cấp quyền cho mọi người dùng qua admin portal", i)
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
			e := grantEvent(api.ActionGrantCreate, g, sv.Name, nil, map[string]any{"reason": g.Reason})
			s.seedAudit(ctx, e)
		}
	}
	return nil
}

// seedAudit logs and stores an event with source "seed" (best-effort: a
// failure is logged at ERROR and startup continues).
func (s *Server) seedAudit(ctx context.Context, e registry.AuditEvent) {
	e.Source, e.ActorUsername, e.At, e.Result = seedActor, seedActor, s.Now(), registry.ResultOK
	attrs := []any{"action", e.Action, "source", e.Source, "target_id", e.TargetID, "server", e.Server, "user", e.User}
	if _, err := s.Store.AppendAudit(ctx, &e); err != nil {
		s.Log.Error("audit write failed", append(attrs, "err", err)...)
		return
	}
	s.Log.Info("audit", attrs...)
}
