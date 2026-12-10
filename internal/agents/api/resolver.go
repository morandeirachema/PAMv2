package api

import (
	"context"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	serverauth "github.com/morandeirachema/pamv2/internal/auth"
)

// BootstrapPrincipal is the name the bootstrap key acts under at this
// program's doors (the server's is "bootstrap-admin"); store.ReservedName
// keeps it from every person and agent.
const BootstrapPrincipal = "admin"

// bootstrapRefusedNote is the detail of the row a refused bootstrap key writes.
const bootstrapRefusedNote = "reason:an administrator exists and PAM_API_KEY is bootstrap only (PAM_API_KEY_MODE=always keeps it)"

// NewResolver is the server's resolver as this program's doors use it
// (PAMv2's Phase 8, where internal/agents/auth gave way): the bootstrap key
// apiKey, people read from users (store.People; Over reads the server's
// instead), no break-glass key, and only whole identities. The bootstrap key
// is accepted unconditionally until BootstrapOnly is set (BootstrapGate).
func NewResolver(apiKey string, users store.UserStore) *serverauth.Resolver {
	var dir serverauth.Directory
	if users != nil {
		dir = store.People(users)
	}
	// "" for the break-glass hash never fails to parse.
	r, _ := serverauth.NewResolver(dir, apiKey, "")
	return r.NamedBootstrap(BootstrapPrincipal).WholeIdentitiesOnly()
}

// BootstrapGate is the bootstrap-only rule (PAMvMCP Phase 29) over this
// program's store: an administrator exists when a person of its people has
// the admin role, and a refusal is a row of the primary trail.
func BootstrapGate(st interface {
	store.UserStore
	store.AuditStore
}) serverauth.BootstrapGate {
	return serverauth.BootstrapGate{
		AdminExists: func(ctx context.Context) (bool, error) {
			users, err := st.ListUsers(ctx)
			if err != nil {
				return true, err
			}
			for _, u := range users {
				if u.Role == string(serverauth.RoleAdmin) {
					return true, nil
				}
			}
			return false, nil
		},
		Refused: func(ctx context.Context) {
			_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "bootstrap", Action: store.ActionBootstrapRefused, Detail: bootstrapRefusedNote})
		},
	}
}
