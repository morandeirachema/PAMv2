package api

import (
	"net/http"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/siem"
)

// siemRoutes serves the SIEM export's state (Phase 39) on the administration
// mux, with or without the front door: the trail is exported either way.
func (s *Server) siemRoutes() {
	s.mux.Handle("GET /api/siem/status", s.authz(auth.CapReadAudit, s.siemStatus))
}

// siemStatus answers where the export stands: the cluster's cursor, head, lag
// and leader from the store, and this replica's last success and last error.
// Off answers {"enabled": false}.
func (s *Server) siemStatus(w http.ResponseWriter, r *http.Request) {
	if s.opts.SIEM == nil {
		writeJSON(w, http.StatusOK, siem.Status{})
		return
	}
	st, err := s.opts.SIEM.Status(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "store unavailable; the export state cannot be read")
		return
	}
	writeJSON(w, http.StatusOK, st)
}
