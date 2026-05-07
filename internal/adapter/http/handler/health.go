package handler

import (
	"context"
	"net/http"
	"time"
)

// readinessTimeout bounds the dependency check. A readiness probe that hangs
// is worse than one that fails: the orchestrator learns nothing either way,
// but a hang also ties up a connection every few seconds.
const readinessTimeout = 2 * time.Second

// Pinger is the one thing readiness needs from the database. Depending on this
// instead of on *pgxpool.Pool keeps the handler trivially testable.
type Pinger interface {
	Ping(ctx context.Context) error
}

// HealthHandler serves the liveness and readiness probes.
type HealthHandler struct {
	db Pinger
}

// NewHealthHandler returns a handler that reports on db.
func NewHealthHandler(db Pinger) *HealthHandler {
	return &HealthHandler{db: db}
}

// Live handles GET /healthz.
//
// It answers "is this process running", and deliberately checks nothing else.
// The temptation is to ping the database here too, but liveness failures get
// the container killed — so a database blip would restart every healthy
// instance at once, turning a recoverable outage into a full one.
//
// On an authentication service that is worse than usual: every other service
// depends on this one, so restarting all of it takes the whole system down
// rather than one feature.
func (h *HealthHandler) Live(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Ready handles GET /readyz.
//
// It answers "can this process serve traffic right now", so here the database
// check belongs. A failure pulls the instance out of the load balancer without
// killing it, and it rejoins on its own once the dependency recovers.
func (h *HealthHandler) Ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
	defer cancel()

	if err := h.db.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "unavailable",
			"reason": "database unreachable",
		})

		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}
