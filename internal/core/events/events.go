// Package events carries progress from long-running work to a user interface.
package events

import "github.com/alptekinsunnetci/dns-scan/internal/core/models"

// Event kinds.
const (
	StageStarted  = "stage_started"
	StageFinished = "stage_finished"
	Progress      = "progress"
	AssetFound    = "asset_found"
)

// Stages of a scan.
const (
	StageRecords      = "records"
	StageDiscovery    = "discovery"
	StageAudit        = "audit"
	StageIntelligence = "intelligence"
)

// Event is a single progress notification.
type Event struct {
	Kind   string        `json:"kind"`
	Stage  string        `json:"stage"`
	Domain string        `json:"domain"`
	Done   int           `json:"done"`
	Total  int           `json:"total"` // 0: unknown
	Asset  *models.Asset `json:"asset,omitempty"`
}

// Sink receives events. It is called from multiple goroutines and must not
// block for long. A nil Sink is valid.
type Sink func(Event)

// Emit sends e if the sink is set.
func (s Sink) Emit(e Event) {
	if s != nil {
		s(e)
	}
}
