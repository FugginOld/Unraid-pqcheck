// Package probe checks network services for post-quantum key exchange
// without authenticating to them.
package probe

import (
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
)

// Status is the headline verdict for one target.
type Status string

const (
	StatusPQ        Status = "PQ"        // NIST-standard post-quantum (ML-KEM)
	StatusPQNonStd  Status = "PQ-NONSTD" // post-quantum, not NIST-standard (sntrup761)
	StatusPQDraft   Status = "PQ-DRAFT"  // pre-standard Kyber only
	StatusClassical Status = "CLASSICAL" // no post-quantum key exchange
	StatusUnknown   Status = "UNKNOWN"   // answered, but with algorithms the rules don't know
	StatusError     Status = "ERROR"     // could not complete the probe
	StatusClosed    Status = "CLOSED"    // nothing listening (only reported for discovered targets)
)

// StatusFromClass maps the class of the negotiated algorithm to a verdict.
func StatusFromClass(c rules.Class) Status {
	switch c {
	case rules.PQNIST:
		return StatusPQ
	case rules.PQ:
		return StatusPQNonStd
	case rules.PQDraft:
		return StatusPQDraft
	case rules.Classical:
		return StatusClassical
	default:
		return StatusUnknown
	}
}

// Algorithm is a named algorithm and its class.
type Algorithm struct {
	Name  string      `json:"name"`
	Class rules.Class `json:"class"`
}

// Result is everything learned about one target.
type Result struct {
	Target      string      `json:"target"`
	Protocol    string      `json:"protocol"`
	Address     string      `json:"address"`
	Host        string      `json:"host"`
	Port        int         `json:"port"`
	Hostname    string      `json:"hostname,omitempty"` // reverse DNS, for IP targets
	Status      Status      `json:"status"`
	Negotiated  *Algorithm  `json:"negotiated,omitempty"`
	Offered     []Algorithm `json:"offered,omitempty"`
	Software    string      `json:"software,omitempty"`
	HostKeys    []Algorithm `json:"host_keys,omitempty"`
	Certificate *Algorithm  `json:"certificate,omitempty"`
	Note        string      `json:"note,omitempty"`
	Error       string      `json:"error,omitempty"`
	Duration    string      `json:"duration"`
}

// Options control how probes connect.
type Options struct {
	Timeout time.Duration
	Rules   *rules.Rules
}

// OffersClass reports whether any offered algorithm has class c.
func (r *Result) OffersClass(c rules.Class) bool {
	for _, a := range r.Offered {
		if a.Class == c {
			return true
		}
	}
	return false
}
