// Package rules holds the data that decides which algorithms count as
// post-quantum. It is kept in rules.json so it can be updated without
// touching code.
package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strings"
)

//go:embed rules.json
var defaultRules []byte

// Class is how an algorithm holds up against a quantum attacker.
type Class string

const (
	PQNIST    Class = "pq-nist"   // NIST-standardized post-quantum (ML-KEM, ML-DSA, SLH-DSA)
	PQ        Class = "pq"        // post-quantum, not NIST-standardized (sntrup761)
	PQDraft   Class = "pq-draft"  // pre-standard Kyber drafts
	Classical Class = "classical" // RSA, ECC, DH
	Marker    Class = "marker"    // protocol pseudo-algorithms, ignored
	Unknown   Class = "unknown"
)

// Rank orders classes from best to worst so results can be compared.
func (c Class) Rank() int {
	switch c {
	case PQNIST:
		return 0
	case PQ:
		return 1
	case PQDraft:
		return 2
	case Classical:
		return 3
	default:
		return 4
	}
}

// Entry is one named algorithm (or wildcard pattern) and its class.
type Entry struct {
	Name  string `json:"name"`
	OID   string `json:"oid,omitempty"`
	ID    uint16 `json:"id,omitempty"`
	Class Class  `json:"class"`
	Note  string `json:"note,omitempty"`
}

// Rules is the full classification set.
type Rules struct {
	Version         string   `json:"version"`
	SSHKex          []Entry  `json:"ssh_kex"`
	SSHClientOrder  []string `json:"ssh_client_order"`
	SSHHostKey      []Entry  `json:"ssh_hostkey"`
	TLSGroups       []Entry  `json:"tls_groups"`
	TLSClientGroups []string `json:"tls_client_groups"`
	CertSignatures  []Entry  `json:"cert_signatures"`
}

// Load returns the embedded rules, or the rules at path if it is not empty.
func Load(file string) (*Rules, error) {
	data := defaultRules
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("reading rules: %w", err)
		}
		data = b
	}
	var r Rules
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parsing rules: %w", err)
	}
	if len(r.TLSClientGroups) == 0 || len(r.SSHClientOrder) == 0 {
		return nil, fmt.Errorf("rules file is missing tls_client_groups or ssh_client_order")
	}
	return &r, nil
}

func match(pattern, name string) bool {
	if pattern == "" {
		return false
	}
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(name))
	return err == nil && ok
}

func lookup(list []Entry, name string) Entry {
	for _, e := range list {
		if match(e.Name, name) {
			return e
		}
	}
	return Entry{Name: name, Class: Unknown}
}

// ClassifySSHKex classifies an SSH key-exchange algorithm name.
func (r *Rules) ClassifySSHKex(name string) Entry { return lookup(r.SSHKex, name) }

// ClassifySSHHostKey classifies an SSH host-key algorithm name.
func (r *Rules) ClassifySSHHostKey(name string) Entry { return lookup(r.SSHHostKey, name) }

// CertSignature classifies a certificate signature by Go's name or by OID.
func (r *Rules) CertSignature(name, oid string) Entry {
	for _, e := range r.CertSignatures {
		if (oid != "" && match(e.OID, oid)) || (e.OID == "" && match(e.Name, name)) {
			return e
		}
	}
	return Entry{Name: name, Class: Unknown}
}

// TLSGroupByID returns the rule for a TLS named-group code point.
func (r *Rules) TLSGroupByID(id uint16) Entry {
	for _, e := range r.TLSGroups {
		if e.ID == id {
			return e
		}
	}
	return Entry{Name: fmt.Sprintf("0x%04x", id), ID: id, Class: Unknown}
}

// TLSGroupByName returns the rule for a TLS group name.
func (r *Rules) TLSGroupByName(name string) (Entry, bool) {
	for _, e := range r.TLSGroups {
		if strings.EqualFold(e.Name, name) {
			return e, true
		}
	}
	return Entry{}, false
}
