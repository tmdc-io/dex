package connectors

import (
	"strings"

	"github.com/dexidp/dex/storage"
)

// EffectiveAllowed returns the connector IDs a client is allowed to use.
// When the client specifies allowedConnectors, that list takes precedence.
// Otherwise, if defaultConnector is configured, the client is restricted to
// defaultConnector. When both are empty, nil is returned (all connectors allowed).
func EffectiveAllowed(allowedConnectors []string, defaultConnector string) []string {
	if len(allowedConnectors) > 0 {
		return allowedConnectors
	}
	if id := strings.TrimSpace(defaultConnector); id != "" {
		return []string{id}
	}
	return nil
}

// Filter returns the connectors allowed for a client. When allowedConnectors is
// empty the list is returned unfiltered. It is the browser auth flow's counterpart
// to ConnectorAllowed (which checks a single id).
func Filter(conns []storage.Connector, allowedConnectors []string) []storage.Connector {
	if len(allowedConnectors) == 0 {
		return conns
	}

	allowed := make(map[string]bool, len(allowedConnectors))
	for _, id := range allowedConnectors {
		allowed[id] = true
	}

	filtered := make([]storage.Connector, 0, len(conns))
	for _, c := range conns {
		if allowed[c.ID] {
			filtered = append(filtered, c)
		}
	}
	return filtered
}
