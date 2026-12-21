package connectors

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
)

// Per-connector metrics. With many connectors (one per upstream realm), these
// show which upstream is failing:
//
//	dex_connector_up{connector_id}                       1 if the last open succeeded, 0 if it failed
//	dex_connector_open_total{connector_id,result}        open attempts (result=success|error)
//	dex_connector_events_total{connector_id,event,result} login / token_exchange outcomes
//
// They are inert until RegisterMetrics is called with Dex's registry.
var (
	connectorUp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "dex_connector_up",
		Help: "1 if the connector's last open attempt succeeded, 0 if it failed.",
	}, []string{"connector_id"})

	connectorOpens = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "dex_connector_open_total",
		Help: "Connector open attempts (including upstream discovery), by result.",
	}, []string{"connector_id", "result"})

	connectorEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "dex_connector_events_total",
		Help: "Login and token-exchange outcomes per connector.",
	}, []string{"connector_id", "event", "result"})
)

// RegisterMetrics registers the per-connector metrics with reg. Registering the
// same collectors twice is not an error.
func RegisterMetrics(reg prometheus.Registerer) {
	for _, c := range []prometheus.Collector{connectorUp, connectorOpens, connectorEvents} {
		if err := reg.Register(c); err != nil {
			var already prometheus.AlreadyRegisteredError
			if !errors.As(err, &already) {
				panic(err)
			}
		}
	}
}

// Event names for RecordEvent.
const (
	EventLogin         = "login"
	EventTokenExchange = "token_exchange"
)

// RecordEvent counts the outcome of a login or token exchange for a connector.
func RecordEvent(connectorID, event string, err error) {
	result := "success"
	if err != nil {
		result = "error"
	}
	connectorEvents.WithLabelValues(connectorID, event, result).Inc()
}

func recordOpen(connectorID string, ok bool) {
	result, up := "error", 0.0
	if ok {
		result, up = "success", 1.0
	}
	connectorOpens.WithLabelValues(connectorID, result).Inc()
	connectorUp.WithLabelValues(connectorID).Set(up)
}
