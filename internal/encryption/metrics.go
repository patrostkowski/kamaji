// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

const (
	metricsNamespace = "kamaji"
	metricsSubsystem = "encryption"

	labelTCPNamespace = "tcp_namespace"
	labelTCPName      = "tcp_name"
	labelPhase        = "phase"
	labelFlow         = "flow"
	labelResult       = "result"

	// RewriteResultRewritten counts the objects stored again with the first provider.
	RewriteResultRewritten = "rewritten"
	// RewriteResultFailed counts the objects the tenant refused to update.
	RewriteResultFailed = "failed"
)

var (
	registerOnce sync.Once

	phaseGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "phase",
		Help:      "Current encryption at rest phase of the Tenant Control Plane, set to 1 for the active phase.",
	}, []string{labelTCPNamespace, labelTCPName, labelPhase})

	flowDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "flow_duration_seconds",
		Help:      "Duration of the completed encryption at rest flows.",
		Buckets:   prometheus.ExponentialBuckets(10, 2, 12),
	}, []string{labelFlow})

	rewriteObjects = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "rewrite_objects_total",
		Help:      "Objects processed by the encryption at rest data rewrite.",
	}, []string{labelResult})

	primaryKeyAge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "primary_key_age_seconds",
		Help:      "Age of the primary encryption key, to alert on missed rotations.",
	}, []string{labelTCPNamespace, labelTCPName})
)

// RegisterMetrics adds the encryption collectors to the controller-runtime registry.
func RegisterMetrics() {
	registerOnce.Do(func() {
		ctrlmetrics.Registry.MustRegister(phaseGauge, flowDuration, rewriteObjects, primaryKeyAge)
	})
}

// RecordStatus exposes the phase and the primary key age of a Tenant Control Plane.
func RecordStatus(namespace, name string, status *kamajiv1alpha1.EncryptionStatus, now time.Time) {
	ForgetStatus(namespace, name)

	if status == nil {
		return
	}

	phaseGauge.WithLabelValues(namespace, name, string(status.Phase)).Set(1)

	for _, key := range status.Keys {
		if key.Name == status.PrimaryKey {
			primaryKeyAge.WithLabelValues(namespace, name).Set(now.Sub(key.CreatedAt.Time).Seconds())
		}
	}
}

// ForgetStatus drops the series of a Tenant Control Plane.
func ForgetStatus(namespace, name string) {
	phaseGauge.DeletePartialMatch(prometheus.Labels{labelTCPNamespace: namespace, labelTCPName: name})
	primaryKeyAge.DeleteLabelValues(namespace, name)
}

// RecordFlowCompleted observes the duration of a completed flow.
func RecordFlowCompleted(flow kamajiv1alpha1.EncryptionFlow, started time.Time, now time.Time) {
	flowDuration.WithLabelValues(string(flow)).Observe(now.Sub(started).Seconds())
}

// RecordRewrite counts the objects processed by a rewrite step.
func RecordRewrite(rewritten, failed int64) {
	rewriteObjects.WithLabelValues(RewriteResultRewritten).Add(float64(rewritten))
	rewriteObjects.WithLabelValues(RewriteResultFailed).Add(float64(failed))
}
