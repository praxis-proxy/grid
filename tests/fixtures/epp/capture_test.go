// Copyright 2026 Praxis Proxy Authors
// Copied into a disposable upstream metrics package by capture-epp-metrics.py.
package metrics

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/prometheus/common/expfmt"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

func TestGridCompatibilityCapture(t *testing.T) {
	Reset()
	for i, pool := range []string{"pool-a", "pool-b"} {
		RecordInferencePoolAvgKVCache(pool, 0.25+float64(i)*0.5)
		RecordInferencePoolAvgQueueSize(pool, 2+float64(i)*4)
		RecordInferencePoolAvgRunningRequests(pool, 4+float64(i)*4)
		RecordInferencePoolReadyPods(pool, 2+float64(i)*2)
	}
	for i := 0; i < 1002; i++ {
		RecordRequestCounter("grid-model", "grid-model", fmt.Sprintf("tenant-%d", i), 0)
	}
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var text bytes.Buffer
	foundRequestCounter := false
	for _, f := range families {
		name := f.GetName()
		if name == "llm_d_epp_request_total" {
			foundRequestCounter = true
			count := len(f.GetMetric())
			t.Logf("GRID_FAIRNESS_SERIES=%d", count)
			expected := os.Getenv("GRID_EPP_FAIRNESS_SERIES")
			if fmt.Sprint(count) != expected {
				t.Fatalf("fairness series: got %d, want %s", count, expected)
			}
		}
		if strings.HasPrefix(name, "llm_d_epp_average_") || strings.HasPrefix(name, "inference_pool_average_") || name == "llm_d_epp_ready_endpoints" || name == "inference_pool_ready_pods" {
			if _, err := expfmt.MetricFamilyToText(&text, f); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !foundRequestCounter {
		t.Fatal("upstream request counter was not gathered")
	}
	if err := os.WriteFile(os.Getenv("GRID_EPP_METRICS_OUTPUT"), text.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}
