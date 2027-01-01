// Copyright 2026 Praxis Proxy Authors
// Copied only into releases that provide the configurable fairness limiter.
package metrics

import (
	"fmt"
	"testing"

	metricsutil "github.com/llm-d/llm-d-router/pkg/common/observability/metrics"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

func TestGridFairnessZeroLimit(t *testing.T) {
	Reset()
	metricsutil.SetFairnessIDLabelLimit(0)
	t.Cleanup(func() { metricsutil.SetFairnessIDLabelLimit(metricsutil.DefaultFairnessIDLabelLimit) })
	for i := 0; i < 1002; i++ {
		RecordRequestCounter("grid-model", "grid-model", fmt.Sprintf("tenant-%d", i), 0)
	}
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "llm_d_epp_request_total" {
			continue
		}
		if len(family.GetMetric()) != 1 {
			t.Fatalf("zero cap: got %d series, want 1", len(family.GetMetric()))
		}
		for _, label := range family.GetMetric()[0].GetLabel() {
			if label.GetName() == "fairness_id" && label.GetValue() == "other" {
				t.Log("GRID_FAIRNESS_ZERO_LIMIT_SERIES=1")
				return
			}
		}
		t.Fatal("zero cap did not use the other fairness_id bucket")
	}
	t.Fatal("upstream request counter was not gathered")
}
