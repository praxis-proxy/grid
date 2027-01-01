// Copyright 2026 Praxis Proxy Authors
// Copied into a disposable upstream server package by capture-epp-metrics.py.
package server

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	appsv1 "k8s.io/api/apps/v1"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
)

func TestGridMetricOptions(t *testing.T) {
	options := NewOptions()
	flags := pflag.NewFlagSet("grid-compatibility", pflag.ContinueOnError)
	options.AddFlags(flags)
	flag := flags.Lookup("fairness-id-metric-label-limit")
	configurable := os.Getenv("GRID_EPP_CONFIGURABLE_FAIRNESS") == "true"
	if !configurable {
		if flag != nil {
			t.Fatal("unexpected configurable fairness flag")
		}
		return
	}
	if flag == nil || flag.DefValue != "1000" {
		t.Fatalf("expected fairness flag with default 1000, got %v", flag)
	}
	if err := flags.Parse([]string{"--fairness-id-metric-label-limit=0"}); err != nil {
		t.Fatal(err)
	}
	if value, err := flags.GetInt("fairness-id-metric-label-limit"); err != nil || value != 0 {
		t.Fatalf("zero fairness flag: got %d, error %v", value, err)
	}
}

func TestGridDeploymentArgs(t *testing.T) {
	root := os.Getenv("GRID_EPP_MANIFEST_DIR")
	for _, pool := range []string{"pool-a", "pool-b"} {
		for _, name := range []string{"epp-deployment.yaml", "epp-deployment-mtls.yaml"} {
			path := filepath.Join(root, pool, name)
			stream, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			decoder := k8syaml.NewYAMLOrJSONDecoder(stream, 4096)
			found := false
			for {
				var deployment appsv1.Deployment
				err := decoder.Decode(&deployment)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if deployment.Kind != "Deployment" {
					continue
				}
				for _, container := range deployment.Spec.Template.Spec.Containers {
					if container.Name != "epp" {
						continue
					}
					found = true
					flags := pflag.NewFlagSet(path, pflag.ContinueOnError)
					NewOptions().AddFlags(flags)
					arguments := container.Args
					if os.Getenv("GRID_EPP_CONFIGURABLE_FAIRNESS") != "true" && pool == "pool-b" {
						if err := flags.Parse(arguments); err == nil || !strings.Contains(err.Error(), "unknown flag: --feature-gates") {
							t.Fatalf("%s: expected the documented legacy feature-gate incompatibility, got %v", path, err)
						}
						arguments = nil
						for _, argument := range container.Args {
							if argument != "--feature-gates=flowControl" {
								arguments = append(arguments, argument)
							}
						}
						flags = pflag.NewFlagSet(path+"-legacy", pflag.ContinueOnError)
						NewOptions().AddFlags(flags)
					}
					if err := flags.Parse(arguments); err != nil {
						t.Fatalf("%s: %v", path, err)
					}
				}
			}
			stream.Close()
			if !found {
				t.Fatalf("%s has no EPP container", path)
			}
		}
	}
}
