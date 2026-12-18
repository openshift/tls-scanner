package scanner

import (
	"testing"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/openshift/tls-scanner/internal/k8s"
)

// Reproduce the nmstate endpoints: a webhook with HTTPS health checks and a
// TCP startup probe, plus metrics and console listeners with TCP probes only.
func TestDiscoverTargetsKeepsTLSListenersWithTCPProbes(t *testing.T) {
	https := func(port int32) *v1.Probe {
		return &v1.Probe{ProbeHandler: v1.ProbeHandler{HTTPGet: &v1.HTTPGetAction{
			Port: intstr.FromInt32(port), Scheme: v1.URISchemeHTTPS,
		}}}
	}
	tcp := func(port int32) *v1.Probe {
		return &v1.Probe{ProbeHandler: v1.ProbeHandler{TCPSocket: &v1.TCPSocketAction{Port: intstr.FromInt32(port)}}}
	}
	for _, tc := range []struct {
		name                         string
		port                         int32
		liveness, readiness, startup *v1.Probe
	}{
		{"webhook", 9443, https(9443), https(9443), tcp(9443)},
		{"metrics", 8443, tcp(8443), tcp(8443), nil},
		{"console-plugin", 9443, tcp(9443), tcp(9443), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := makePod(tc.name, "openshift-nmstate", "10.0.0.1", tc.port)
			container := &pod.Pod.Spec.Containers[0]
			container.LivenessProbe, container.ReadinessProbe, container.StartupProbe = tc.liveness, tc.readiness, tc.startup

			// A nil client uses spec discovery, isolating probe filtering from cluster access.
			got := DiscoverTargets([]k8s.PodInfo{pod}, 1, nil)
			if len(got.Skipped) != 0 {
				t.Errorf("TLS listener incorrectly skipped: %+v", got.SkippedPorts())
			}
			if len(got.ScanJobs) != 1 {
				t.Fatalf("expected one TLS scan job, got %d", len(got.ScanJobs))
			}
			if job := got.ScanJobs[0]; job.IP != "10.0.0.1" || job.Port != int(tc.port) {
				t.Errorf("unexpected scan target: %s:%d", job.IP, job.Port)
			}
		})
	}
}
