package scanner

import (
	"reflect"
	"testing"
)

func TestGroupProvidesKeyEncapsulation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		group string
		want  bool
	}{
		{"X25519MLKEM768", "X25519MLKEM768", true},
		{"mlkem768", "mlkem768", true},
		{"mixed case Kem", "SecP256r1MLKEM768", true},
		{"classic x25519", "x25519", false},
		{"secp384r1", "secp384r1", false},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := groupProvidesKeyEncapsulation(tt.group); got != tt.want {
				t.Fatalf("groupProvidesKeyEncapsulation(%q) = %v, want %v", tt.group, got, tt.want)
			}
		})
	}
}

func port(status ScanStatus, tls13, mlkem bool) PortResult {
	return PortResult{Status: status, TLS13Supported: tls13, MLKEMSupported: mlkem}
}

func TestCountPortsByStatus(t *testing.T) {
	cases := []struct {
		name    string
		results ScanResults
		want    map[ScanStatus]int
	}{
		{
			name:    "no results",
			results: ScanResults{},
			want:    map[ScanStatus]int{},
		},
		{
			name: "aggregates across IPs",
			results: ScanResults{IPResults: []IPResult{
				{PortResults: []PortResult{port(StatusOK, true, false), port(StatusNoTLS, false, false)}},
				{PortResults: []PortResult{port(StatusOK, true, true), port(StatusLocalhostOnly, false, false)}},
			}},
			want: map[ScanStatus]int{StatusOK: 2, StatusNoTLS: 1, StatusLocalhostOnly: 1},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CountPortsByStatus(tc.results); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("CountPortsByStatus() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestPopulatePQCFields(t *testing.T) {
	t.Parallel()

	t.Run("nil key exchange with TLS 1.3", func(t *testing.T) {
		t.Parallel()
		pr := &PortResult{TlsVersions: []string{"TLSv1.3"}}
		PopulatePQCFields(pr)
		if !pr.TLS13Supported {
			t.Fatal("expected TLS13Supported=true")
		}
		if pr.MLKEMSupported {
			t.Fatal("expected MLKEMSupported=false without key exchange")
		}
		if pr.TLSReadiness == nil || pr.TLSReadiness.Notes != readinessNoPQC {
			t.Fatalf("unexpected readiness notes: %#v", pr.TLSReadiness)
		}
	})

	t.Run("TLS 1.2 only", func(t *testing.T) {
		t.Parallel()
		pr := &PortResult{TlsVersions: []string{"TLSv1.2"}}
		PopulatePQCFields(pr)
		if pr.TLS13Supported {
			t.Fatal("expected TLS13Supported=false")
		}
		if pr.TLSReadiness == nil || !pr.TLSReadiness.TLS12Only || pr.TLSReadiness.Notes != readinessTLS12Only {
			t.Fatalf("unexpected readiness: %#v", pr.TLSReadiness)
		}
	})

	t.Run("no TLS versions", func(t *testing.T) {
		t.Parallel()
		pr := &PortResult{}
		PopulatePQCFields(pr)
		if pr.TLSReadiness == nil || pr.TLSReadiness.Notes != readinessNoTLS {
			t.Fatalf("unexpected readiness: %#v", pr.TLSReadiness)
		}
	})

	t.Run("TLS 1.3 with ML-KEM from forward secrecy", func(t *testing.T) {
		t.Parallel()
		pr := &PortResult{
			TlsVersions: []string{"TLSv1.3"},
			TlsKeyExchange: &KeyExchangeInfo{
				Groups: []string{"x25519", "X25519MLKEM768"},
				ForwardSecrecy: &ForwardSecrecy{
					KEMs: []string{"X25519MLKEM768"},
				},
			},
		}
		PopulatePQCFields(pr)
		if !pr.MLKEMSupported {
			t.Fatal("expected MLKEMSupported=true")
		}
		if len(pr.MLKEMCiphers) != 1 || pr.MLKEMCiphers[0] != "X25519MLKEM768" {
			t.Fatalf("unexpected MLKEMCiphers: %v", pr.MLKEMCiphers)
		}
		if len(pr.AllKEMs) == 0 {
			t.Fatal("expected AllKEMs to include ML-KEM groups")
		}
		if pr.TLSReadiness == nil || pr.TLSReadiness.Notes != readinessModernReady || !pr.TLSReadiness.PQCCapable {
			t.Fatalf("unexpected readiness: %#v", pr.TLSReadiness)
		}
	})

	t.Run("KEM only in Groups populates AllKEMs", func(t *testing.T) {
		t.Parallel()
		pr := &PortResult{
			TlsVersions: []string{"TLSv1.3"},
			TlsKeyExchange: &KeyExchangeInfo{
				Groups: []string{"mlkem768", "x25519"},
			},
		}
		PopulatePQCFields(pr)
		if pr.MLKEMSupported {
			t.Fatal("MLKEMSupported should stay false without ForwardSecrecy.KEMs")
		}
		if len(pr.AllKEMs) != 1 || pr.AllKEMs[0] != "mlkem768" {
			t.Fatalf("AllKEMs = %v, want [mlkem768]", pr.AllKEMs)
		}
	})
}

func TestSummarizePQC(t *testing.T) {
	cases := []struct {
		name    string
		results ScanResults
		want    PQCSummary
	}{
		{
			name:    "no results",
			results: ScanResults{},
			want: PQCSummary{
				SkippedByStatus: map[ScanStatus]int{},
			},
		},
		{
			// Skipped ports must never contribute to the readiness numerators
			// or be reported as failures.
			name: "skipped statuses are excluded from readiness counts",
			results: ScanResults{IPResults: []IPResult{
				{PortResults: []PortResult{
					port(StatusOK, true, true),
					port(StatusOK, true, false),
					port(StatusOK, false, false), // TLS 1.2 only
					port(StatusNoTLS, false, false),
					port(StatusLocalhostOnly, false, false),
					port(StatusProbePort, false, false),
					{Status: StatusNoPorts, Port: 0},
				}},
			}},
			want: PQCSummary{
				Scanned:    3,
				Skipped:    4,
				TLS13Ready: 2,
				MLKEMReady: 1,
				PQCReady:   1,
				SkippedByStatus: map[ScanStatus]int{
					StatusNoTLS:         1,
					StatusLocalhostOnly: 1,
					StatusProbePort:     1,
					StatusNoPorts:       1,
				},
			},
		},
		{
			name: "aggregates across multiple IPs",
			results: ScanResults{IPResults: []IPResult{
				{PortResults: []PortResult{port(StatusOK, true, true)}},
				{PortResults: []PortResult{port(StatusNoTLS, false, false)}},
			}},
			want: PQCSummary{
				Scanned:    1,
				Skipped:    1,
				TLS13Ready: 1,
				MLKEMReady: 1,
				PQCReady:   1,
				SkippedByStatus: map[ScanStatus]int{
					StatusNoTLS: 1,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SummarizePQC(tc.results); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("SummarizePQC() = %#v, want %#v", got, tc.want)
			}
		})
	}
}
