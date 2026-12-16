package scanner

import (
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
