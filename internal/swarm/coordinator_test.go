package swarm

import (
	"testing"
	"time"

	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func TestCoordinatorValidationAndIdempotentClose(t *testing.T) {
	// Zero key must be rejected.
	if _, err := NewCoordinator([]NodeEndpoint{{Name: "n1", Addr: "127.0.0.1:9998"}}, 0, 0, 100*time.Millisecond, 0); err == nil {
		t.Fatalf("expected zero-key rejection")
	}
	// Empty nodes must be rejected.
	k0, k1, _ := wire.ParseHexKey128(wire.DefaultSipHashKeyHex)
	if _, err := NewCoordinator(nil, k0, k1, 100*time.Millisecond, 0); err == nil {
		t.Fatalf("expected empty-nodes rejection")
	}

	coord, err := NewCoordinator([]NodeEndpoint{{Name: "n1", Addr: "127.0.0.1:9998"}}, k0, k1, 50*time.Millisecond, 0)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}

	var zeroLatent [wire.V2InDim]int8
	// Range checks on plugin slot / peer slot / model / target class.
	if _, err := coord.ExecPlugin(nil, wire.V2MaxPlugins, nil); err == nil {
		t.Fatalf("expected out-of-range plugin slot rejection")
	}
	if _, err := coord.KernelForward("n1", "n1", 8, 0, 1, zeroLatent); err == nil {
		t.Fatalf("expected out-of-range peer slot rejection")
	}
	if _, err := coord.KernelForward("n1", "n1", 0, wire.V2MaxModels, 1, zeroLatent); err == nil {
		t.Fatalf("expected out-of-range source_model rejection")
	}
	if _, err := coord.AdaptControl(nil, "apply", 0, 0, 0, wire.V2OutDim, 0, 0); err == nil {
		t.Fatalf("expected out-of-range targetClass rejection")
	}

	// Idempotent Close must succeed twice without panicking.
	if err := coord.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := coord.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
