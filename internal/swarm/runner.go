package swarm

import (
	"context"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

// Runner is the minimal data-plane interface required by Worker (implemented by *bpf.V2Runner).
// Decoupling Worker from internal/bpf keeps internal/swarm and pkg/syn4ps3 100% Go stdlib
// with zero third-party eBPF module dependencies.
type Runner interface {
	Stats() (wire.V2Stats, error)
	WatchSwarmEvents(ctx context.Context, handler func(wire.SwarmEvent) bool) error
	WatchFwdFallbacks(ctx context.Context, handler func(wire.FwdFallbackEvent) bool) error
	LoadPluginWithAdapt(slot uint32, moduleName string, param0, param1, adaptThresh, adaptStep uint32, extraParam ...uint32) error
	UnloadPlugin(slot uint32) error
	ConfigurePluginAdapt(slot, adaptThresh, adaptStep uint32) error
	PluginTelemetry(modelID uint8) ([]wire.PluginSlotTelemetry, wire.ModelRuntimeState, error)
	ApplyMicroUpdate(modelID, neuron uint8, w3Delta [nn.V2H2Dim]int8, b3Delta int32, newConfThreshold uint8) (uint32, uint8, error)
	ExportModelRaw(modelID uint8) ([]byte, error)
	HotSwapModelRaw(modelID uint8, raw []byte) (uint32, error)
}
