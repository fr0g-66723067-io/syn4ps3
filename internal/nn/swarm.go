package nn

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
)

const (
	SwarmActNoop       uint8 = 0
	SwarmActFSStat     uint8 = 1
	SwarmActFSWrite    uint8 = 2
	SwarmActFSRead     uint8 = 3
	SwarmActFSList     uint8 = 4
	SwarmActSysMetrics uint8 = 5
	SwarmActNetPolicy  uint8 = 6
	SwarmActKVState    uint8 = 7
)

// SwarmActionNames maps the 8 XDP neural-router output classes to machine-speed node primitives.
var SwarmActionNames = [V2OutDim]string{
	"noop_heartbeat",
	"fs_stat",
	"fs_write",
	"fs_read",
	"fs_list",
	"sys_metrics",
	"net_policy",
	"kv_state",
}

// ParseSwarmAction resolves an action name (e.g. "fs_write") to its class index (0..7).
func ParseSwarmAction(name string) (uint8, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	for i, n := range SwarmActionNames {
		if n == norm {
			return uint8(i), nil
		}
	}
	return 0, fmt.Errorf("unknown swarm action %q (want one of %v)", name, SwarmActionNames)
}

// SwarmActionCentroid returns the canonical 64-D orthogonal Walsh-Hadamard-like latent basis
// vector for action (0..7) so models/LLMs exchange pure binary int8[64] embeddings on the wire.
func SwarmActionCentroid(action uint8) [V2InDim]int8 {
	var v [V2InDim]int8
	a := int(action & (V2OutDim - 1))
	for i := 0; i < V2InDim; i++ {
		// Each action owns a distinct high-margin 8-block orthogonal binary signature in [-90, +90]
		block := i / 8
		bit := ((a + 1) * (block + 1)) % 7
		if block == a {
			v[i] = 95
		} else if (i^a)&1 == 0 && bit%2 == 0 {
			v[i] = 45
		} else {
			v[i] = -55
		}
	}
	return v
}

// EncodeLatentIntent produces a 64-D int8 latent vector representing an intent action
// with optional small deterministic noise (jitterStd == 0 yields the clean prototype vector).
func EncodeLatentIntent(action uint8, seed int64, jitterStd float64) [V2InDim]int8 {
	base := SwarmActionCentroid(action)
	if jitterStd <= 0 {
		return base
	}
	rng := rand.New(rand.NewSource(seed))
	var out [V2InDim]int8
	for i := 0; i < V2InDim; i++ {
		val := float64(base[i]) + rng.NormFloat64()*jitterStd
		if val < -120 {
			val = -120
		} else if val > 120 {
			val = 120
		}
		out[i] = int8(math.Round(val))
	}
	return out
}

func generateSwarmLatentDataset(seed int64, perClass int) []V2Sample {
	if perClass <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(seed))
	samples := make([]V2Sample, 0, perClass*V2OutDim)
	for cls := 0; cls < V2OutDim; cls++ {
		c := SwarmActionCentroid(uint8(cls))
		for n := 0; n < perClass; n++ {
			var feat [V2InDim]int8
			for i := 0; i < V2InDim; i++ {
				val := float64(c[i]) + rng.NormFloat64()*24.0
				if val < -120 {
					val = -120
				} else if val > 120 {
					val = 120
				}
				feat[i] = int8(math.Round(val))
			}
			samples = append(samples, V2Sample{Features: feat, Label: cls})
		}
	}
	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

// TrainV2SwarmRouter trains the 3-layer residual GELU MLP (64->32->16->8) that decodes
// raw 64-byte int8 latent intent vectors into the 8 binary swarm action primitives inside XDP.
func TrainV2SwarmRouter(seed int64, epochs int) (V2TrainReport, error) {
	if epochs <= 0 {
		epochs = 200
	}
	trainSet := generateSwarmLatentDataset(seed, 100)
	testSet := generateSwarmLatentDataset(seed+1, 25)
	return trainV2OnDataset(seed, epochs, trainSet, testSet)
}
