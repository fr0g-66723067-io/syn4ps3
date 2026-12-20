package syn4ps3

import "github.com/fr0g-66723067-io/syn4ps3/internal/nn"

// Neural-network dimensions, flags, scaling modes, and swarm action indices.
const (
	V1InDim  = nn.InDim
	V1HidDim = nn.HidDim
	V1OutDim = nn.OutDim

	V2H1Dim        = nn.V2H1Dim
	V2H2Dim        = nn.V2H2Dim
	V2FlagGELULUT  = nn.V2FlagGELULUT
	V2FlagResidual = nn.V2FlagResidual

	DatasetFormatAuto  = nn.DatasetFormatAuto
	DatasetFormatJSON  = nn.DatasetFormatJSON
	DatasetFormatJSONL = nn.DatasetFormatJSONL
	DatasetFormatCSV   = nn.DatasetFormatCSV

	DatasetTypeNetwork    = nn.DatasetTypeNetwork
	DatasetTypeAIAttacker = nn.DatasetTypeAIAttacker

	AIAttackerClassBenign      = nn.AIAttackerClassBenign
	AIAttackerClassAttacker    = nn.AIAttackerClassAttacker
	AIAttackerClassPortScan    = nn.AIAttackerClassPortScan
	AIAttackerClassExfilTunnel = nn.AIAttackerClassExfilTunnel
	AIAttackerClassDNSAmp      = nn.AIAttackerClassDNSAmp
	AIAttackerClassC2Beacon    = nn.AIAttackerClassC2Beacon
	AIAttackerClassLateralSMB  = nn.AIAttackerClassLateralSMB
	AIAttackerClassBurstDDoS   = nn.AIAttackerClassBurstDDoS
	AIAttackerPolicyMask       = nn.AIAttackerPolicyMask
	AIAttackerFullPolicyMask   = nn.AIAttackerFullPolicyMask

	ScaleAuto   = nn.ScaleAuto
	ScaleNone   = nn.ScaleNone
	ScaleMaxAbs = nn.ScaleMaxAbs
	ScaleMinMax = nn.ScaleMinMax
	ScaleZScore = nn.ScaleZScore

	SwarmActNoop       = nn.SwarmActNoop
	SwarmActFSStat     = nn.SwarmActFSStat
	SwarmActFSWrite    = nn.SwarmActFSWrite
	SwarmActFSRead     = nn.SwarmActFSRead
	SwarmActFSList     = nn.SwarmActFSList
	SwarmActSysMetrics = nn.SwarmActSysMetrics
	SwarmActNetPolicy  = nn.SwarmActNetPolicy
	SwarmActKVState    = nn.SwarmActKVState
)

// Default class and swarm action labels.
var (
	V1ClassNames         = nn.ClassNames
	V2ClassNames         = nn.V2ClassNames
	AIAttackerClassNames = nn.AIAttackerClassNames
	SysClassNames        = nn.SysClassNames
	SwarmActionNames     = nn.SwarmActionNames
)

// Neural model, dataset, scaler, float-weight, and report types.
type (
	V1Model          = nn.Model
	V1Sample         = nn.Sample
	V1TrainReport    = nn.TrainReport
	FloatV1Weights   = nn.FloatV1Weights
	QuantizeV1Report = nn.QuantizeV1Report

	V2Model          = nn.V2Model
	V2LUTs           = nn.V2LUTs
	V2Sample         = nn.V2Sample
	V2TrainReport    = nn.V2TrainReport
	FloatV2Weights   = nn.FloatV2Weights
	QuantizeV2Report = nn.QuantizeV2Report
	FlowSampleState  = nn.FlowSampleState
	SysSampleState   = nn.SysSampleState

	DatasetOptions         = nn.DatasetOptions
	Scaler                 = nn.Scaler
	PcapExtractOptions     = nn.PcapExtractOptions
	PcapExtractReport      = nn.PcapExtractReport
	AIAttackerTrainOptions = nn.AIAttackerTrainOptions
	AIAttackerDatasetStats = nn.AIAttackerDatasetStats
	AIAttackerTrainReport  = nn.AIAttackerTrainReport
)

// DefaultV2LUTs returns the exact 256-entry quantized GELU and Softmax exp lookup tables
// used by both Go reference inference and bpf/xdp_v2.c.
func DefaultV2LUTs() V2LUTs { return nn.DefaultV2LUTs() }

// ArgmaxV1 returns the index (0..3) of the maximum v1 output logit.
func ArgmaxV1(logits [V1OutDim]int8) int { return nn.Argmax(logits) }

// LoadV1Model loads and validates a quantized v1 Model JSON file.
func LoadV1Model(path string) (V1Model, error) { return nn.LoadJSON(path) }

// LoadV2Model loads and validates a quantized v2 V2Model JSON file.
func LoadV2Model(path string) (V2Model, error) { return nn.LoadV2JSON(path) }

// LoadV1Samples loads labeled v1 evaluation samples from JSON.
func LoadV1Samples(path string) ([]V1Sample, error) { return nn.LoadSamplesJSON(path) }

// SaveV1Samples atomically writes labeled v1 samples to JSON.
func SaveV1Samples(path string, samples []V1Sample) error { return nn.SaveSamplesJSON(path, samples) }

// LoadV2Samples loads labeled v2 evaluation samples from JSON.
func LoadV2Samples(path string) ([]V2Sample, error) { return nn.LoadV2SamplesJSON(path) }

// SaveV2Samples atomically writes labeled v2 samples to JSON.
func SaveV2Samples(path string, samples []V2Sample) error { return nn.SaveV2SamplesJSON(path, samples) }

// LoadScaler loads and validates a saved feature Scaler JSON file.
func LoadScaler(path string) (Scaler, error) { return nn.LoadScalerJSON(path) }

// LoadFloatV1Weights loads externally trained float64 v1 weights JSON.
func LoadFloatV1Weights(path string) (FloatV1Weights, error) {
	return nn.LoadFloatV1WeightsJSON(path)
}

// LoadFloatV2Weights loads externally trained float64 v2 weights JSON.
func LoadFloatV2Weights(path string) (FloatV2Weights, error) {
	return nn.LoadFloatV2WeightsJSON(path)
}

// LoadV1Dataset loads a v1 (16-feature, 4-class) BYO dataset from JSON, JSONL/NDJSON, or CSV.
func LoadV1Dataset(path string, opts DatasetOptions) ([]V1Sample, Scaler, error) {
	return nn.LoadV1Dataset(path, opts)
}

// ParseV1Dataset parses a v1 BYO dataset from in-memory bytes.
func ParseV1Dataset(raw []byte, hintPath string, opts DatasetOptions) ([]V1Sample, Scaler, error) {
	return nn.ParseV1Dataset(raw, hintPath, opts)
}

// LoadV2Dataset loads a v2 (64-feature, 8-class) BYO dataset from JSON, JSONL/NDJSON, or CSV.
func LoadV2Dataset(path string, opts DatasetOptions) ([]V2Sample, Scaler, error) {
	return nn.LoadV2Dataset(path, opts)
}

// ParseV2Dataset parses a v2 BYO dataset from in-memory bytes.
func ParseV2Dataset(raw []byte, hintPath string, opts DatasetOptions) ([]V2Sample, Scaler, error) {
	return nn.ParseV2Dataset(raw, hintPath, opts)
}

// SplitV1Dataset performs a deterministic stratified train/test split of v1 samples.
func SplitV1Dataset(samples []V1Sample, trainRatio float64, seed int64) (train, test []V1Sample, err error) {
	return nn.SplitV1Dataset(samples, trainRatio, seed)
}

// SplitV2Dataset performs a deterministic stratified train/test split of v2 samples.
func SplitV2Dataset(samples []V2Sample, trainRatio float64, seed int64) (train, test []V2Sample, err error) {
	return nn.SplitV2Dataset(samples, trainRatio, seed)
}

// TrainV1OnDataset trains and quantizes a v1 16->8->4 MLP on user-supplied samples.
func TrainV1OnDataset(seed int64, epochs int, trainSet, testSet []V1Sample) (V1TrainReport, error) {
	return nn.TrainOnDataset(seed, epochs, trainSet, testSet)
}

// TrainV2OnDataset trains and quantizes a v2 64->32->16->8 residual GELU MLP on user-supplied samples.
func TrainV2OnDataset(seed int64, epochs int, trainSet, testSet []V2Sample) (V2TrainReport, error) {
	return nn.TrainV2OnDataset(seed, epochs, trainSet, testSet)
}

// QuantizeV1 quantizes external float64 v1 weights into an XDP-ready int8/int32 Model.
func QuantizeV1(fw FloatV1Weights, calib []V1Sample) (QuantizeV1Report, error) {
	return nn.QuantizeV1(fw, calib)
}

// QuantizeV2 quantizes external float64 v2 weights into an XDP-ready int8/int32 V2Model.
func QuantizeV2(fw FloatV2Weights, calib []V2Sample) (QuantizeV2Report, error) {
	return nn.QuantizeV2(fw, calib)
}

// ParseSwarmAction resolves an action name (e.g. "fs_read") to its class index (0..7).
func ParseSwarmAction(name string) (uint8, error) { return nn.ParseSwarmAction(name) }

// SwarmActionCentroid returns the canonical 64-D orthogonal latent vector for action (0..7).
func SwarmActionCentroid(action uint8) [V2InDim]int8 { return nn.SwarmActionCentroid(action) }

// EncodeLatentIntent produces a 64-D int8 latent intent vector with optional Gaussian jitter.
func EncodeLatentIntent(action uint8, seed int64, jitterStd float64) [V2InDim]int8 {
	return nn.EncodeLatentIntent(action, seed, jitterStd)
}

// FlowStateToFeatures converts live flow counters into the exact 64-D int8 vector
// produced by bpf/xdp_v2.c v2_flow_to_features().
func FlowStateToFeatures(fs FlowSampleState) [V2InDim]int8 {
	return nn.FlowStateToFeatures(fs)
}

// SysStateToFeatures converts live sys process state into the exact 64-D int8 vector
// produced by bpf/sys_core.h sys_proc_to_features().
func SysStateToFeatures(ps SysSampleState, triggerHook uint8) [V2InDim]int8 {
	return nn.SysStateToFeatures(ps, triggerHook)
}

// TrainV2SysModel trains a 3-layer residual GELU MLP on the exact 64-feature
// distribution emitted by bpf/sys_core.h sys_proc_to_features().
func TrainV2SysModel(seed int64, epochs int) (V2Model, V2TrainReport, error) {
	return nn.TrainV2SysModel(seed, epochs)
}

// WriteSysSamplesCSV atomically writes labeled v2 sys samples as CSV (f0..f63,label).
func WriteSysSamplesCSV(path string, samples []V2Sample) error {
	return nn.WriteSysSamplesCSV(path, samples)
}

// WriteSysSamplesJSONL atomically writes labeled v2 sys samples as JSONL.
func WriteSysSamplesJSONL(path string, samples []V2Sample) error {
	return nn.WriteSysSamplesJSONL(path, samples)
}

// ExtractPcapFile extracts labeled 64-D v2 flow samples from a libpcap (.pcap)
// or PCAPNG (.pcapng) capture using the exact EWMA and rolling-window math of
// bpf/xdp_v2.c.
func ExtractPcapFile(path string, opts PcapExtractOptions) (PcapExtractReport, error) {
	return nn.ExtractPcapFile(path, opts)
}

// NormalizeDatasetType validates and canonicalizes a v2 data type ("network" or "ai_attacker").
func NormalizeDatasetType(raw string) (string, error) { return nn.NormalizeDatasetType(raw) }

// V2ClassNamesForType returns the 8-class label table for the given v2 data type.
func V2ClassNamesForType(dataType string) ([V2OutDim]string, error) {
	return nn.V2ClassNamesForType(dataType)
}

// V2ClassNameForType resolves a predicted v2 class index (0..7) to its display name.
func V2ClassNameForType(dataType string, cls uint8) string {
	return nn.V2ClassNameForType(dataType, cls)
}

// ParseAIAttackerLabel parses a numeric label (0..7) or class name from AIAttackerClassNames.
func ParseAIAttackerLabel(raw string) (int, error) { return nn.ParseAIAttackerLabel(raw) }

// GenerateBenignFlowDataset generates flow-calibrated multi-protocol benign_web (class 0) samples.
func GenerateBenignFlowDataset(seed int64, count int) []V2Sample {
	return nn.GenerateBenignFlowDataset(seed, count)
}

// GenerateAIAttackerFlowDataset generates a balanced 8-class flow-calibrated ai_attacker dataset.
func GenerateAIAttackerFlowDataset(seed int64, perClass int) []V2Sample {
	return nn.GenerateAIAttackerFlowDataset(seed, perClass)
}

// BuildAIAttackerDataset builds a balanced defensive ai_attacker dataset from PCAP/PCAPNG
// captures, pre-extracted datasets, and/or flow-calibrated synthetic traffic.
func BuildAIAttackerDataset(opts AIAttackerTrainOptions) ([]V2Sample, AIAttackerDatasetStats, error) {
	return nn.BuildAIAttackerDataset(opts)
}

// TrainV2AIAttacker trains and quantizes a defensive v2 XDP model for blocking ai_attacker flows.
func TrainV2AIAttacker(opts AIAttackerTrainOptions) (AIAttackerTrainReport, error) {
	return nn.TrainV2AIAttacker(opts)
}
