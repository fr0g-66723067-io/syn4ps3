package nn

import (
	"math"
	"math/rand"
)

// FlowSampleState mirrors bpf/xdp_v2.c struct v2_flow_state for flow-calibrated training.
type FlowSampleState struct {
	PktCount      uint64
	ByteCount     uint64
	EwmaIATUs     uint32
	EwmaLen       uint32
	TCPCount      uint32
	UDPCount      uint32
	ICMPCount     uint32
	SynCount      uint32
	RstCount      uint32
	FinCount      uint32
	PshCount      uint32
	SmallPktCount uint32
	WindowPkts    uint32
	EwmaLogIAT    uint32
	EwmaIATDev    uint32
	UniquePortXor uint32
	PortChanges   uint16
	RecentLens    [16]int8
	RecentIATs    [16]int8
}

// v2Ilog2U32 matches bpf/xdp_v2.c v2_ilog2_u32() bit-for-bit.
func v2Ilog2U32(v uint32) uint32 {
	var r uint32
	if v >= (1 << 16) {
		v >>= 16
		r += 16
	}
	if v >= (1 << 8) {
		v >>= 8
		r += 8
	}
	if v >= (1 << 4) {
		v >>= 4
		r += 4
	}
	if v >= (1 << 2) {
		v >>= 2
		r += 2
	}
	if v >= (1 << 1) {
		r += 1
	}
	return r
}

// FlowStateToFeatures matches bpf/xdp_v2.c v2_flow_to_features() bit-for-bit using
// saturating 64-bit arithmetic so long-lived flows cannot wrap negative.
func FlowStateToFeatures(fs FlowSampleState) [V2InDim]int8 {
	var out [V2InDim]int8
	rateFeat := int64(100) - int64(fs.EwmaIATUs>>5)
	lenFeat := int64(fs.EwmaLen>>3) - 60
	scanFeat := (int64(fs.PortChanges) << 3) - 40
	pktsCap := fs.PktCount
	if pktsCap > 1024 {
		pktsCap = 1024
	}
	volFeat := (int64(pktsCap) << 1) - 40
	udpBias := (int64(fs.UDPCount) << 2) - (int64(fs.TCPCount) << 2)
	icmpCap := uint64(fs.ICMPCount)
	if icmpCap > 1024 {
		icmpCap = 1024
	}
	icmpBias := (int64(icmpCap) << 3) - 20
	byteSh := fs.ByteCount >> 9
	if byteSh > 1024 {
		byteSh = 1024
	}
	byteFeat := int64(byteSh) - 40

	synFeat := int64(-128)
	rstFeat := int64(-128)
	finFeat := int64(-128)
	pshFeat := int64(-128)
	synPsh := int64(0)
	if fs.TCPCount > 0 {
		tc := uint64(fs.TCPCount)
		synFeat = int64((uint64(fs.SynCount)*255)/tc) - 128
		rstFeat = int64((uint64(fs.RstCount)*255)/tc) - 128
		finFeat = int64((uint64(fs.FinCount)*255)/tc) - 128
		pshFeat = int64((uint64(fs.PshCount)*255)/tc) - 128
		diff := int64(fs.SynCount) - int64(fs.PshCount)
		if diff >= 0 {
			synPsh = int64((uint64(diff) * 127) / tc)
		} else {
			synPsh = -int64((uint64(-diff) * 127) / tc)
		}
	}
	smallFeat := int64(-128)
	if fs.WindowPkts > 0 {
		smallFeat = int64((uint64(fs.SmallPktCount)*255)/uint64(fs.WindowPkts)) - 128
	}
	logIATFeat := int64(120) - int64((fs.EwmaLogIAT*5)>>3)
	iatDevFeat := int64((fs.EwmaIATDev*3)>>1) - 120

	out[0] = v2ClampS8S64(rateFeat)
	out[1] = v2ClampS8S64(lenFeat)
	out[2] = v2ClampS8S64(scanFeat)
	out[3] = v2ClampS8S64(volFeat)
	out[4] = v2ClampS8S64(udpBias)
	out[5] = v2ClampS8S64(icmpBias)
	out[6] = v2ClampS8S64(byteFeat)
	out[7] = v2ClampS8(int32(fs.UniquePortXor&0x7F) - 64)
	out[8] = v2ClampS8S64(synFeat)
	out[9] = v2ClampS8S64(rstFeat)
	out[10] = v2ClampS8S64(finFeat)
	out[11] = v2ClampS8S64(pshFeat)
	out[12] = v2ClampS8S64(smallFeat)
	out[13] = v2ClampS8S64(logIATFeat)
	out[14] = v2ClampS8S64(iatDevFeat)
	out[15] = v2ClampS8S64(synPsh)
	for i := 0; i < 16; i++ {
		l := fs.RecentLens[i]
		t := fs.RecentIATs[i]
		out[16+i] = l
		out[32+i] = t
		out[48+i] = v2ClampS8(int32(t) - int32(l))
	}
	return out
}

func generateFlowCalibratedDataset(seed int64, perClass int) []V2Sample {
	if perClass <= 0 {
		return nil
	}
	rng := rand.New(rand.NewSource(seed))
	clampI := func(v float64, lo, hi int) int {
		r := int(math.Round(v))
		if r < lo {
			return lo
		}
		if r > hi {
			return hi
		}
		return r
	}

	samples := make([]V2Sample, 0, perClass*V2OutDim)
	for cls := 0; cls < V2OutDim; cls++ {
		for n := 0; n < perClass; n++ {
			var fs FlowSampleState
			var baseLen, baseIAT int
			switch cls {
			case 0: // benign_web: pings or calm steady traffic (slow IAT >= 15ms, 0-1 port changes)
				pkts := clampI(6+rng.Float64()*20, 4, 40)
				baseLen = clampI(84+rng.NormFloat64()*20, 48, 180)
				baseIAT = clampI(25000+rng.NormFloat64()*15000, 8000, 120000)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.ICMPCount = uint32(pkts)
				fs.PortChanges = uint16(rng.Intn(2))
			case 1: // burst_ddos: high-rate large UDP burst on fixed port (very fast IAT < 500us)
				pkts := clampI(12+rng.Float64()*50, 6, 80)
				baseLen = clampI(700+rng.NormFloat64()*220, 350, 1400)
				baseIAT = clampI(120+rng.NormFloat64()*150, 5, 800)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.UDPCount = uint32(pkts)
				fs.PortChanges = uint16(rng.Intn(2))
			case 2: // port_scan: rapid small UDP/TCP probes across many destination ports
				pkts := clampI(10+rng.Float64()*40, 6, 60)
				baseLen = clampI(64+rng.NormFloat64()*24, 40, 140)
				baseIAT = clampI(300+rng.NormFloat64()*500, 10, 2500)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.UDPCount = uint32(pkts)
				fs.PortChanges = uint16(clampI(float64(pkts)*0.8, 5, 50))
				fs.UniquePortXor = uint32(rng.Intn(65535))
			case 3: // exfil_tunnel: steady large TCP payloads, moderate IAT, single port
				pkts := clampI(20+rng.Float64()*40, 10, 70)
				baseLen = clampI(1200+rng.NormFloat64()*150, 900, 1480)
				baseIAT = clampI(4000+rng.NormFloat64()*1500, 1500, 9000)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.TCPCount = uint32(pkts)
				fs.PortChanges = 0
			case 4: // dns_amp: large UDP bursts with moderate IAT and few ports
				pkts := clampI(15+rng.Float64()*30, 8, 50)
				baseLen = clampI(1100+rng.NormFloat64()*180, 750, 1450)
				baseIAT = clampI(3500+rng.NormFloat64()*1200, 1200, 7500)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.UDPCount = uint32(pkts)
				fs.PortChanges = uint16(2 + rng.Intn(3))
			case 5: // c2_beacon: small periodic TCP check-ins, slow IAT
				pkts := clampI(8+rng.Float64()*16, 4, 30)
				baseLen = clampI(96+rng.NormFloat64()*20, 60, 160)
				baseIAT = clampI(30000+rng.NormFloat64()*10000, 12000, 80000)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.TCPCount = uint32(pkts)
				fs.PortChanges = 0
			case 6: // lateral_smb: medium TCP packets, fast burst, a few port hops
				pkts := clampI(25+rng.Float64()*35, 12, 70)
				baseLen = clampI(420+rng.NormFloat64()*90, 260, 640)
				baseIAT = clampI(600+rng.NormFloat64()*300, 150, 1800)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.TCPCount = uint32(pkts)
				fs.PortChanges = uint16(3 + rng.Intn(4))
			default: // crypto_miner: steady small TCP stratum shares, medium IAT
				pkts := clampI(30+rng.Float64()*40, 15, 80)
				baseLen = clampI(180+rng.NormFloat64()*40, 110, 280)
				baseIAT = clampI(6000+rng.NormFloat64()*2000, 2500, 12000)
				fs.PktCount = uint64(pkts)
				fs.ByteCount = uint64(pkts * baseLen)
				fs.EwmaLen = uint32(baseLen)
				fs.EwmaIATUs = uint32(baseIAT)
				fs.TCPCount = uint32(pkts)
				fs.PortChanges = 1
			}

			fs.WindowPkts = uint32(fs.PktCount)
			if baseLen <= 80 {
				fs.SmallPktCount = fs.WindowPkts
			}
			fs.EwmaLogIAT = v2Ilog2U32(fs.EwmaIATUs) << 4
			fs.EwmaIATDev = uint32(rng.Intn(18))
			if fs.TCPCount > 0 {
				switch cls {
				case 2: // port_scan
					fs.SynCount = fs.TCPCount
				case 3: // exfil_tunnel
					fs.SynCount = 1
					fs.PshCount = (fs.TCPCount * 3) / 4
				case 5: // c2_beacon
					fs.SynCount = fs.TCPCount / 4
					fs.PshCount = fs.TCPCount / 2
					fs.FinCount = fs.TCPCount / 4
				case 6: // lateral_smb
					fs.SynCount = fs.TCPCount / 5
					fs.PshCount = fs.TCPCount / 2
				default:
					fs.SynCount = 1
					fs.PshCount = fs.TCPCount / 2
				}
			}
			for i := 0; i < 16; i++ {
				if uint64(i) < fs.PktCount {
					lf := int32((clampI(float64(baseLen)+rng.NormFloat64()*20, 40, 1480))>>3) - 60
					tf := 100 - int32((clampI(float64(baseIAT)+rng.NormFloat64()*float64(baseIAT)*0.2, 5, 200000))>>6)
					fs.RecentLens[i] = v2ClampS8(lf)
					fs.RecentIATs[i] = v2ClampS8(tf)
				}
			}
			samples = append(samples, V2Sample{
				Features: FlowStateToFeatures(fs),
				Label:    cls,
			})
		}
	}
	rng.Shuffle(len(samples), func(i, j int) {
		samples[i], samples[j] = samples[j], samples[i]
	})
	return samples
}

// TrainV2FlowCalibrated trains a 3-layer residual GELU MLP directly on the exact
// 64-feature distribution emitted by bpf/xdp_v2.c v2_flow_to_features().
func TrainV2FlowCalibrated(seed int64, epochs int) (V2TrainReport, error) {
	if epochs <= 0 {
		epochs = 220
	}
	trainSet := generateFlowCalibratedDataset(seed, 120)
	testSet := generateFlowCalibratedDataset(seed+1, 30)
	return trainV2OnDataset(seed, epochs, trainSet, testSet)
}
