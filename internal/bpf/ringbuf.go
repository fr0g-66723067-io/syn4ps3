package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

const (
	ActionInfer    uint8 = 1
	ActionReplay   uint8 = 2
	ActionDropDup  uint8 = 3
	ActionChainFwd uint8 = 4

	synEventSize = 32
)

// Event is a decoded 32-byte telemetry record emitted asynchronously by XDP via BPF_MAP_TYPE_RINGBUF.
type Event struct {
	TimestampNS    uint64  `json:"ts_ns"`
	SrcIP          string  `json:"src_ip"`
	SrcPort        uint16  `json:"src_port"`
	Seq            uint32  `json:"seq"`
	IngressIfindex uint32  `json:"ingress_ifindex"`
	Action         uint8   `json:"action"`
	ActionName     string  `json:"action_name"`
	ActiveSlot     uint8   `json:"active_slot"`
	Output         [4]int8 `json:"out"`
	PredClass      uint8   `json:"pred_class"`
	PredName       string  `json:"pred_name"`
}

func actionName(a uint8) string {
	switch a {
	case ActionInfer:
		return "infer"
	case ActionReplay:
		return "replay"
	case ActionDropDup:
		return "drop_dup"
	case ActionChainFwd:
		return "chain_fwd"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

// DecodeEvent parses a raw 32-byte ringbuf sample matching struct syn_event.
func DecodeEvent(raw []byte) (Event, error) {
	if len(raw) < synEventSize {
		return Event{}, fmt.Errorf("ringbuf record too short: got %d, want %d", len(raw), synEventSize)
	}
	ts := binary.NativeEndian.Uint64(raw[0:8])
	srcIP := net.IPv4(raw[8], raw[9], raw[10], raw[11]).String()
	seq := binary.NativeEndian.Uint32(raw[12:16])
	ifidx := binary.NativeEndian.Uint32(raw[16:20])
	// src_port is stored in network byte order (udp->source)
	srcPort := binary.BigEndian.Uint16(raw[20:22])
	act := raw[22]
	slot := raw[23]
	out := [4]int8{int8(raw[24]), int8(raw[25]), int8(raw[26]), int8(raw[27])}
	pred := raw[28]

	predName := "unknown"
	if int(pred) < len(nn.ClassNames) {
		predName = nn.ClassNames[pred]
	}

	return Event{
		TimestampNS:    ts,
		SrcIP:          srcIP,
		SrcPort:        srcPort,
		Seq:            seq,
		IngressIfindex: ifidx,
		Action:         act,
		ActionName:     actionName(act),
		ActiveSlot:     slot,
		Output:         out,
		PredClass:      pred,
		PredName:       predName,
	}, nil
}

// WatchEvents streams events asynchronously from the pinned events_rb ring buffer
// until ctx is cancelled or handler returns false.
func WatchEvents(ctx context.Context, pinDir string, handler func(Event) bool) error {
	rbMap, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, xdpnnMapEventsRb), nil)
	if err != nil {
		return fmt.Errorf("open pinned events_rb: %w", err)
	}
	defer rbMap.Close()

	return WatchEventsMap(ctx, rbMap, handler)
}

// WatchEventsMap streams events from an open BPF_MAP_TYPE_RINGBUF map handle.
func WatchEventsMap(ctx context.Context, rbMap *ebpf.Map, handler func(Event) bool) error {
	rd, err := ringbuf.NewReader(rbMap)
	if err != nil {
		return fmt.Errorf("create ringbuf reader: %w", err)
	}
	defer rd.Close()

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = rd.Close()
		case <-stopCh:
		}
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		ev, err := DecodeEvent(rec.RawSample)
		if err != nil {
			continue
		}
		if !handler(ev) {
			return nil
		}
	}
}
