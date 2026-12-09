//go:build linux

package bpf

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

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
