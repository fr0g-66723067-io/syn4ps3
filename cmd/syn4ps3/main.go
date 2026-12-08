package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	synbpf "github.com/fr0g-66723067-io/syn4ps3/internal/bpf"
	"github.com/fr0g-66723067-io/syn4ps3/internal/client"
	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
	"github.com/fr0g-66723067-io/syn4ps3/internal/wire"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "send":
		err = cmdSend(os.Args[2:])
	case "swap":
		err = cmdSwap(os.Args[2:])
	case "stats":
		err = cmdStats(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: syn4ps3 <serve|send|swap|stats> [flags]")
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	iface := fs.String("iface", "", "network interface to attach XDP program (required)")
	mode := fs.String("mode", "generic", "XDP attach mode: generic, driver, or auto")
	weightsPath := fs.String("weights", "", "path to quantized MLP weights JSON (required)")
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory for hot-swap/stats (empty disables)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iface == "" || *weightsPath == "" {
		return fmt.Errorf("serve requires --iface and --weights")
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}

	runner, err := synbpf.LoadAndAttach(*iface, *mode, *pinDir, model)
	if err != nil {
		return err
	}
	defer func() {
		if st, err := runner.Stats(); err == nil {
			fmt.Printf("final stats: rx_valid=%d tx_ok=%d drop_dup=%d replay_dup=%d pass_other=%d err_map=%d\n",
				st.RxValid, st.TxOK, st.DropDup, st.ReplayDup, st.PassOther, st.ErrMap)
		}
		if err := runner.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "cleanup warning: %v\n", err)
		}
	}()

	fmt.Printf("syn4ps3 XDP attached iface=%s mode=%s port=%d pin_dir=%s\n",
		*iface, *mode, wire.DefaultPort, *pinDir)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	fmt.Printf("received %s, detaching XDP...\n", sig)
	return nil
}

func cmdSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	addr := fs.String("addr", fmt.Sprintf("10.99.0.2:%d", wire.DefaultPort), "target IPv4 UDP address")
	inputStr := fs.String("input", "", "comma-separated 16 int8 payload values (required)")
	seq := fs.Uint("seq", 1, "sequence number to send")
	timeout := fs.Duration("timeout", 200*time.Millisecond, "per-attempt receive timeout")
	retries := fs.Int("retries", 5, "maximum retransmission count")
	weightsPath := fs.String("weights", "", "optional model JSON to assert bit-exact parity against Go reference MLP")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputStr == "" {
		return fmt.Errorf("send requires --input")
	}

	input, err := parseInt8Vec16(*inputStr)
	if err != nil {
		return err
	}

	var refModel *nn.Model
	if *weightsPath != "" {
		m, err := nn.LoadJSON(*weightsPath)
		if err != nil {
			return err
		}
		refModel = &m
	}

	cl, err := client.Dial(*addr, *timeout, *retries, uint32(*seq))
	if err != nil {
		return err
	}
	defer cl.Close()

	reply, err := cl.SendSeq(uint32(*seq), input)
	if err != nil {
		return err
	}

	fmt.Printf("seq=%d ack=%d out=[%d,%d,%d,%d] retries=%d rtt=%s\n",
		reply.Seq, reply.Ack,
		reply.Output[0], reply.Output[1], reply.Output[2], reply.Output[3],
		reply.Retries, reply.RTT.Round(time.Microsecond))

	if refModel != nil {
		want := refModel.Forward(input)
		if reply.Output != want {
			return fmt.Errorf("inference mismatch: kernel=%v reference=%v", reply.Output, want)
		}
		fmt.Printf("verified bit-exact match with reference MLP: [%d,%d,%d,%d]\n",
			want[0], want[1], want[2], want[3])
	}
	return nil
}

func cmdSwap(args []string) error {
	fs := flag.NewFlagSet("swap", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory")
	weightsPath := fs.String("weights", "", "path to new quantized MLP weights JSON (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *weightsPath == "" {
		return fmt.Errorf("swap requires --weights")
	}

	model, err := nn.LoadJSON(*weightsPath)
	if err != nil {
		return err
	}
	if err := synbpf.HotSwapPinned(*pinDir, model); err != nil {
		return err
	}
	fmt.Printf("hot-swapped weights from %s into %s\n", *weightsPath, *pinDir)
	return nil
}

func cmdStats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	pinDir := fs.String("pin-dir", "/sys/fs/bpf/syn4ps3", "bpffs pin directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, peers, err := synbpf.ReadStatsPinned(*pinDir)
	if err != nil {
		return err
	}

	if *asJSON {
		out := struct {
			Stats synbpf.Stats                `json:"stats"`
			Peers map[string]synbpf.PeerState `json:"peers"`
		}{Stats: st, Peers: peers}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("rx_valid=%d tx_ok=%d drop_dup=%d replay_dup=%d pass_other=%d err_map=%d\n",
		st.RxValid, st.TxOK, st.DropDup, st.ReplayDup, st.PassOther, st.ErrMap)
	for ip, p := range peers {
		fmt.Printf("peer=%s last_seq=%d last_out=[%d,%d,%d,%d]\n",
			ip, p.LastSeq, p.LastOut[0], p.LastOut[1], p.LastOut[2], p.LastOut[3])
	}
	return nil
}

func parseInt8Vec16(s string) ([wire.PayloadLen]int8, error) {
	var out [wire.PayloadLen]int8
	parts := strings.Split(s, ",")
	if len(parts) != wire.PayloadLen {
		return out, fmt.Errorf("expected %d comma-separated int8 values, got %d", wire.PayloadLen, len(parts))
	}
	for i, raw := range parts {
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 8)
		if err != nil {
			return out, fmt.Errorf("invalid int8 at index %d (%q): %w", i, raw, err)
		}
		out[i] = int8(v)
	}
	return out, nil
}
