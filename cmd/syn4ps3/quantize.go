package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/fr0g-66723067-io/syn4ps3/internal/nn"
)

func parseLabelList(spec string) []string {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(spec, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func resolveMaxDatasetBytes(flagVal int64) (int64, error) {
	if flagVal < 0 {
		return 0, errUsage("--max-dataset-bytes must be >= 0 (0 = unlimited)")
	}
	if flagVal == 0 {
		return -1, nil
	}
	return flagVal, nil
}

func cmdQuantize(args []string) error {
	fs := flag.NewFlagSet("quantize", flag.ContinueOnError)
	inPath := fs.String("in", "", "path to external float64 v1 weights JSON (required)")
	outWeights := fs.String("out-weights", "", "output quantized v1 Model JSON path (required)")
	calibPath := fs.String("calib", "", "optional labeled calibration dataset (JSON, JSONL, or CSV)")
	format := fs.String("format", nn.DatasetFormatAuto, "calibration dataset format: auto, json, jsonl, or csv")
	scale := fs.String("scale", nn.ScaleAuto, "calibration feature scaling: auto, none, maxabs, minmax, or zscore")
	scalerPath := fs.String("scaler", "", "optional pre-fitted Scaler JSON to apply to --calib")
	labelsSpec := fs.String("labels", "", "optional comma-separated class names for string labels in --calib")
	maxDatasetBytes := fs.Int64("max-dataset-bytes", nn.MaxDatasetBytes, "maximum calibration dataset file size in bytes (0 = unlimited)")
	asJSON := fs.Bool("json", false, "print quantization parity report as JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *inPath == "" || *outWeights == "" {
		return errUsage("quantize requires --in and --out-weights")
	}
	maxBytes, err := resolveMaxDatasetBytes(*maxDatasetBytes)
	if err != nil {
		return err
	}

	fw, err := nn.LoadFloatV1WeightsJSON(*inPath)
	if err != nil {
		return err
	}
	var calib []nn.Sample
	if *calibPath != "" {
		opts := nn.DatasetOptions{
			Format:   *format,
			Scale:    *scale,
			Labels:   parseLabelList(*labelsSpec),
			MaxBytes: maxBytes,
		}
		if *scalerPath != "" {
			sc, err := nn.LoadScalerJSON(*scalerPath)
			if err != nil {
				return err
			}
			opts.Scaler = &sc
		}
		calib, _, err = nn.LoadV1Dataset(*calibPath, opts)
		if err != nil {
			return err
		}
	}

	rep, err := nn.QuantizeV1(fw, calib)
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Printf("quantized v1 16->8->4 MLP from %s -> %s (shift1=%d shift2=%d calib=%d)\n",
		*inPath, *outWeights, rep.Model.Shift1, rep.Model.Shift2, rep.CalibSamples)
	if rep.CalibSamples > 0 {
		fmt.Printf("calibration parity: float_acc=%.2f%% quant_acc=%.2f%% top1_agreement=%.2f%% max_abs_logit_err=%.4f\n",
			rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Top1Agreement*100, rep.MaxAbsLogitErr)
	}
	return nil
}

func cmdV2Quantize(args []string) error {
	fs := flag.NewFlagSet("v2-quantize", flag.ContinueOnError)
	inPath := fs.String("in", "", "path to external float64 v2 weights JSON (required)")
	outWeights := fs.String("out-weights", "", "output quantized v2 V2Model JSON path (required)")
	calibPath := fs.String("calib", "", "optional labeled calibration dataset (JSON, JSONL, or CSV)")
	format := fs.String("format", nn.DatasetFormatAuto, "calibration dataset format: auto, json, jsonl, or csv")
	scale := fs.String("scale", nn.ScaleAuto, "calibration feature scaling: auto, none, maxabs, minmax, or zscore")
	scalerPath := fs.String("scaler", "", "optional pre-fitted Scaler JSON to apply to --calib")
	labelsSpec := fs.String("labels", "", "optional comma-separated class names for string labels in --calib")
	maxDatasetBytes := fs.Int64("max-dataset-bytes", nn.MaxDatasetBytes, "maximum calibration dataset file size in bytes (0 = unlimited)")
	asJSON := fs.Bool("json", false, "print quantization parity report as JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *inPath == "" || *outWeights == "" {
		return errUsage("v2-quantize requires --in and --out-weights")
	}
	maxBytes, err := resolveMaxDatasetBytes(*maxDatasetBytes)
	if err != nil {
		return err
	}

	fw, err := nn.LoadFloatV2WeightsJSON(*inPath)
	if err != nil {
		return err
	}
	var calib []nn.V2Sample
	if *calibPath != "" {
		opts := nn.DatasetOptions{
			Format:   *format,
			Scale:    *scale,
			Labels:   parseLabelList(*labelsSpec),
			MaxBytes: maxBytes,
		}
		if *scalerPath != "" {
			sc, err := nn.LoadScalerJSON(*scalerPath)
			if err != nil {
				return err
			}
			opts.Scaler = &sc
		}
		calib, _, err = nn.LoadV2Dataset(*calibPath, opts)
		if err != nil {
			return err
		}
	}

	rep, err := nn.QuantizeV2(fw, calib)
	if err != nil {
		return err
	}
	if err := rep.Model.SaveJSON(*outWeights); err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Printf("quantized v2 64->32->16->8 MLP from %s -> %s (shifts=%d,%d,%d flags=0x%x calib=%d)\n",
		*inPath, *outWeights, rep.Model.Shift1, rep.Model.Shift2, rep.Model.Shift3, rep.Model.Flags, rep.CalibSamples)
	if rep.CalibSamples > 0 {
		fmt.Printf("calibration parity: float_acc=%.2f%% quant_acc=%.2f%% top1_agreement=%.2f%% max_abs_logit_err=%.4f\n",
			rep.FloatAccuracy*100, rep.QuantAccuracy*100, rep.Top1Agreement*100, rep.MaxAbsLogitErr)
	}
	return nil
}
