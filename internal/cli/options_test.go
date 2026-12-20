package cli

import (
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	t.Run("parses strict flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "--strict"}
		opts := mustParse(t, args)

		if !opts.Strict {
			t.Error("expected Strict=true from --strict flag")
		}
	})

	t.Run("parses tolerant flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "--tolerant"}
		opts := mustParse(t, args)

		if opts.Strict {
			t.Error("expected Strict=false from --tolerant flag")
		}
	})

	t.Run("default is tolerant", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json"}
		opts := mustParse(t, args)

		if opts.Strict {
			t.Error("expected default Strict=false")
		}
	})

	t.Run("parses json flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "--json"}
		opts := mustParse(t, args)

		if !opts.JSONOutput {
			t.Error("expected JSONOutput=true from --json flag")
		}
		if opts.Format != "json" {
			t.Errorf("expected Format=json, got %s", opts.Format)
		}
	})

	t.Run("parses format flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "b.json", "--format", "sarif"}
		opts := mustParse(t, args)

		if opts.Format != "sarif" {
			t.Errorf("expected Format=sarif, got %s", opts.Format)
		}
	})

	t.Run("parses policy flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "b.json", "--policy", "policy.json"}
		opts := mustParse(t, args)

		if opts.PolicyFile != "policy.json" {
			t.Errorf("expected PolicyFile=policy.json, got %s", opts.PolicyFile)
		}
	})

	t.Run("parses interactive flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "-i"}
		opts := mustParse(t, args)

		if !opts.Interactive {
			t.Error("expected Interactive=true from -i flag")
		}
	})

	t.Run("collects files", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "b.json"}
		opts := mustParse(t, args)

		if len(opts.Files) != 2 {
			t.Errorf("expected 2 files, got %d", len(opts.Files))
		}
		if opts.Files[0] != "a.json" || opts.Files[1] != "b.json" {
			t.Errorf("unexpected files: %v", opts.Files)
		}
	})

	t.Run("collects standard input marker", func(t *testing.T) {
		args := []string{"sbomlyze", "-", "baseline.json"}
		opts := mustParse(t, args)

		if len(opts.Files) != 2 || opts.Files[0] != "-" || opts.Files[1] != "baseline.json" {
			t.Errorf("expected stdin marker and file, got %v", opts.Files)
		}
	})
}

func TestParseArgs_WebFlag(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"--web", []string{"sbomlyze", "--web"}},
		{"-web", []string{"sbomlyze", "-web"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := mustParse(t, tt.args)
			if !opts.WebServer {
				t.Error("expected WebServer=true")
			}
		})
	}
}

func TestParseArgs_PortFlag(t *testing.T) {
	args := []string{"sbomlyze", "-web", "--port", "3000"}
	opts := mustParse(t, args)
	if opts.WebPort != 3000 {
		t.Errorf("expected WebPort=3000, got %d", opts.WebPort)
	}
}

func TestParseArgs_FormatMdAlias(t *testing.T) {
	args := []string{"sbomlyze", "a.json", "b.json", "-f", "md"}
	opts := mustParse(t, args)
	if opts.Format != "md" {
		t.Errorf("expected Format=md, got %s", opts.Format)
	}
}

func TestParseArgs_Rejects(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"unknown flag", []string{"sbomlyze", "--unknown", "a.json"}, "unknown flag"},
		{"typo policy", []string{"sbomlyze", "a.json", "--polcy", "p.json"}, "unknown flag"},
		{"policy missing value", []string{"sbomlyze", "a.json", "--policy"}, "requires a value"},
		{"policy value is a flag", []string{"sbomlyze", "a.json", "--policy", "--no-pager"}, "requires a value"},
		{"format missing value", []string{"sbomlyze", "a.json", "--format"}, "requires a value"},
		{"port not a number", []string{"sbomlyze", "-web", "--port", "abc"}, "invalid port"},
		{"port zero", []string{"sbomlyze", "-web", "--port", "0"}, "invalid port"},
		{"port too large", []string{"sbomlyze", "-web", "--port", "65536"}, "invalid port"},
		{"port without web", []string{"sbomlyze", "a.json", "--port", "3000"}, "not valid in stats/diff mode"},
		{"web with files", []string{"sbomlyze", "-web", "a.json"}, "takes no SBOM files"},
		{"three files", []string{"sbomlyze", "a", "b", "c"}, "one or two SBOMs"},
		{"interactive two files", []string{"sbomlyze", "a", "b", "-i"}, "single SBOM"},
		{"interactive json", []string{"sbomlyze", "a", "-i", "--json"}, "not valid in -i mode"},
		{"interactive explicit text", []string{"sbomlyze", "a", "-i", "--format", "text"}, "not valid in -i mode"},
		{"interactive policy", []string{"sbomlyze", "a", "-i", "--policy", "p"}, "not valid in -i mode"},
		{"web with to", []string{"sbomlyze", "-web", "--to", "spdx"}, "not valid in -web mode"},
		{"web with output", []string{"sbomlyze", "-web", "-o", "x"}, "not valid in -web mode"},
		{"web with policy", []string{"sbomlyze", "-web", "--policy", "p"}, "not valid in -web mode"},
		{"web with interactive", []string{"sbomlyze", "-web", "-i"}, "not valid in -web mode"},
		{"web with convert", []string{"sbomlyze", "convert", "-web"}, "cannot be combined"},
		{"convert with port", []string{"sbomlyze", "convert", "a", "--to", "spdx", "--port", "3000"}, "not valid in convert mode"},
		{"convert explicit text", []string{"sbomlyze", "convert", "a", "--to", "spdx", "--format", "text"}, "not valid in convert mode"},
		{"convert json then text", []string{"sbomlyze", "convert", "a", "--to", "spdx", "--json", "--format", "text"}, "not valid in convert mode"},
		{"to outside convert", []string{"sbomlyze", "a", "--to", "spdx"}, "not valid in stats/diff mode"},
		{"output outside convert", []string{"sbomlyze", "a", "-o", "x"}, "not valid in stats/diff mode"},
		{"convert two inputs", []string{"sbomlyze", "convert", "a", "b", "--to", "spdx"}, "one input"},
		{"convert with policy", []string{"sbomlyze", "convert", "a", "--to", "spdx", "--policy", "p"}, "not valid in convert mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseArgs(tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseArgs(%v) error = %v, want %q", tt.args, err, tt.want)
			}
		})
	}
}

func TestParseArgs_StdinAndDashOutput(t *testing.T) {
	opts := mustParse(t, []string{"sbomlyze", "convert", "-", "--to", "spdx", "-o", "-"})
	if len(opts.Files) != 1 || opts.Files[0] != "-" || opts.OutputFile != "-" {
		t.Fatalf("got files=%v output=%q", opts.Files, opts.OutputFile)
	}
}

func mustParse(t *testing.T, args []string) Options {
	t.Helper()
	opts, err := ParseArgs(args)
	if err != nil {
		t.Fatalf("ParseArgs(%v): %v", args, err)
	}
	return opts
}

func TestDefaultParseOptions(t *testing.T) {
	opts := DefaultParseOptions()
	if opts.Strict {
		t.Error("expected Strict=false")
	}
	if len(opts.Warnings) != 0 {
		t.Errorf("expected empty Warnings, got %v", opts.Warnings)
	}
}

func TestAddWarning(t *testing.T) {
	opts := DefaultParseOptions()
	opts.AddWarning("test.json", "missing field", "name")
	if len(opts.Warnings) != 1 {
		t.Fatalf("expected 1 warning, got %d", len(opts.Warnings))
	}
	if opts.Warnings[0].File != "test.json" {
		t.Errorf("expected file=test.json, got %s", opts.Warnings[0].File)
	}
	if opts.Warnings[0].Message != "missing field" {
		t.Errorf("expected message='missing field', got %s", opts.Warnings[0].Message)
	}
	if opts.Warnings[0].Field != "name" {
		t.Errorf("expected field=name, got %s", opts.Warnings[0].Field)
	}
}

func TestAddWarning_Multiple(t *testing.T) {
	opts := DefaultParseOptions()
	opts.AddWarning("a.json", "warn1", "")
	opts.AddWarning("b.json", "warn2", "field2")
	if len(opts.Warnings) != 2 {
		t.Errorf("expected 2 warnings, got %d", len(opts.Warnings))
	}
}

func TestParseArgs_ConvertMode(t *testing.T) {
	args := []string{"sbomlyze", "convert", "input.json", "--to", "spdx"}
	opts := mustParse(t, args)

	if !opts.Convert {
		t.Error("expected Convert=true")
	}
	if len(opts.Files) != 1 || opts.Files[0] != "input.json" {
		t.Errorf("expected Files=[input.json], got %v", opts.Files)
	}
	if opts.TargetFormat != "spdx" {
		t.Errorf("expected TargetFormat=spdx, got %s", opts.TargetFormat)
	}
}

func TestParseArgs_ConvertWithOutput(t *testing.T) {
	args := []string{"sbomlyze", "convert", "in.json", "--to", "cdx", "-o", "out.json"}
	opts := mustParse(t, args)

	if !opts.Convert {
		t.Error("expected Convert=true")
	}
	if opts.OutputFile != "out.json" {
		t.Errorf("expected OutputFile=out.json, got %s", opts.OutputFile)
	}
	if opts.TargetFormat != "cdx" {
		t.Errorf("expected TargetFormat=cdx, got %s", opts.TargetFormat)
	}
}

func TestParseArgs_ConvertOutputLongFlag(t *testing.T) {
	args := []string{"sbomlyze", "convert", "in.json", "--to", "syft", "--output", "out.json"}
	opts := mustParse(t, args)

	if opts.OutputFile != "out.json" {
		t.Errorf("expected OutputFile=out.json with --output, got %s", opts.OutputFile)
	}
}

func TestParseArgs_ConvertNoTarget(t *testing.T) {
	args := []string{"sbomlyze", "convert", "in.json"}
	opts := mustParse(t, args)

	if !opts.Convert {
		t.Error("expected Convert=true")
	}
	if opts.TargetFormat != "" {
		t.Errorf("expected empty TargetFormat, got %s", opts.TargetFormat)
	}
}

func TestParseArgs_NonConvertModeUnchanged(t *testing.T) {
	args := []string{"sbomlyze", "a.json", "b.json", "--json"}
	opts := mustParse(t, args)

	if opts.Convert {
		t.Error("expected Convert=false for non-convert mode")
	}
	if opts.TargetFormat != "" {
		t.Errorf("expected empty TargetFormat, got %s", opts.TargetFormat)
	}
	if opts.OutputFile != "" {
		t.Errorf("expected empty OutputFile, got %s", opts.OutputFile)
	}
	if !opts.JSONOutput {
		t.Error("expected JSONOutput=true")
	}
}

func TestParseArgs_ComplianceFlag(t *testing.T) {
	t.Run("parses --compliance flag", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "--compliance"}
		opts := mustParse(t, args)

		if !opts.Compliance {
			t.Error("expected Compliance=true from --compliance flag")
		}
	})

	t.Run("default is no compliance", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json"}
		opts := mustParse(t, args)

		if opts.Compliance {
			t.Error("expected default Compliance=false")
		}
	})

	t.Run("compliance with policy", func(t *testing.T) {
		args := []string{"sbomlyze", "a.json", "b.json", "--compliance", "--policy", "pol.json"}
		opts := mustParse(t, args)

		if !opts.Compliance {
			t.Error("expected Compliance=true")
		}
		if opts.PolicyFile != "pol.json" {
			t.Errorf("expected PolicyFile=pol.json, got %s", opts.PolicyFile)
		}
	})
}
