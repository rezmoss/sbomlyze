package cli

import (
	"fmt"
	"strconv"
	"strings"
)

type ParseWarning struct {
	File    string `json:"file"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

type ParseOptions struct {
	Strict   bool
	Warnings []ParseWarning
}

type Options struct {
	Files        []string
	JSONOutput   bool
	PolicyFile   string
	Strict       bool
	Format       string // text, json, sarif, junit, markdown, patch
	Interactive  bool
	WebServer    bool
	WebPort      int
	NoPager      bool
	Compliance   bool // show NTIA/CISA/BSI compliance score
	Convert      bool
	TargetFormat string // cyclonedx, cdx, spdx, syft
	OutputFile   string
}

func DefaultParseOptions() ParseOptions {
	return ParseOptions{
		Strict:   false,
		Warnings: []ParseWarning{},
	}
}

func (p *ParseOptions) AddWarning(file, message, field string) {
	p.Warnings = append(p.Warnings, ParseWarning{
		File:    file,
		Message: message,
		Field:   field,
	})
}

// ParseArgs: unknown/missing/ignored flags are errors
func ParseArgs(args []string) (Options, error) {
	opts := Options{
		Strict: false,
		Format: "text",
	}

	if len(args) > 1 && args[1] == "convert" {
		opts.Convert = true
		args = append(args[:1:1], args[2:]...)
	}

	value := func(i int) (string, error) {
		if i+1 >= len(args) || (strings.HasPrefix(args[i+1], "-") && args[i+1] != "-") {
			return "", fmt.Errorf("flag %s requires a value", args[i])
		}
		return args[i+1], nil
	}

	seen := map[string]bool{} // canonical flag names given
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--json":
			seen["--json"] = true
			opts.JSONOutput = true
			opts.Format = "json"
		case "--strict":
			opts.Strict = true
		case "--tolerant":
			opts.Strict = false
		case "--policy", "--format", "-f", "--to", "-o", "--output", "--port":
			v, err := value(i)
			if err != nil {
				return opts, err
			}
			i++
			switch arg {
			case "--policy":
				seen["--policy"] = true
				opts.PolicyFile = v
			case "--format", "-f":
				seen["--format"] = true
				opts.Format = v
				opts.JSONOutput = v == "json"
			case "--to":
				seen["--to"] = true
				opts.TargetFormat = v
			case "-o", "--output":
				seen["-o"] = true
				opts.OutputFile = v
			case "--port":
				seen["--port"] = true
				port, err := strconv.Atoi(v)
				if err != nil || port < 1 || port > 65535 {
					return opts, fmt.Errorf("invalid port %q: must be 1-65535", v)
				}
				opts.WebPort = port
			}
		case "--interactive", "-i":
			seen["-i"] = true
			opts.Interactive = true
		case "--no-pager":
			opts.NoPager = true
		case "--compliance":
			seen["--compliance"] = true
			opts.Compliance = true
		case "-web", "--web":
			opts.WebServer = true
		default:
			if arg != "-" && strings.HasPrefix(arg, "-") {
				return opts, fmt.Errorf("unknown flag %q (see --help)", arg)
			}
			opts.Files = append(opts.Files, arg)
		}
	}

	return opts, validate(opts, seen)
}

// validate: reject flags the mode ignores
func validate(o Options, seen map[string]bool) error {
	var mode string
	var allowed map[string]bool
	switch {
	case o.WebServer:
		if o.Convert {
			return fmt.Errorf("-web cannot be combined with convert")
		}
		if len(o.Files) > 0 {
			return fmt.Errorf("-web takes no SBOM files; use browser")
		}
		mode, allowed = "-web", map[string]bool{"--port": true}
	case o.Convert:
		if len(o.Files) > 1 {
			return fmt.Errorf("convert takes one input, got %d", len(o.Files))
		}
		mode, allowed = "convert", map[string]bool{"--to": true, "-o": true}
	case o.Interactive:
		if len(o.Files) > 1 {
			return fmt.Errorf("-i explores a single SBOM, got %d", len(o.Files))
		}
		mode, allowed = "-i", map[string]bool{"-i": true}
	default:
		if len(o.Files) > 2 {
			return fmt.Errorf("expected one or two SBOMs, got %d", len(o.Files))
		}
		mode, allowed = "stats/diff", map[string]bool{"--json": true, "--format": true, "--policy": true, "--compliance": true}
	}
	for _, f := range []string{"--json", "--format", "--policy", "--compliance", "--to", "-o", "--port", "-i"} {
		if seen[f] && !allowed[f] {
			return fmt.Errorf("%s is not valid in %s mode", f, mode)
		}
	}
	return nil
}
