package main

import (
	"fmt"

	"github.com/spf13/pflag"

	"github.com/enmotech/mopheus-support/internal/tunnel"
)

func (a *App) runKeygen(args []string) int {
	fs := pflag.NewFlagSet("keygen", pflag.ContinueOnError)
	var outPath string
	fs.StringVar(&outPath, "out", "", "Output path for generated client nodekey private key file (0600)")

	usage := func() {
		_, _ = fmt.Fprintf(a.errOut(), `USAGE
  mopheus-support keygen --out <path>

FLAGS
%s`, fs.FlagUsages())
	}

	if code, ok := parseFlags(fs, args, a.errOut(), usage); !ok {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(a.errOut(), "Error: unexpected positional arguments: %v\n\n", fs.Args())
		usage()
		return 2
	}
	if outPath == "" {
		_, _ = fmt.Fprintln(a.errOut(), "Error: --out is required")
		usage()
		return 2
	}

	pubKey, fp, err := tunnel.GenerateKeyFile(outPath)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(a.out(), "Key file: %s\n", outPath)
	_, _ = fmt.Fprintf(a.out(), "Public key: %s\n", pubKey)
	_, _ = fmt.Fprintf(a.out(), "Fingerprint: %s\n", fp)
	return 0
}
