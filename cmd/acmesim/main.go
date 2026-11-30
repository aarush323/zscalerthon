// Command acmesim runs the AcmeSim MCP tool server over Streamable HTTP or
// stdio. It is test-only code and is never part of the broker image.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/aarush323/zscalerthon/sim/gen"
	"github.com/aarush323/zscalerthon/sim/server"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "acmesim:", err)
		os.Exit(1)
	}
}

func run() error {
	httpAddr := flag.String("http", "", "listen address for Streamable HTTP (for example :9000)")
	stdio := flag.Bool("stdio", false, "serve MCP over stdin/stdout")
	effects := flag.String("effects", "", "side-effect ledger file (JSONL)")
	inject := flag.String("inject", "", "scenario injection file (JSON)")
	dataDir := flag.String("data", "", "generated data directory (default sim/data)")
	policy := flag.String("policy", "", "tool catalogue YAML (default policy/acme.yaml)")
	era := flag.String("era", "", "protocol era: 2026-07-28, 2025-11-25, new, old, or all")
	generate := flag.String("generate", "", "write the generated data store to this directory and exit")
	flag.Parse()

	if *generate != "" {
		return gen.Generate(*generate)
	}
	if (*httpAddr != "") == *stdio {
		return fmt.Errorf("select exactly one of --http <addr> or --stdio")
	}

	cfg := server.DefaultConfig()
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	if *policy != "" {
		cfg.CatalogPath = *policy
	}
	cfg.EffectsPath = *effects
	cfg.InjectPath = *inject
	cfg.Era = *era
	if cfg.Era == "" {
		cfg.Era = os.Getenv("SIM_ERA")
	}
	svc, err := server.New(cfg)
	if err != nil {
		return err
	}
	defer svc.Close()

	ctx := context.Background()
	if *stdio {
		return svc.MCP.Run(ctx, &mcp.StdioTransport{})
	}
	srv := &http.Server{Addr: *httpAddr, Handler: svc.Handler()}
	log.Printf("acmesim: serving %d tools on %s (ledger=%q, era=%q)", len(svc.Catalog.Tools), *httpAddr, *effects, cfg.Era)
	return srv.ListenAndServe()
}
