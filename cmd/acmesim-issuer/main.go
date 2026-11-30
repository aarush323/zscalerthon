// Command acmesim-issuer generates test Ed25519 keys, JWKS documents and JWTs
// for the five AcmeSim agents, including identity attack variants.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aarush323/zscalerthon/sim/issuer"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "acmesim-issuer:", err)
		os.Exit(1)
	}
}

func run() error {
	keys := flag.String("keys", "", "key file to create or read")
	jwks := flag.String("jwks", "", "JWKS output path (with --init)")
	initKeys := flag.Bool("init", false, "generate a new keypair")
	mint := flag.Bool("mint", false, "mint a token from --keys")
	agent := flag.String("agent", "finance", "agent ID for the token")
	taskID := flag.String("task-id", "", "task ID claim (unique when empty)")
	variant := flag.String("variant", string(issuer.VariantNone), "identity variant: none, expired, wrong_audience, wrong_typ, alg_none, hs256_public_key, unknown_kid, missing_sub, unknown_agent")
	out := flag.String("out", "", "token output file (default stdout)")
	issuerName := flag.String("issuer", issuer.DefaultIssuer, "iss claim override for --init")
	audience := flag.String("audience", issuer.DefaultAudience, "aud claim override for --init")
	typ := flag.String("typ", issuer.DefaultTyp, "typ claim override for --init")
	flag.Parse()

	if *keys == "" {
		return fmt.Errorf("--keys is required")
	}
	if *initKeys {
		iss, err := issuer.Generate()
		if err != nil {
			return err
		}
		iss.Issuer, iss.Audience, iss.Typ = *issuerName, *audience, *typ
		if err := iss.Save(*keys); err != nil {
			return err
		}
		if *jwks != "" {
			if err := iss.WriteJWKS(*jwks); err != nil {
				return err
			}
		}
		fmt.Fprintf(os.Stderr, "acmesim-issuer: generated key %s\n", iss.KeyID)
		return nil
	}
	if !*mint {
		return fmt.Errorf("select --init or --mint")
	}
	iss, err := issuer.Load(*keys)
	if err != nil {
		return err
	}
	token, err := iss.MintVariant(*agent, issuer.Variant(*variant), *taskID)
	if err != nil {
		return err
	}
	if *out == "" {
		fmt.Println(token)
		return nil
	}
	if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil {
		return fmt.Errorf("acmesim-issuer: write %s: %w", *out, err)
	}
	return nil
}
