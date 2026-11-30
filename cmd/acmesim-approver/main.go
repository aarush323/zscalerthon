// Command acmesim-approver runs the HTTP step-up approver stub used by
// AcmeSim scenarios and by broker STEP-UP tests.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/aarush323/zscalerthon/sim/approver"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "acmesim-approver:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", ":9001", "listen address")
	mode := flag.String("mode", approver.ModeApproveAll, "approve-all, deny-all or scripted")
	script := flag.String("script", "", "script JSON file for --mode scripted")
	flag.Parse()

	a, err := approver.New(*mode, *script)
	if err != nil {
		return err
	}
	log.Printf("acmesim-approver: %s mode on %s", *mode, *addr)
	return http.ListenAndServe(*addr, a.Handler())
}
