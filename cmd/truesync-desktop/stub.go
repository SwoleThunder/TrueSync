//go:build !desktop

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "truesync-desktop must be built with desktop build tags:")
	fmt.Fprintln(os.Stderr, `  ./deploy/desktop/build-linux.sh`)
	fmt.Fprintln(os.Stderr, `  # or: CGO_ENABLED=1 go build -tags "desktop,production,webkit2_41" ./cmd/truesync-desktop`)
	os.Exit(1)
}
