package main

import (
	"github.com/zkvault/vault/internal/cli"
	"github.com/zkvault/vault/internal/config"
)

func main() {
	cfg := config.LoadConfig()
	cli.SetupLogging(cfg)
	cli.Execute()
}
