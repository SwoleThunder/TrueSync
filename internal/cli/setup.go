package cli

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
)

func init() {
	rootCmd.AddCommand(setupCmd)
}

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Interactive first-run wizard to initialize/import a vault, confirm recovery code, and create vault.key",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		keyPath := cfg.VaultKeyfilePath
		reader := bufio.NewReader(os.Stdin)

		fmt.Printf("=== %s First-Run Setup Wizard ===\n\n", cfg.AppTitle)

		if crypto.KeyfileExists(keyPath) {
			fmt.Printf("A keyfile already exists at: %s\n", keyPath)
			fmt.Println("Use `vault key verify` to test it or `vault rekey` to rotate its passphrase.")
			return
		}

		fmt.Println("Choose setup mode:")
		fmt.Println("  1) Create a brand-new vault (generates a new offline Recovery Code)")
		fmt.Println("  2) Import an existing Recovery Code (connect to an existing vault)")
		fmt.Fprint(os.Stderr, "\nSelect [1/2]: ")
		choiceLine, _ := reader.ReadString('\n')
		choice := strings.TrimSpace(choiceLine)

		var masterKey crypto.MasterKey
		var err error
		isNew := false

		switch choice {
		case "2":
			code, err := readSecretEnvOrPrompt("VAULT_RECOVERY_CODE", "Enter existing Recovery Code: ")
			if err != nil {
				slog.Error("Failed reading recovery code", "error", err)
				os.Exit(1)
			}
			masterKey, err = crypto.ParseRecoveryCode(strings.TrimSpace(code))
			if err != nil {
				slog.Error("Invalid recovery code", "error", err)
				os.Exit(1)
			}
		default:
			isNew = true
			masterKey, err = crypto.GenerateMasterKey()
			if err != nil {
				slog.Error("Failed generating master key", "error", err)
				os.Exit(1)
			}
		}
		defer clear(masterKey)

		if isNew {
			code := masterKey.ToRecoveryCode()
			firstFour := code[:4]
			fmt.Println("")
			fmt.Println("!!! SAVE THIS OFFLINE RECOVERY CODE IN YOUR PASSWORD MANAGER OR PAPER BACKUP !!!")
			fmt.Printf("\n  %s\n\n", code)
			fmt.Printf("To confirm you saved it, type the first 4 characters (%s): ", firstFour)
			confirmLine, _ := reader.ReadString('\n')
			if !strings.EqualFold(strings.TrimSpace(confirmLine), firstFour) {
				fmt.Println("Confirmation did not match. Aborting setup so you don't lose your recovery code.")
				os.Exit(1)
			}
		}

		fmt.Println("")
		passphrase, err := readConfirmedPassphrase(
			"VAULT_PASSPHRASE",
			"Create Keyfile Passphrase (min 8 chars): ",
			"Confirm Keyfile Passphrase: ",
		)
		if err != nil {
			slog.Error("Passphrase setup failed", "error", err)
			os.Exit(1)
		}

		kf, err := crypto.SealKeyfile(masterKey, passphrase)
		if err != nil {
			slog.Error("Failed sealing keyfile", "error", err)
			os.Exit(1)
		}
		if err := crypto.SaveKeyfile(keyPath, kf); err != nil {
			slog.Error("Failed saving keyfile", "path", keyPath, "error", err)
			os.Exit(1)
		}

		fmt.Printf("\nSetup complete! Saved Argon2id keyfile: %s\n", keyPath)
		fmt.Println("Next steps:")
		fmt.Println("  - Start Web UI & WebDAV: docker compose --profile serve up -d serve")
		fmt.Println("  - Check vault status   : vault status")
	},
}
