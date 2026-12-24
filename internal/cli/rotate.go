package cli

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	truesync "github.com/zkvault/vault/internal/sync"
)

var (
	rotateKeyfilePath string
	rotateAutoYes     bool
)

func init() {
	rotateKeyCmd.Flags().StringVar(&rotateKeyfilePath, "file", "", "Keyfile path to update alongside rotation (defaults to VAULT_KEYFILE_PATH)")
	rotateKeyCmd.Flags().BoolVar(&rotateAutoYes, "yes", false, "Skip interactive confirmation prompt")
	rootCmd.AddCommand(rotateKeyCmd)
}

var rotateKeyCmd = &cobra.Command{
	Use:   "rotate-key",
	Short: "Crash-safely rotate the vault Master Key / Recovery Code and re-encrypt all remote objects",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		keyPath := resolveKeyfilePath(cfg, rotateKeyfilePath)
		hasKeyfile := crypto.KeyfileExists(keyPath)

		if !rotateAutoYes {
			fmt.Println("WARNING: Rotating the vault Recovery Code will stream-re-encrypt every file, version, and trash item in remote storage.")
			fmt.Println("Pause other syncing devices before continuing. Other devices must be re-paired after rotation.")
			fmt.Fprint(os.Stderr, "Type ROTATE to continue: ")
			reader := bufio.NewReader(os.Stdin)
			confirm, _ := reader.ReadString('\n')
			if strings.TrimSpace(confirm) != "ROTATE" {
				fmt.Println("Aborted key rotation.")
				return
			}
		}

		// Unlock current MasterKey and retain the keyfile passphrase if used so vault.key stays synced.
		var oldMK crypto.MasterKey
		var currentPass string
		var origKF *crypto.Keyfile
		var err error

		if code := os.Getenv("VAULT_RECOVERY_CODE"); code != "" {
			oldMK, err = crypto.ParseRecoveryCode(strings.TrimSpace(code))
			if err != nil {
				slog.Error("Invalid VAULT_RECOVERY_CODE", "error", err)
				os.Exit(1)
			}
			if hasKeyfile {
				origKF, _ = crypto.LoadKeyfile(keyPath)
			}
		} else if hasKeyfile {
			origKF, err = crypto.LoadKeyfile(keyPath)
			if err != nil {
				slog.Error("Failed loading keyfile", "path", keyPath, "error", err)
				os.Exit(1)
			}
			currentPass, err = resolveConfiguredPassphrase(cfg)
			if err != nil {
				slog.Error("Failed reading passphrase file", "error", err)
				os.Exit(1)
			}
			if currentPass == "" {
				currentPass, err = readSecretEnvOrPrompt("VAULT_PASSPHRASE", "Current Keyfile Passphrase: ")
				if err != nil {
					slog.Error("Failed reading current passphrase", "error", err)
					os.Exit(1)
				}
			}
			oldMK, err = crypto.OpenKeyfile(origKF, currentPass)
			if err != nil {
				slog.Error("Failed unlocking keyfile", "error", err)
				os.Exit(1)
			}
		} else {
			slog.Error("Neither VAULT_RECOVERY_CODE nor local vault.key is available", "path", keyPath)
			os.Exit(1)
		}
		defer clear(oldMK)

		newMK, err := crypto.GenerateMasterKey()
		if err != nil {
			slog.Error("Failed generating new master key", "error", err)
			os.Exit(1)
		}
		defer clear(newMK)

		// Stage the rotated vault.key.new BEFORE committing remote changes for crash recovery.
		stagedPath := ""
		if hasKeyfile {
			newPass := os.Getenv("VAULT_NEW_PASSPHRASE")
			if newPass == "" {
				newPass = currentPass
			}
			if newPass == "" {
				newPass, err = readConfirmedPassphrase(
					"VAULT_PASSPHRASE",
					"Passphrase for updated vault.key (min 8 chars): ",
					"Confirm Passphrase: ",
				)
				if err != nil {
					slog.Error("Failed reading passphrase for updated keyfile", "error", err)
					os.Exit(1)
				}
			}
			newKF, sealErr := crypto.SealKeyfile(newMK, newPass)
			if sealErr != nil {
				slog.Error("Failed sealing staged keyfile", "error", sealErr)
				os.Exit(1)
			}
			if origKF != nil && !origKF.CreatedAt.IsZero() {
				newKF.CreatedAt = origKF.CreatedAt
			}
			stagedPath = keyPath + ".new"
			if saveErr := crypto.SaveKeyfile(stagedPath, newKF); saveErr != nil {
				slog.Error("Failed staging rotated keyfile", "path", stagedPath, "error", saveErr)
				os.Exit(1)
			}
		}

		oldVaultKey := oldMK.DeriveVaultKey(cfg.PersonalPepper)
		newVaultKey := newMK.DeriveVaultKey(cfg.PersonalPepper)
		defer clear(oldVaultKey)
		defer clear(newVaultKey)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		provider, err := truesync.NewProvider(ctx, cfg)
		if err != nil {
			if stagedPath != "" {
				_ = os.Remove(stagedPath)
			}
			slog.Error("Failed initializing storage provider", "provider", cfg.StorageProvider, "error", err)
			os.Exit(1)
		}

		pool := engine.NewPool(cfg.MaxWorkers)
		pool.Start(ctx)
		defer pool.Close()

		syncer := truesync.NewSyncer(cfg, provider, oldVaultKey, pool)
		report, err := syncer.RotateVaultKey(ctx, newVaultKey)
		if err != nil {
			if stagedPath != "" {
				_ = os.Remove(stagedPath)
			}
			slog.Error("Key rotation failed (existing vault and keyfile preserved)", "error", err)
			os.Exit(1)
		}

		// Atomically swap staged keyfile into place now that remote manifest.zkv is verified.
		if stagedPath != "" {
			if renameErr := os.Rename(stagedPath, keyPath); renameErr != nil {
				slog.Error("Remote rotation succeeded, but renaming staged keyfile failed — preserve both the staged keyfile and Recovery Code below",
					"stagedPath", stagedPath,
					"targetPath", keyPath,
					"error", renameErr,
				)
			}
		}

		fmt.Println("\n=== Vault Master Key Rotation Complete ===")
		fmt.Printf("  Objects Rotated   : %d (%d bytes)\n", report.ObjectsRotated, report.BytesRotated)
		fmt.Printf("  Old Blobs Purged  : %d (failed: %d)\n", report.OldObjectsDeleted, report.OldObjectsFailed)
		if !report.EmptyVault {
			fmt.Printf("  Manifest Revision : %d\n", report.ManifestRevision)
		}
		if stagedPath != "" {
			fmt.Printf("  Updated Keyfile   : %s\n", keyPath)
		}
		fmt.Println("")
		fmt.Println("!!! SAVE THIS NEW OFFLINE RECOVERY CODE IMMEDIATELY !!!")
		fmt.Printf("\n  %s\n\n", newMK.ToRecoveryCode())
		fmt.Println("Your previous Recovery Code can no longer decrypt this vault.")
		fmt.Println("Run `vault link create` to re-pair any other devices.")
	},
}
