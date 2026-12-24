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
	"golang.org/x/term"
)

var (
	keyfileOutPath    string
	keyFromRecovery   bool
	keyForceOverwrite bool
)

func init() {
	keyCreateCmd.Flags().StringVar(&keyfileOutPath, "out", "", "Output keyfile path (defaults to VAULT_KEYFILE_PATH)")
	keyCreateCmd.Flags().BoolVar(&keyFromRecovery, "from-recovery", false, "Wrap existing VAULT_RECOVERY_CODE instead of generating a new master key")
	keyCreateCmd.Flags().BoolVar(&keyForceOverwrite, "force", false, "Overwrite an existing keyfile at the target path")

	keyVerifyCmd.Flags().StringVar(&keyfileOutPath, "file", "", "Keyfile path to verify (defaults to VAULT_KEYFILE_PATH)")
	rekeyCmd.Flags().StringVar(&keyfileOutPath, "file", "", "Keyfile path to rekey (defaults to VAULT_KEYFILE_PATH)")

	keyCmd.AddCommand(keyCreateCmd)
	keyCmd.AddCommand(keyVerifyCmd)
	rootCmd.AddCommand(keyCmd)
	rootCmd.AddCommand(rekeyCmd)
}

func resolveKeyfilePath(cfg *config.Config, override string) string {
	if override != "" {
		return override
	}
	return cfg.VaultKeyfilePath
}

func readSecretEnvOrPrompt(envKey, prompt string) (string, error) {
	if val := os.Getenv(envKey); val != "" {
		return val, nil
	}
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("failed reading secret: %w", err)
		}
		return string(raw), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("missing %s and failed reading stdin: %w", envKey, err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readConfirmedPassphrase reads a passphrase twice interactively to prevent typos (bypassed when envKey is set).
func readConfirmedPassphrase(envKey, prompt, confirmPrompt string) (string, error) {
	if val := os.Getenv(envKey); val != "" {
		return val, nil
	}
	first, err := readSecretEnvOrPrompt("", prompt)
	if err != nil {
		return "", err
	}
	if len(first) < 8 {
		return "", fmt.Errorf("passphrase must be at least 8 characters")
	}
	second, err := readSecretEnvOrPrompt("", confirmPrompt)
	if err != nil {
		return "", err
	}
	if first != second {
		return "", fmt.Errorf("passphrases do not match")
	}
	return first, nil
}

// loadMasterKeyFromConfig resolves MasterKey from VAULT_RECOVERY_CODE or VAULT_KEYFILE_PATH + VAULT_PASSPHRASE.
func loadMasterKeyFromConfig(cfg *config.Config) (crypto.MasterKey, error) {
	if recoveryCode := os.Getenv("VAULT_RECOVERY_CODE"); recoveryCode != "" {
		return crypto.ParseRecoveryCode(recoveryCode)
	}
	if crypto.KeyfileExists(cfg.VaultKeyfilePath) {
		pass := os.Getenv("VAULT_PASSPHRASE")
		if pass == "" {
			return nil, fmt.Errorf("keyfile %s found; set VAULT_PASSPHRASE (or VAULT_RECOVERY_CODE) to unlock", cfg.VaultKeyfilePath)
		}
		kf, err := crypto.LoadKeyfile(cfg.VaultKeyfilePath)
		if err != nil {
			return nil, err
		}
		return crypto.OpenKeyfile(kf, pass)
	}
	return nil, fmt.Errorf("neither VAULT_RECOVERY_CODE nor keyfile (%s) is available", cfg.VaultKeyfilePath)
}

var keyCmd = &cobra.Command{
	Use:   "key",
	Short: "Manage Argon2id passphrase-protected vault keyfiles",
}

var keyCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create an Argon2id passphrase-wrapped vault.key (new key or from existing recovery code)",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		outPath := resolveKeyfilePath(cfg, keyfileOutPath)

		if crypto.KeyfileExists(outPath) && !keyForceOverwrite {
			slog.Error("Keyfile already exists (pass --force to overwrite)", "path", outPath)
			os.Exit(1)
		}

		var masterKey crypto.MasterKey
		var err error
		if keyFromRecovery {
			code, err := readSecretEnvOrPrompt("VAULT_RECOVERY_CODE", "Existing Recovery Code: ")
			if err != nil {
				slog.Error("Failed reading recovery code", "error", err)
				os.Exit(1)
			}
			masterKey, err = crypto.ParseRecoveryCode(code)
			if err != nil {
				slog.Error("Invalid recovery code", "error", err)
				os.Exit(1)
			}
		} else {
			masterKey, err = crypto.GenerateMasterKey()
			if err != nil {
				slog.Error("Failed generating master key", "error", err)
				os.Exit(1)
			}
		}
		defer clear(masterKey)

		passphrase, err := readConfirmedPassphrase(
			"VAULT_PASSPHRASE",
			"New Keyfile Passphrase (min 8 chars): ",
			"Confirm Keyfile Passphrase: ",
		)
		if err != nil {
			slog.Error("Passphrase input failed", "error", err)
			os.Exit(1)
		}

		kf, err := crypto.SealKeyfile(masterKey, passphrase)
		if err != nil {
			slog.Error("Failed sealing keyfile", "error", err)
			os.Exit(1)
		}
		if err := crypto.SaveKeyfile(outPath, kf); err != nil {
			slog.Error("Failed saving keyfile", "path", outPath, "error", err)
			os.Exit(1)
		}

		fmt.Printf("Saved Argon2id keyfile: %s\n", outPath)
		if !keyFromRecovery {
			fmt.Println("")
			fmt.Println("!!! SAVE THIS OFFLINE RECOVERY CODE IN A SECURE LOCATION !!!")
			fmt.Printf("Recovery Code: %s\n", masterKey.ToRecoveryCode())
		}
	},
}

var keyVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify that a passphrase unlocks the vault keyfile",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		path := resolveKeyfilePath(cfg, keyfileOutPath)

		kf, err := crypto.LoadKeyfile(path)
		if err != nil {
			slog.Error("Failed loading keyfile", "path", path, "error", err)
			os.Exit(1)
		}
		pass, err := readSecretEnvOrPrompt("VAULT_PASSPHRASE", "Keyfile Passphrase: ")
		if err != nil {
			slog.Error("Failed reading passphrase", "error", err)
			os.Exit(1)
		}
		mk, err := crypto.OpenKeyfile(kf, pass)
		if err != nil {
			slog.Error("Keyfile verification failed", "error", err)
			os.Exit(1)
		}
		clear(mk)
		fmt.Printf("Keyfile OK (%s | kdf=%s mem=%dKiB time=%d)\n", path, kf.KDF, kf.MemoryKiB, kf.Time)
	},
}

var rekeyCmd = &cobra.Command{
	Use:   "rekey",
	Short: "Rotate the passphrase protecting vault.key without re-encrypting remote files",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		path := resolveKeyfilePath(cfg, keyfileOutPath)

		var origKF *crypto.Keyfile
		if existingKF, err := crypto.LoadKeyfile(path); err == nil {
			origKF = existingKF
		}

		var masterKey crypto.MasterKey
		if recoveryCode := os.Getenv("VAULT_RECOVERY_CODE"); recoveryCode != "" {
			mk, err := crypto.ParseRecoveryCode(recoveryCode)
			if err != nil {
				slog.Error("Invalid VAULT_RECOVERY_CODE", "error", err)
				os.Exit(1)
			}
			masterKey = mk
		} else {
			if origKF == nil {
				slog.Error("Keyfile not found and VAULT_RECOVERY_CODE not set", "path", path)
				os.Exit(1)
			}
			oldPass, err := readSecretEnvOrPrompt("VAULT_PASSPHRASE", "Current Keyfile Passphrase: ")
			if err != nil {
				slog.Error("Failed reading current passphrase", "error", err)
				os.Exit(1)
			}
			mk, err := crypto.OpenKeyfile(origKF, oldPass)
			if err != nil {
				slog.Error("Current passphrase failed", "error", err)
				os.Exit(1)
			}
			masterKey = mk
		}
		defer clear(masterKey)

		newPass, err := readConfirmedPassphrase(
			"VAULT_NEW_PASSPHRASE",
			"New Keyfile Passphrase (min 8 chars): ",
			"Confirm New Passphrase: ",
		)
		if err != nil {
			slog.Error("New passphrase input failed", "error", err)
			os.Exit(1)
		}

		newKF, err := crypto.SealKeyfile(masterKey, newPass)
		if err != nil {
			slog.Error("Failed sealing rotated keyfile", "error", err)
			os.Exit(1)
		}
		if origKF != nil && !origKF.CreatedAt.IsZero() {
			newKF.CreatedAt = origKF.CreatedAt
		}
		if err := crypto.SaveKeyfile(path, newKF); err != nil {
			slog.Error("Failed saving rotated keyfile", "path", path, "error", err)
			os.Exit(1)
		}

		fmt.Printf("Rekey complete: rotated passphrase for %s (offline recovery code unchanged).\n", path)
	},
}
