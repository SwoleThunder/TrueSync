package cli

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/spf13/cobra"
	"github.com/zkvault/vault/internal/config"
	"github.com/zkvault/vault/internal/crypto"
	"github.com/zkvault/vault/internal/engine"
	truesync "github.com/zkvault/vault/internal/sync"
)

var (
	linkEndpoint   string
	linkUseSSL     string
	linkPIN        string
	linkTTLMinutes int
	linkNoQR       bool

	joinKeyfilePath string
	joinDeviceName  string
	joinDeviceMode  string
	joinWriteEnv    bool
	joinEnvFile     string
	joinForce       bool

	deviceName string
	deviceMode string
)

func init() {
	linkCreateCmd.Flags().StringVar(&linkEndpoint, "endpoint", "", "Override S3_ENDPOINT in the pairing link (e.g. LAN IP, Tailscale IP, or public domain)")
	linkCreateCmd.Flags().StringVar(&linkUseSSL, "use-ssl", "", "Override S3_USE_SSL in the pairing link (true | false)")
	linkCreateCmd.Flags().StringVar(&linkPIN, "pin", "", "Custom pairing PIN (min 6 chars; defaults to a random 6-digit PIN)")
	linkCreateCmd.Flags().IntVar(&linkTTLMinutes, "ttl", 15, "Pairing link lifetime in minutes (0 = never expires)")
	linkCreateCmd.Flags().BoolVar(&linkNoQR, "no-qr", false, "Suppress terminal QR code output")

	linkJoinCmd.Flags().StringVar(&joinKeyfilePath, "keyfile", "", "Output path for the new local vault.key (defaults to VAULT_KEYFILE_PATH)")
	linkJoinCmd.Flags().StringVar(&joinDeviceName, "name", "", "Display name for this device in manifest.zkv (defaults to hostname)")
	linkJoinCmd.Flags().StringVar(&joinDeviceMode, "mode", "cli", "Device role label (cli | desktop | server | mobile)")
	linkJoinCmd.Flags().BoolVar(&joinWriteEnv, "write-env", false, "Write/update paired storage settings directly into --env-file")
	linkJoinCmd.Flags().StringVar(&joinEnvFile, "env-file", ".env", "Target .env file path when --write-env is set")
	linkJoinCmd.Flags().BoolVar(&joinForce, "force", false, "Overwrite an existing local vault.key if present")

	devicesRegisterCmd.Flags().StringVar(&deviceName, "name", "", "Display name for this device (defaults to hostname)")
	devicesRegisterCmd.Flags().StringVar(&deviceMode, "mode", "cli", "Device role label (cli | desktop | server | mobile)")

	linkCmd.AddCommand(linkCreateCmd)
	linkCmd.AddCommand(linkJoinCmd)
	devicesCmd.AddCommand(devicesRegisterCmd)
	devicesCmd.AddCommand(devicesRemoveCmd)

	rootCmd.AddCommand(linkCmd)
	rootCmd.AddCommand(devicesCmd)
}

// loadMasterKeyInteractive resolves MasterKey via VAULT_RECOVERY_CODE or prompts to unlock vault.key.
func loadMasterKeyInteractive(cfg *config.Config) (crypto.MasterKey, error) {
	if code := os.Getenv("VAULT_RECOVERY_CODE"); code != "" {
		return crypto.ParseRecoveryCode(strings.TrimSpace(code))
	}
	if crypto.KeyfileExists(cfg.VaultKeyfilePath) {
		kf, err := crypto.LoadKeyfile(cfg.VaultKeyfilePath)
		if err != nil {
			return nil, err
		}
		pass, err := readSecretEnvOrPrompt("VAULT_PASSPHRASE", "Keyfile Passphrase: ")
		if err != nil {
			return nil, err
		}
		return crypto.OpenKeyfile(kf, pass)
	}
	return nil, fmt.Errorf("neither VAULT_RECOVERY_CODE nor keyfile (%s) is available", cfg.VaultKeyfilePath)
}

var linkCmd = &cobra.Command{
	Use:   "link",
	Short: "Pair another desktop, phone, or headless server with this vault offline",
}

var linkCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Generate a PIN-encrypted pairing link and QR code for a new device",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		mk, err := loadMasterKeyInteractive(cfg)
		if err != nil {
			slog.Error("Failed unlocking vault master key", "error", err)
			os.Exit(1)
		}
		defer clear(mk)

		pin := strings.TrimSpace(linkPIN)
		if pin == "" {
			pin, err = crypto.GeneratePairingPIN()
			if err != nil {
				slog.Error("Failed generating pairing PIN", "error", err)
				os.Exit(1)
			}
		}

		endpoint := cfg.S3Endpoint
		if strings.TrimSpace(linkEndpoint) != "" {
			endpoint = strings.TrimSpace(linkEndpoint)
		}
		useSSL := cfg.S3UseSSL
		if strings.TrimSpace(linkUseSSL) != "" {
			parsed, parseErr := strconv.ParseBool(strings.TrimSpace(linkUseSSL))
			if parseErr != nil {
				slog.Error("Invalid --use-ssl value (expected true or false)", "value", linkUseSSL)
				os.Exit(1)
			}
			useSSL = parsed
		}

		payload := crypto.PairingPayload{
			PersonalPepper:     cfg.PersonalPepper,
			StorageProvider:    cfg.StorageProvider,
			S3Endpoint:         endpoint,
			S3Bucket:           cfg.S3Bucket,
			S3Region:           cfg.S3Region,
			S3AccessKey:        cfg.S3AccessKey,
			S3SecretKey:        cfg.S3SecretKey,
			S3UseSSL:           useSSL,
			VaultManifestKey:   cfg.VaultManifestKey,
			DefaultCipherSuite: cfg.DefaultCipherSuite,
		}

		var ttl time.Duration
		if linkTTLMinutes > 0 {
			ttl = time.Duration(linkTTLMinutes) * time.Minute
		}

		uri, err := crypto.SealPairingBundle(payload, mk, pin, ttl)
		if err != nil {
			slog.Error("Failed creating pairing bundle", "error", err)
			os.Exit(1)
		}

		fmt.Printf("\n=== %s Device Pairing Bundle ===\n", cfg.AppTitle)
		fmt.Printf("One-Time PIN : %s\n", pin)
		if ttl > 0 {
			fmt.Printf("Expires At   : %s (%dm)\n", time.Now().UTC().Add(ttl).Format(time.RFC3339), linkTTLMinutes)
		} else {
			fmt.Println("Expires At   : never")
		}
		if payload.StorageProvider == "s3" {
			fmt.Printf("Storage      : s3 (%s / %s | ssl=%v)\n", payload.S3Endpoint, payload.S3Bucket, payload.S3UseSSL)
			if strings.HasPrefix(payload.S3Endpoint, "s3:") || strings.HasPrefix(payload.S3Endpoint, "localhost:") || strings.HasPrefix(payload.S3Endpoint, "127.0.0.1:") {
				fmt.Println("Note         : Endpoint is container/localhost-scoped. Pass --endpoint <LAN-or-Tailscale-IP:9000> when pairing another device.")
			}
		} else {
			fmt.Printf("Storage      : %s\n", payload.StorageProvider)
		}

		if !linkNoQR {
			fmt.Println("")
			if qrStr, qrErr := renderTerminalQR(uri); qrErr == nil {
				fmt.Print(qrStr)
			} else {
				slog.Warn("Skipping terminal QR render", "error", qrErr)
			}
		}

		fmt.Println("\nPairing Link (paste into `vault link join` on the new device):")
		fmt.Println(uri)
		fmt.Println("")
	},
}

var linkJoinCmd = &cobra.Command{
	Use:   "join [pairing-uri]",
	Short: "Join an existing vault from a PIN-encrypted pairing link and create local vault.key",
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		keyPath := resolveKeyfilePath(cfg, joinKeyfilePath)
		if crypto.KeyfileExists(keyPath) && !joinForce {
			slog.Error("Local keyfile already exists (pass --force to overwrite)", "path", keyPath)
			os.Exit(1)
		}

		var uri string
		if len(args) > 0 {
			uri = strings.TrimSpace(args[0])
		} else {
			fmt.Fprint(os.Stderr, "Paste Pairing Link (truesync://link/v1/...): ")
			reader := bufio.NewReader(os.Stdin)
			line, err := reader.ReadString('\n')
			if err != nil && line == "" {
				slog.Error("Failed reading pairing link", "error", err)
				os.Exit(1)
			}
			uri = strings.TrimSpace(line)
		}

		pin, err := readSecretEnvOrPrompt("VAULT_PAIR_PIN", "Enter Pairing PIN: ")
		if err != nil {
			slog.Error("Failed reading pairing PIN", "error", err)
			os.Exit(1)
		}

		payload, mk, err := crypto.OpenPairingBundle(uri, pin)
		if err != nil {
			slog.Error("Failed opening pairing bundle", "error", err)
			os.Exit(1)
		}
		defer clear(mk)

		// Build effective runtime config from the paired storage credentials to verify connectivity.
		pairedCfg := *cfg
		if payload.StorageProvider != "" {
			pairedCfg.StorageProvider = payload.StorageProvider
		}
		if payload.S3Endpoint != "" {
			pairedCfg.S3Endpoint = payload.S3Endpoint
		}
		if payload.S3Bucket != "" {
			pairedCfg.S3Bucket = payload.S3Bucket
		}
		if payload.S3Region != "" {
			pairedCfg.S3Region = payload.S3Region
		}
		if payload.S3AccessKey != "" {
			pairedCfg.S3AccessKey = payload.S3AccessKey
		}
		if payload.S3SecretKey != "" {
			pairedCfg.S3SecretKey = payload.S3SecretKey
		}
		pairedCfg.S3UseSSL = payload.S3UseSSL
		pairedCfg.PersonalPepper = payload.PersonalPepper
		if payload.VaultManifestKey != "" {
			pairedCfg.VaultManifestKey = payload.VaultManifestKey
		}
		if payload.DefaultCipherSuite != 0 {
			pairedCfg.DefaultCipherSuite = payload.DefaultCipherSuite
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		provider, err := truesync.NewProvider(ctx, &pairedCfg)
		if err != nil {
			slog.Error("Connected config failed storage initialization", "provider", pairedCfg.StorageProvider, "error", err)
			os.Exit(1)
		}

		vaultKey := mk.DeriveVaultKey(pairedCfg.PersonalPepper)
		defer clear(vaultKey)

		pool := engine.NewPool(pairedCfg.MaxWorkers)
		pool.Start(ctx)
		defer pool.Close()

		syncer := truesync.NewSyncer(&pairedCfg, provider, vaultKey, pool)
		if _, err := syncer.ManifestSnapshot(ctx); err != nil {
			slog.Error("Failed verifying vault manifest with paired key", "error", err)
			os.Exit(1)
		}

		// Protect the paired MasterKey with this device's own local Argon2id passphrase.
		passphrase, err := readConfirmedPassphrase(
			"VAULT_PASSPHRASE",
			"Create Local Device Passphrase (min 8 chars): ",
			"Confirm Local Device Passphrase: ",
		)
		if err != nil {
			slog.Error("Local passphrase setup failed", "error", err)
			os.Exit(1)
		}

		kf, err := crypto.SealKeyfile(mk, passphrase)
		if err != nil {
			slog.Error("Failed sealing local keyfile", "error", err)
			os.Exit(1)
		}
		if err := crypto.SaveKeyfile(keyPath, kf); err != nil {
			slog.Error("Failed saving local keyfile", "path", keyPath, "error", err)
			os.Exit(1)
		}

		// Register this newly paired node inside the encrypted manifest so all devices see it.
		dev, err := syncer.CurrentDeviceEntry(joinDeviceName, joinDeviceMode)
		if err == nil {
			if registered, regErr := syncer.RegisterDevice(ctx, dev); regErr != nil {
				slog.Warn("Joined vault, but device registry update failed", "error", regErr)
			} else {
				dev = registered
			}
		}

		envUpdates := map[string]string{
			"STORAGE_PROVIDER":     pairedCfg.StorageProvider,
			"VAULT_MANIFEST_KEY":   pairedCfg.VaultManifestKey,
			"DEFAULT_CIPHER_SUITE": strconv.Itoa(int(pairedCfg.DefaultCipherSuite)),
		}
		if pairedCfg.PersonalPepper != "" {
			envUpdates["APP_PERSONAL_PEPPER"] = pairedCfg.PersonalPepper
		}
		if pairedCfg.StorageProvider == "s3" {
			envUpdates["S3_ENDPOINT"] = pairedCfg.S3Endpoint
			envUpdates["S3_BUCKET"] = pairedCfg.S3Bucket
			envUpdates["S3_REGION"] = pairedCfg.S3Region
			envUpdates["S3_ACCESS_KEY"] = pairedCfg.S3AccessKey
			envUpdates["S3_SECRET_KEY"] = pairedCfg.S3SecretKey
			envUpdates["S3_USE_SSL"] = strconv.FormatBool(pairedCfg.S3UseSSL)
		}

		fmt.Printf("\nDevice paired successfully!\n")
		fmt.Printf("  Device ID : %s (%s)\n", dev.ID, dev.Name)
		fmt.Printf("  Keyfile   : %s\n", keyPath)

		if joinWriteEnv {
			if err := upsertEnvFile(joinEnvFile, envUpdates); err != nil {
				slog.Error("Failed writing paired settings to env file", "file", joinEnvFile, "error", err)
				os.Exit(1)
			}
			fmt.Printf("  Env File  : updated %s (0600)\n", joinEnvFile)
		} else {
			fmt.Println("\nAdd these storage settings to your .env (or re-run with --write-env):")
			for _, k := range []string{
				"STORAGE_PROVIDER", "S3_ENDPOINT", "S3_BUCKET", "S3_REGION",
				"S3_ACCESS_KEY", "S3_SECRET_KEY", "S3_USE_SSL",
				"VAULT_MANIFEST_KEY", "DEFAULT_CIPHER_SUITE", "APP_PERSONAL_PEPPER",
			} {
				if v, ok := envUpdates[k]; ok {
					fmt.Printf("  %s=%s\n", k, v)
				}
			}
		}
		fmt.Println("\nStart auto-syncing with: vault watch   (or: vault serve)")
	},
}

var devicesCmd = &cobra.Command{
	Use:   "devices",
	Short: "List or manage devices paired with this encrypted vault",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		mk, err := loadMasterKeyInteractive(cfg)
		if err != nil {
			slog.Error("Key loading failed", "error", err)
			os.Exit(1)
		}
		vaultKey := mk.DeriveVaultKey(cfg.PersonalPepper)
		clear(mk)
		defer clear(vaultKey)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		provider, err := truesync.NewProvider(ctx, cfg)
		if err != nil {
			slog.Error("Failed to initialize storage provider", "error", err)
			os.Exit(1)
		}
		pool := engine.NewPool(cfg.MaxWorkers)
		pool.Start(ctx)
		defer pool.Close()

		syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
		devices, err := syncer.ListDevices(ctx)
		if err != nil {
			slog.Error("Failed listing devices", "error", err)
			os.Exit(1)
		}
		if len(devices) == 0 {
			fmt.Println("No devices registered yet. Run `vault devices register` or `vault link join`.")
			return
		}
		fmt.Printf("%-22s  %-18s  %-14s  %-8s  %s\n", "DEVICE ID", "NAME", "PLATFORM", "MODE", "LAST SEEN (UTC)")
		for _, d := range devices {
			fmt.Printf("%-22s  %-18s  %-14s  %-8s  %s\n",
				d.ID, d.Name, d.Platform+"/"+d.Arch, d.Mode, d.LastSeen.UTC().Format(time.RFC3339))
		}
	},
}

var devicesRegisterCmd = &cobra.Command{
	Use:   "register",
	Short: "Register or update this device in the encrypted vault manifest",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		mk, err := loadMasterKeyInteractive(cfg)
		if err != nil {
			slog.Error("Key loading failed", "error", err)
			os.Exit(1)
		}
		vaultKey := mk.DeriveVaultKey(cfg.PersonalPepper)
		clear(mk)
		defer clear(vaultKey)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		provider, err := truesync.NewProvider(ctx, cfg)
		if err != nil {
			slog.Error("Failed to initialize storage provider", "error", err)
			os.Exit(1)
		}
		pool := engine.NewPool(cfg.MaxWorkers)
		pool.Start(ctx)
		defer pool.Close()

		syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
		dev, err := syncer.CurrentDeviceEntry(deviceName, deviceMode)
		if err != nil {
			slog.Error("Failed creating device identity", "error", err)
			os.Exit(1)
		}
		saved, err := syncer.RegisterDevice(ctx, dev)
		if err != nil {
			slog.Error("Failed registering device", "error", err)
			os.Exit(1)
		}
		fmt.Printf("Registered device %s (%s | %s/%s | %s)\n", saved.ID, saved.Name, saved.Platform, saved.Arch, saved.Mode)
	},
}

var devicesRemoveCmd = &cobra.Command{
	Use:   "remove [device-id]",
	Short: "Remove a device entry from the encrypted vault manifest",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		cfg := config.LoadConfig()
		mk, err := loadMasterKeyInteractive(cfg)
		if err != nil {
			slog.Error("Key loading failed", "error", err)
			os.Exit(1)
		}
		vaultKey := mk.DeriveVaultKey(cfg.PersonalPepper)
		clear(mk)
		defer clear(vaultKey)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		provider, err := truesync.NewProvider(ctx, cfg)
		if err != nil {
			slog.Error("Failed to initialize storage provider", "error", err)
			os.Exit(1)
		}
		pool := engine.NewPool(cfg.MaxWorkers)
		pool.Start(ctx)
		defer pool.Close()

		syncer := truesync.NewSyncer(cfg, provider, vaultKey, pool)
		removed, err := syncer.RemoveDevice(ctx, args[0])
		if err != nil {
			slog.Error("Failed removing device", "error", err)
			os.Exit(1)
		}
		if !removed {
			fmt.Printf("Device %s not found.\n", args[0])
			return
		}
		fmt.Printf("Removed device %s from vault manifest.\n", args[0])
	},
}

// renderTerminalQR draws a compact scannable QR code using Unicode half-block characters.
func renderTerminalQR(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Low)
	if err != nil {
		return "", err
	}
	qr.DisableBorder = false
	bm := qr.Bitmap()
	var sb strings.Builder
	for y := 0; y < len(bm); y += 2 {
		for x := 0; x < len(bm[y]); x++ {
			top := bm[y][x]
			bottom := false
			if y+1 < len(bm) {
				bottom = bm[y+1][x]
			}
			// Invert for typical dark terminals so dark QR modules render cleanly on a light quiet zone.
			switch {
			case !top && !bottom:
				sb.WriteString("█")
			case !top && bottom:
				sb.WriteString("▀")
			case top && !bottom:
				sb.WriteString("▄")
			default:
				sb.WriteString(" ")
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

// upsertEnvFile updates or appends KEY=VALUE entries in path while preserving existing comments and settings.
func upsertEnvFile(path string, updates map[string]string) error {
	var lines []string
	if raw, err := os.ReadFile(path); err == nil {
		lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	}

	seen := make(map[string]bool, len(updates))
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if eq := strings.IndexByte(trimmed, '='); eq > 0 {
			k := strings.TrimSpace(trimmed[:eq])
			if newVal, ok := updates[k]; ok {
				lines[i] = k + "=" + newVal
				seen[k] = true
			}
		}
	}

	order := []string{
		"STORAGE_PROVIDER", "S3_ENDPOINT", "S3_BUCKET", "S3_REGION",
		"S3_ACCESS_KEY", "S3_SECRET_KEY", "S3_USE_SSL",
		"VAULT_MANIFEST_KEY", "DEFAULT_CIPHER_SUITE", "APP_PERSONAL_PEPPER",
	}
	for _, k := range order {
		if v, ok := updates[k]; ok && !seen[k] {
			lines = append(lines, k+"="+v)
		}
	}

	out := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return os.WriteFile(path, []byte(out), 0600)
}
