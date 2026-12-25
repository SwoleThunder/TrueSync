//go:build desktop

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
)

func main() {
	// Prevent WebKitGTK 2.42+ DMABuf/EGL aborts on hybrid Intel/NVIDIA Linux GPUs when mounting <video>,
	// while still honoring an explicit user override in the environment.
	if _, exists := os.LookupEnv("WEBKIT_DISABLE_DMABUF_RENDERER"); !exists {
		_ = os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
	}

	rt, err := startDesktopRuntime()
	if err != nil {
		slog.Error("TrueSync Desktop startup failed", "error", err)
		os.Exit(1)
	}

	title := rt.cfg.AppTitle
	if strings.TrimSpace(title) == "" {
		title = "TrueSync"
	}

	width := envIntOr("DESKTOP_WINDOW_WIDTH", 1280)
	height := envIntOr("DESKTOP_WINDOW_HEIGHT", 820)

	err = wails.Run(&options.App{
		Title:            title,
		Width:            width,
		Height:           height,
		MinWidth:         900,
		MinHeight:        600,
		BackgroundColour: &options.RGBA{R: 14, G: 16, B: 20, A: 255},
		AssetServer: &assetserver.Options{
			Handler: desktopBootstrapHandler(title, rt.listenURL),
		},
		OnShutdown: func(ctx context.Context) {
			rt.shutdown(ctx)
		},
		Linux: &linux.Options{
			ProgramName:      "truesync",
			WebviewGpuPolicy: resolveDesktopGPUPolicy(),
		},
	})
	if err != nil {
		rt.shutdown(context.Background())
		slog.Error("TrueSync Desktop window exited with error", "error", err)
		os.Exit(1)
	}
}

// resolveDesktopGPUPolicy defaults to WebviewGpuPolicyNever so transitioning from <img> to <video>
// never triggers a mid-session EGL compositor switch crash on Linux WebKitGTK.
func resolveDesktopGPUPolicy() linux.WebviewGpuPolicy {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("DESKTOP_GPU_POLICY"))) {
	case "always":
		return linux.WebviewGpuPolicyAlways
	case "ondemand":
		return linux.WebviewGpuPolicyOnDemand
	default:
		return linux.WebviewGpuPolicyNever
	}
}

// desktopBootstrapHandler hands the Wails WebView directly over to the local loopback HTTP server
// so multipart uploads, Range 206 video streaming, and WebDAV run natively without URI-scheme limits.
func desktopBootstrapHandler(title, targetURL string) http.Handler {
	page := []byte(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>%s</title>
  <style>
    html, body {
      margin: 0;
      height: 100%%;
      background: #0e1014;
      color: #8b95a5;
      font-family: system-ui, -apple-system, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 13.5px;
    }
  </style>
</head>
<body>
  <div>Loading %s…</div>
  <script>window.location.replace(%q);</script>
</body>
</html>`, title, title, targetURL))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
}

func envIntOr(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
