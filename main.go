// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"embed"
	"fmt"
	"os"

	"github.com/lemonhub-io/micarill/internal/service"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

func run() error {
	svc, e := service.Open()
	if e != nil {
		return fmt.Errorf("configuration: %w", e)
	}
	defer svc.Close()
	if err := svc.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "MicaRill auto-start:", err)
	}
	app := NewApp(svc)
	cfg := svc.GetConfig()
	opts := &options.App{Title: "MicaRill", Width: 1080, Height: 740, MinWidth: 810, MinHeight: 560, AssetServer: &assetserver.Options{Assets: assets}, Bind: []interface{}{app}, OnShutdown: app.shutdown}
	if cfg.StartMinimized {
		opts.WindowStartState = options.Minimised
	}
	return wails.Run(opts)
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "MicaRill:", e)
		os.Exit(1)
	}
}
