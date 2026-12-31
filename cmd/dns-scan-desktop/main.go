// Command dns-scan-desktop is the desktop application of DNS-SCAN.
package main

import (
	"context"
	"embed"
	"io/fs"
	"log/slog"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/alptekinsunnetci/dns-scan/internal/desktop"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var icon []byte

// shell connects the backend to the Wails window.
type shell struct{ ctx context.Context }

func (s *shell) Emit(event string, data any) {
	if s.ctx != nil {
		runtime.EventsEmit(s.ctx, event, data)
	}
}

func (s *shell) SaveFile(title, name, ext string) (string, error) {
	return runtime.SaveFileDialog(s.ctx, runtime.SaveDialogOptions{Title: title, DefaultFilename: name, CanCreateDirectories: true,
		Filters: []runtime.FileFilter{{DisplayName: ext, Pattern: "*." + ext}}})
}

func (s *shell) OpenFile(title string) (string, error) {
	return runtime.OpenFileDialog(s.ctx, runtime.OpenDialogOptions{Title: title})
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("the application could not start", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		return err
	}
	sh := &shell{}
	app, err := desktop.New(sh, "", log)
	if err != nil {
		return err
	}
	return wails.Run(&options.App{
		Title: "DNS-SCAN", Width: 1240, Height: 820, MinWidth: 860, MinHeight: 560,
		AssetServer:      &assetserver.Options{Assets: dist},
		BackgroundColour: options.NewRGB(15, 24, 32),
		OnStartup:        func(ctx context.Context) { sh.ctx = ctx; desktop.Start(app) },
		OnShutdown:       func(context.Context) { desktop.Stop(app) },
		Bind:             []any{app},
		Windows:          &windows.Options{Theme: windows.SystemDefault},
		Mac:              &mac.Options{About: &mac.AboutInfo{Title: "DNS-SCAN", Message: "Discover. Analyze. Understand.", Icon: icon}},
		Linux:            &linux.Options{Icon: icon, ProgramName: "dns-scan"},
	})
}
