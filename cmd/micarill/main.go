// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/service"
)

const usage = "Usage: micarill [serve|diagnostics|resolve HOST|probe HOST [--head]|config|reset-config|pac|snippets|mitm-ca]"

func run(ctx context.Context, args []string) error {
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		fmt.Println(usage)
		return nil
	}
	emit := func(v any) error { enc := json.NewEncoder(os.Stdout); enc.SetIndent("", "  "); return enc.Encode(v) }
	if cmd == "reset-config" && len(args) == 0 {
		cfg := config.Default()
		if e := cfg.Save(); e != nil {
			return e
		}
		return emit(cfg)
	}
	s, e := service.Open()
	if e != nil {
		return e
	}
	defer s.Close()
	switch cmd {
	case "serve":
		if len(args) != 0 {
			break
		}
		if e := s.Start(); e != nil {
			return e
		}
		fmt.Fprintln(os.Stderr, "MicaRill listening at "+s.GetStatus().ListenAddr)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return s.Stop()
			case <-tick.C:
				st := s.GetStatus()
				if !st.Running {
					return fmt.Errorf("proxy stopped: %s", st.LastError)
				}
			}
		}
	case "config":
		if len(args) == 0 {
			return emit(s.GetConfig())
		}
	case "resolve":
		if len(args) == 1 {
			r := s.ResolveHost(ctx, args[0])
			if e := emit(r); e != nil {
				return e
			}
			if r.Error != "" {
				return errors.New(r.Error)
			}
			return nil
		}
	case "probe":
		if len(args) == 1 || len(args) == 2 && args[1] == "--head" {
			r := s.ProbeHost(ctx, args[0], len(args) == 2)
			if e := emit(r); e != nil {
				return e
			}
			if r.Error != "" {
				return errors.New(r.Error)
			}
			return nil
		}
	case "diagnostics":
		if len(args) == 0 {
			r := s.RunDiagnostics(ctx)
			if e := emit(r); e != nil {
				return e
			}
			if r.Status == "error" {
				return errors.New("diagnostics reported an error")
			}
			return ctx.Err()
		}
	case "pac":
		if len(args) == 0 {
			fmt.Print(s.GetIntegrationSnippets().PAC)
			return nil
		}
	case "snippets":
		if len(args) == 0 {
			return emit(s.GetIntegrationSnippets())
		}
	case "mitm-ca":
		if len(args) == 0 {
			info, e := s.GetMitmCA()
			if e != nil {
				return e
			}
			return emit(info)
		}
	}
	return errors.New(usage)
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := run(ctx, os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "micarill:", e)
		os.Exit(1)
	}
}
