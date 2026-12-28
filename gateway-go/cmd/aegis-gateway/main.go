package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/config"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/proxy"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		log.Fatalf("[gateway-go] fatal configuration error: %v", err)
	}
	gw, err := proxy.New(cfg)
	if err != nil {
		log.Fatalf("[gateway-go] initialization error: %v", err)
	}
	pAddr, cAddr, err := gw.Start()
	if err != nil {
		log.Fatalf("[gateway-go] startup error: %v", err)
	}
	log.Printf(
		"[gateway-go] AegisOS v5.0 Go Edge Gateway listening on %s (h2c=%v, inline_protect=%v)",
		pAddr, cfg.EnableH2C, cfg.InlineProtect,
	)
	log.Printf("[gateway-go] Authenticated control plane + Prometheus /metrics on %s", cAddr)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Printf("[gateway-go] Graceful shutdown initiated...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = gw.Stop(ctx)
}
