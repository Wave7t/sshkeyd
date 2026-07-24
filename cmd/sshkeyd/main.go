package main

import (
	"flag"
	"log"

	"sshkeyd/internal/config"
)

func main() {
	configPath := flag.String("config", "/etc/sshkeyd/config.toml", "config file path")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config %s: %v", *configPath, err)
	}
	log.Printf("sshkeyd starting, listen=%s", cfg.Listen)
	// Task 6 串联 mtls + api + store
	select {}
}
