package main

import (
	"flag"

	"github.com/alserok/lightrail/internal/app"
	"github.com/alserok/lightrail/internal/config"
)

func main() {
	configPath := flag.String("config", "/etc/lightrail/config.yaml", "path to the configuration file")
	flag.Parse()

	app.MustStart(config.MustLoad(*configPath))
}
