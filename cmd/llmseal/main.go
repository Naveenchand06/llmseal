// Command llmseal is a self-hosted security gateway for LLM APIs.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/naveenchand06/llmseal/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv})
	stop()
	os.Exit(code)
}
