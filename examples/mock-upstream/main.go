// Command mock-upstream is a fake OpenAI-compatible API for trying llmseal
// without a provider account. See internal/mockupstream for its behaviour.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/naveenchand06/llmseal/internal/mockupstream"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9000", "address to listen on")
	delay := flag.Duration("delay", 20*time.Millisecond, "pause between stream chunks")
	flag.Parse()
	s := &http.Server{
		Addr:              *listen,
		Handler:           mockupstream.Handler(mockupstream.Options{Delay: *delay}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("mock upstream listening on http://%s/v1", *listen)
	log.Fatal(s.ListenAndServe())
}
