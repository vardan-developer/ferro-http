package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"runtime"
	"time"

	"github.com/gorilla/websocket"
)

type JsonIn struct {
	User  string   `json:"user"`
	ID    uint64   `json:"id"`
	Score uint64   `json:"score"`
	Tags  []string `json:"tags"`
}

type JsonOut struct {
	OK       bool   `json:"ok"`
	User     string `json:"user"`
	NextID   uint64 `json:"next_id"`
	TagCount uint64 `json:"tag_count"`
	Doubled  uint64 `json:"doubled"`
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func main() {
	port := flag.Int("port", 8080, "port")
	workers := flag.Int("workers", 6, "GOMAXPROCS")
	cert := flag.String("cert", "", "TLS cert")
	key := flag.String("key", "", "TLS key")
	staticDir := flag.String("static-dir", "/tmp/bench-data", "static dir")
	upstream := flag.String("upstream", "", "proxy upstream")
	flag.Parse()

	runtime.GOMAXPROCS(*workers)

	chunk8k := bytes.Repeat([]byte{'A'}, 8192)
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		var in JsonIn
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		out := JsonOut{
			OK:       true,
			User:     in.User,
			NextID:   in.ID + 1,
			TagCount: uint64(len(in.Tags)),
			Doubled:  in.Score * 2,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&out)
	})

	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		http.ServeFile(w, r, filepath.Join(*staticDir, name))
	})

	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 16; i++ {
			_, _ = w.Write(chunk8k)
			if flusher != nil {
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 50; i++ {
			_, _ = fmt.Fprintf(w, "data: event-%02d\n\n", i)
			if flusher != nil {
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32*1024)
		var total, h uint64
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				total += uint64(n)
				for _, b := range buf[:n] {
					h = h*31 + uint64(b)
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, "read err", http.StatusBadRequest)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"bytes":%d,"checksum":%d}`, total, h)
	})

	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				break
			}
			if err := c.WriteMessage(mt, msg); err != nil {
				break
			}
		}
	})

	if *upstream != "" {
		u, err := url.Parse(*upstream)
		if err != nil {
			log.Fatal(err)
		}
		rp := httputil.NewSingleHostReverseProxy(u)
		rp.Transport = &http.Transport{
			MaxIdleConns:        1024,
			MaxIdleConnsPerHost: 1024,
			IdleConnTimeout:     90 * time.Second,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		}
		mux.Handle("/proxy/", http.StripPrefix("/proxy", rp))
	}

	srv := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", *port),
		Handler: mux,
	}

	if *cert != "" && *key != "" {
		srv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
		}
		log.Fatal(srv.ListenAndServeTLS(*cert, *key))
	} else {
		log.Fatal(srv.ListenAndServe())
	}
}
