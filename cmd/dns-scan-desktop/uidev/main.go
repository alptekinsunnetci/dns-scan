// Command uidev serves the desktop interface to a normal browser. It exists
// for developing and testing the interface without a WebView, and is not part
// of any release. It listens on the loopback interface only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/alptekinsunnetci/dns-scan/internal/desktop"
)

type browser struct {
	mu   sync.Mutex
	subs map[chan []byte]bool
	dir  string
}

func (b *browser) Emit(event string, data any) {
	msg, err := json.Marshal(map[string]any{"event": event, "data": data})
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.subs {
		select {
		case c <- msg:
		default: // a stalled browser tab must not block scans
		}
	}
}

func (b *browser) SaveFile(_, name, _ string) (string, error) { return filepath.Join(b.dir, name), nil }
func (b *browser) OpenFile(string) (string, error)            { return "", nil }

func main() {
	addr := flag.String("addr", "127.0.0.1:34180", "listen address")
	cfg := flag.String("config", "", "configuration file")
	dist := flag.String("dist", "cmd/dns-scan-desktop/frontend/dist", "built frontend")
	exports := flag.String("exports", os.TempDir(), "directory for exported reports")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if host, _, err := net.SplitHostPort(*addr); err != nil || !net.ParseIP(host).IsLoopback() {
		log.Error("the address must be a loopback address")
		os.Exit(2)
	}
	b := &browser{subs: map[chan []byte]bool{}, dir: *exports}
	app, err := desktop.New(b, *cfg, log)
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
	desktop.Start(app)
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServer(http.Dir(*dist)))
	mux.HandleFunc("GET /events", b.events)
	mux.HandleFunc("POST /rpc/{method}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-DNS-Scan") != "1" { // forces a CORS preflight for other origins
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		v, err := call(app, r.PathValue("method"), r)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			v = err.Error()
		}
		_ = json.NewEncoder(w).Encode(v)
	})
	srv := &http.Server{Addr: *addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != *addr { // DNS rebinding
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})}
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		<-c
		srv.Close()
	}()
	fmt.Println("http://" + *addr)
	_ = srv.ListenAndServe()
	desktop.Stop(app)
}

func (b *browser) events(w http.ResponseWriter, r *http.Request) {
	c := make(chan []byte, 1024)
	b.mu.Lock()
	b.subs[c] = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.subs, c); b.mu.Unlock() }()
	w.Header().Set("Content-Type", "text/event-stream")
	w.(http.Flusher).Flush()
	for {
		select {
		case m := <-c:
			fmt.Fprintf(w, "data: %s\n\n", m)
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// call invokes a bound method with JSON arguments, as Wails does.
func call(app any, name string, r *http.Request) (any, error) {
	m := reflect.ValueOf(app).MethodByName(name)
	if !m.IsValid() {
		return nil, fmt.Errorf("no method %s", name)
	}
	var raw []json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil || len(raw) != m.Type().NumIn() {
		return nil, fmt.Errorf("bad arguments for %s", name)
	}
	in := make([]reflect.Value, len(raw))
	for i := range raw {
		p := reflect.New(m.Type().In(i))
		if err := json.Unmarshal(raw[i], p.Interface()); err != nil {
			return nil, err
		}
		in[i] = p.Elem()
	}
	var result any
	for _, o := range m.Call(in) {
		if err, ok := o.Interface().(error); ok {
			return nil, err
		} else if o.Type() != reflect.TypeFor[error]() {
			result = o.Interface()
		}
	}
	return result, nil
}
