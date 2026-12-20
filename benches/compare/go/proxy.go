package main

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync/atomic"
	"time"
)

func main() {
	bind := os.Args[1]
	targetURL, err := url.Parse("http://" + os.Args[2])
	if err != nil {
		panic(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 256,
	}

	var winSec atomic.Int64
	var count atomic.Int64
	const maxRps = 1_000_000

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy/healthz" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"proxy":"ok"}`))
			return
		}
		now := time.Now().Unix()
		prev := winSec.Load()
		if now != prev && winSec.CompareAndSwap(prev, now) {
			count.Store(1)
		} else if count.Add(1) > maxRps {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	_ = http.ListenAndServe(bind, handler)
}
