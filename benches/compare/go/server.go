package main

import (
	"encoding/json"
	"flag"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

type Item struct {
	ID    int64   `json:"id"`
	Name  string  `json:"name"`
	Qty   int64   `json:"qty"`
	Price float64 `json:"price"`
}

type NewItem struct {
	Name  string  `json:"name"`
	Qty   int64   `json:"qty"`
	Price float64 `json:"price"`
}

type Stats struct {
	ItemCount  int64   `json:"item_count"`
	TotalQty   int64   `json:"total_qty"`
	TotalValue float64 `json:"total_value"`
}

type Store struct {
	mu     sync.RWMutex
	nextID int64
	items  []Item
}

func main() {
	bind := flag.String("bind", "127.0.0.1:8080", "bind address")
	flag.Parse()

	store := &Store{nextID: 1}
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ready":true,"db":"memory"}`))
	})

	mux.HandleFunc("/api/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		store.mu.RLock()
		var s Stats
		s.ItemCount = int64(len(store.items))
		for _, it := range store.items {
			s.TotalQty += it.Qty
			s.TotalValue += float64(it.Qty) * it.Price
		}
		store.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s)
	})

	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			store.mu.RLock()
			limit := len(store.items)
			if limit > 100 {
				limit = 100
			}
			out := make([]Item, limit)
			copy(out, store.items[:limit])
			store.mu.RUnlock()
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			var ni NewItem
			if err := json.NewDecoder(r.Body).Decode(&ni); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"bad json"}`))
				return
			}
			store.mu.Lock()
			item := Item{ID: store.nextID, Name: ni.Name, Qty: ni.Qty, Price: ni.Price}
			store.nextID++
			store.items = append(store.items, item)
			store.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(item)
		}
	})

	mux.HandleFunc("/api/v1/items/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/v1/items/"), 10, 64)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		store.mu.RLock()
		defer store.mu.RUnlock()
		for _, it := range store.items {
			if it.ID == id {
				_ = json.NewEncoder(w).Encode(it)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	})

	_ = http.ListenAndServe(*bind, mux)
}
