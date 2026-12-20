package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

type Hit struct {
	Path  string
	Count int
}

func countOverlapping(haystack, needle []byte) int {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return 0
	}
	hits := 0
	pos := 0
	for {
		idx := bytes.Index(haystack[pos:], needle)
		if idx < 0 {
			break
		}
		hits++
		pos += idx + 1
	}
	return hits
}

func main() {
	needle := []byte(os.Args[1])
	root := os.Args[2]

	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})

	var mu sync.Mutex
	var wg sync.WaitGroup
	var hits []Hit
	for _, f := range files {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			data, err := os.ReadFile(path)
			if err != nil {
				return
			}
			n := countOverlapping(data, needle)
			if n > 0 {
				mu.Lock()
				hits = append(hits, Hit{Path: path, Count: n})
				mu.Unlock()
			}
		}(f)
	}
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })
	for _, h := range hits {
		fmt.Printf("%s: %d\n", h.Path, h.Count)
	}
}
