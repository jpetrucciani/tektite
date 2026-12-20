package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
)

const frameSize = 32

func main() {
	t0 := time.Now()
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	nFrames := len(data) / frameSize
	workers := runtime.NumCPU()
	chunkFrames := (nFrames + workers - 1) / workers

	type res struct {
		qty      uint64
		checksum int64
	}
	ch := make(chan res, workers)
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		start := w * chunkFrames
		end := start + chunkFrames
		if end > nFrames {
			end = nFrames
		}
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			var symQ [64]uint64
			var symN [64]int64
			for i := s; i < e; i++ {
				off := i * frameSize
				if binary.LittleEndian.Uint16(data[off+2:off+4]) == 101 {
					sym := binary.LittleEndian.Uint32(data[off+16:off+20]) & 63
					qty := uint64(binary.LittleEndian.Uint32(data[off+20 : off+24]))
					px := int64(binary.LittleEndian.Uint64(data[off+24 : off+32]))
					symQ[sym] += qty
					symN[sym] += px * int64(qty)
				}
			}
			var q uint64
			var c int64
			for i := 0; i < 64; i++ {
				q += symQ[i]
				c += symN[i]
			}
			ch <- res{qty: q, checksum: c}
		}(start, end)
	}
	wg.Wait()
	close(ch)

	var totalQty uint64
	var checksum int64
	for r := range ch {
		totalQty += r.qty
		checksum += r.checksum
	}
	ms := float64(time.Since(t0).Nanoseconds()) / 1e6
	fmt.Printf("{\"frames_decoded\":%d,\"total_qty\":%d,\"checksum\":%d,\"elapsed_ms\":%.2f}\n", nFrames, totalQty, checksum, ms)
}
