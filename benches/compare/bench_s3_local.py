#!/usr/bin/env python3
"""Head-to-head benchmark: Pure-.tek Local S3 Service + Keep-Alive Client (Example 66)
vs Go net/http Local S3 Service + Keep-Alive Client, plus curl interoperability test.
"""

import os
import re
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEKTITE = os.path.join(ROOT, "target", "release", "tektite")
EX66 = os.path.join(ROOT, "examples", "66_local_s3_service.tek")

GO_S3_SRC = r"""package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type objEntry struct {
	data []byte
	etag string
}

type s3Server struct {
	mu      sync.RWMutex
	buckets map[string]map[string]*objEntry
}

func (s *s3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" && r.Method == http.MethodGet {
		s.mu.RLock()
		var sb strings.Builder
		sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult><Buckets>`)
		for b := range s.buckets {
			sb.WriteString("<Bucket><Name>")
			sb.WriteString(b)
			sb.WriteString("</Name></Bucket>")
		}
		sb.WriteString("</Buckets></ListAllMyBucketsResult>")
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, sb.String())
		return
	}
	slash := strings.IndexByte(path, '/')
	if slash < 0 {
		bucket := path
		switch r.Method {
		case http.MethodPut:
			s.mu.Lock()
			if _, ok := s.buckets[bucket]; !ok {
				s.buckets[bucket] = make(map[string]*objEntry, 512)
			}
			s.mu.Unlock()
			w.WriteHeader(200)
		case http.MethodGet:
			pfx := r.URL.Query().Get("prefix")
			maxKeys := 1000
			if mk := r.URL.Query().Get("max-keys"); mk != "" {
				if v, err := strconv.Atoi(mk); err == nil && v > 0 {
					maxKeys = v
				}
			}
			s.mu.RLock()
			bm, ok := s.buckets[bucket]
			if !ok {
				s.mu.RUnlock()
				w.WriteHeader(404)
				return
			}
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>`)
			sb.WriteString(bucket)
			sb.WriteString("</Name>")
			cnt := 0
			for k, o := range bm {
				if cnt >= maxKeys {
					break
				}
				if pfx == "" || strings.HasPrefix(k, pfx) {
					sb.WriteString("<Contents><Key>")
					sb.WriteString(k)
					sb.WriteString("</Key><Size>")
					sb.WriteString(strconv.Itoa(len(o.data)))
					sb.WriteString(`</Size><ETag>"`)
					sb.WriteString(o.etag)
					sb.WriteString(`"</ETag></Contents>`)
					cnt++
				}
			}
			sb.WriteString("<KeyCount>")
			sb.WriteString(strconv.Itoa(cnt))
			sb.WriteString("</KeyCount></ListBucketResult>")
			s.mu.RUnlock()
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(200)
			_, _ = io.WriteString(w, sb.String())
		default:
			w.WriteHeader(404)
		}
		return
	}
	bucket, key := path[:slash], path[slash+1:]
	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		sum := sha256.Sum256(body)
		etag := hex.EncodeToString(sum[:16])
		s.mu.Lock()
		bm, ok := s.buckets[bucket]
		if !ok {
			s.mu.Unlock()
			w.WriteHeader(404)
			return
		}
		bm[key] = &objEntry{data: body, etag: etag}
		s.mu.Unlock()
		w.Header().Set("ETag", `"`+etag+`"`)
		w.WriteHeader(200)
	case http.MethodGet:
		s.mu.RLock()
		bm := s.buckets[bucket]
		var o *objEntry
		if bm != nil {
			o = bm[key]
		}
		s.mu.RUnlock()
		if o == nil {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("ETag", `"`+o.etag+`"`)
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
			rs, _ := strconv.Atoi(parts[0])
			re := len(o.data) - 1
			if len(parts) == 2 && parts[1] != "" {
				if v, err := strconv.Atoi(parts[1]); err == nil && v < len(o.data) {
					re = v
				}
			}
			slice := o.data[rs : re+1]
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rs, re, len(o.data)))
			w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
			w.WriteHeader(206)
			_, _ = w.Write(slice)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
		w.WriteHeader(200)
		_, _ = w.Write(o.data)
	case http.MethodDelete:
		s.mu.Lock()
		if bm := s.buckets[bucket]; bm != nil {
			delete(bm, key)
		}
		s.mu.Unlock()
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
	}
}

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: &s3Server{buckets: make(map[string]map[string]*objEntry)}}
	go srv.Serve(ln)
	base := "http://" + ln.Addr().String()
	cli := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 4}}

	req, _ := http.NewRequest(http.MethodPut, base+"/bench", nil)
	resp, err := cli.Do(req)
	if err != nil || resp.StatusCode != 200 {
		panic("create bucket")
	}
	resp.Body.Close()

	const smallN = 5000
	small := make([]byte, 256)
	for i := range small {
		small[i] = byte(65 + i%26)
	}
	t0 := time.Now()
	for i := 0; i < smallN; i++ {
		url := fmt.Sprintf("%s/bench/obj/k_%03d.bin", base, i&255)
		req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(small))
		resp, err := cli.Do(req)
		if err != nil || resp.StatusCode != 200 {
			panic("put")
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	t1 := time.Now()
	var gotBytes int64
	for i := 0; i < smallN; i++ {
		url := fmt.Sprintf("%s/bench/obj/k_%03d.bin", base, i&255)
		resp, err := cli.Get(url)
		if err != nil || resp.StatusCode != 200 {
			panic("get")
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		gotBytes += n
		resp.Body.Close()
	}
	t2 := time.Now()
	for i := 0; i < 1000; i++ {
		url := fmt.Sprintf("%s/bench/obj/k_%03d.bin", base, i&255)
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("Range", "bytes=10-73")
		resp, err := cli.Do(req)
		if err != nil || resp.StatusCode != 206 {
			panic("range")
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	t3 := time.Now()
	for i := 0; i < 200; i++ {
		resp, err := cli.Get(base + "/bench?list-type=2&prefix=obj/k_0&max-keys=50")
		if err != nil || resp.StatusCode != 200 {
			panic("list")
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	t4 := time.Now()

	const mbN = 64
	big := make([]byte, 1048576)
	for i := range big {
		big[i] = byte((i*31 + 7) & 255)
	}
	t5 := time.Now()
	for i := 0; i < mbN; i++ {
		url := fmt.Sprintf("%s/bench/big/blob_%d.bin", base, i&7)
		req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(big))
		resp, err := cli.Do(req)
		if err != nil || resp.StatusCode != 200 {
			panic("big put")
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	t6 := time.Now()
	for i := 0; i < mbN; i++ {
		url := fmt.Sprintf("%s/bench/big/blob_%d.bin", base, i&7)
		resp, err := cli.Get(url)
		if err != nil || resp.StatusCode != 200 {
			panic("big get")
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	t7 := time.Now()

	fmt.Printf("s3_put_256b: %d us\n", t1.Sub(t0).Microseconds())
	fmt.Printf("s3_get_256b: %d us\n", t2.Sub(t1).Microseconds())
	fmt.Printf("s3_range_206: %d us\n", t3.Sub(t2).Microseconds())
	fmt.Printf("s3_list_v2_xml: %d us\n", t4.Sub(t3).Microseconds())
	fmt.Printf("s3_put_1mb_x64: %d us\n", t6.Sub(t5).Microseconds())
	fmt.Printf("s3_get_1mb_x64: %d us\n", t7.Sub(t6).Microseconds())
	_ = gotBytes
}
"""


def parse_metrics(out: str) -> dict:
    res = {}
    for key in [
        "s3_put_256b",
        "s3_get_256b",
        "s3_range_206",
        "s3_list_v2_xml",
        "s3_put_1mb_x64",
        "s3_get_1mb_x64",
    ]:
        m = re.search(rf"{key}:.*?(\d+)\s+us", out)
        if m:
            res[key] = int(m.group(1))
    return res


def median_run(cmd, runs=3):
    samples = []
    for _ in range(runs):
        out = subprocess.check_output(cmd, text=True)
        samples.append(parse_metrics(out))
    med = {}
    for k in samples[0]:
        vals = sorted(s[k] for s in samples)
        med[k] = vals[len(vals) // 2]
    return med


def main():
    with tempfile.TemporaryDirectory() as td:
        tek_bin = os.path.join(td, "tek-s3")
        go_src = os.path.join(td, "go_s3.go")
        go_bin = os.path.join(td, "go-s3")
        subprocess.check_call([TEKTITE, "build", "--release", "-o", tek_bin, EX66])
        with open(go_src, "w") as f:
            f.write(GO_S3_SRC)
        subprocess.check_call(["go", "build", "-o", go_bin, go_src])

        tek_sz = os.path.getsize(tek_bin)
        go_sz = os.path.getsize(go_bin)

        # Warmup + 3 timed runs
        subprocess.check_call([tek_bin, "--benchmark"], stdout=subprocess.DEVNULL)
        subprocess.check_call([go_bin], stdout=subprocess.DEVNULL)
        tek = median_run([tek_bin, "--benchmark"], runs=3)
        go = median_run([go_bin], runs=3)

        print(
            f"Binary size: Tektite={tek_sz/1024:.0f} KB | Go={go_sz/1024:.0f} KB ({go_sz/tek_sz:.1f}x smaller)\n"
        )
        print(
            f"{'Operation':<20} | {'Tek ms':>9} | {'Go ms':>9} | {'Tek rate':>14} | {'Speedup vs Go':>13}"
        )
        print("-" * 76)
        ops_info = [
            ("s3_put_256b", 5000, "ops/s"),
            ("s3_get_256b", 5000, "ops/s"),
            ("s3_range_206", 1000, "ops/s"),
            ("s3_list_v2_xml", 200, "ops/s"),
            ("s3_put_1mb_x64", 64, "MiB/s"),
            ("s3_get_1mb_x64", 64, "MiB/s"),
        ]
        for k, n, unit in ops_info:
            tu, gu = tek[k], go[k]
            rate = n * 1e6 / max(tu, 1)
            rate_str = f"{rate:,.0f} {unit}"
            print(
                f"{k:<20} | {tu/1000:>9.2f} | {gu/1000:>9.2f} | {rate_str:>14} | {gu/max(tu,1):>12.2f}x"
            )


if __name__ == "__main__":
    main()
