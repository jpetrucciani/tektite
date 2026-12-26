package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

func benchTailLatencyTCP() {
	const nClients = 8
	const reqsPerClient = 4000
	secret := []byte("tektite_v040_hmac_secret_key_32b")

	var kvMu sync.RWMutex
	kv := make(map[string][]byte, 4096)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	addr := ln.Addr().String()

	var srvWg sync.WaitGroup
	srvWg.Add(1)
	go func() {
		defer srvWg.Done()
		var wWg sync.WaitGroup
		for c := 0; c < nClients; c++ {
			conn, err := ln.Accept()
			if err != nil {
				break
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			wWg.Add(1)
			go func(conn net.Conn) {
				defer wWg.Done()
				defer conn.Close()
				var hdr [4]byte
				buf := make([]byte, 256)
				mac := hmac.New(sha256.New, secret)
				var macSum [32]byte
				var resp [8]byte
				for {
					if _, err := io.ReadFull(conn, hdr[:]); err != nil {
						return
					}
					flen := int(binary.LittleEndian.Uint32(hdr[:]))
					if flen > len(buf) {
						buf = make([]byte, flen)
					}
					if _, err := io.ReadFull(conn, buf[:flen]); err != nil {
						return
					}
					if flen < 34 {
						return
					}
					op := buf[0]
					klen := int(buf[1])
					keyEnd := 2 + klen
					macEnd := keyEnd + 32
					if macEnd > flen {
						return
					}
					key := buf[2:keyEnd]
					gotMac := buf[keyEnd:macEnd]
					val := buf[macEnd:flen]

					mac.Reset()
					mac.Write(buf[:keyEnd])
					mac.Write(val)
					mac.Sum(macSum[:0])
					ok := hmac.Equal(macSum[:], gotMac)

					var r int64
					if !ok {
						r = -1
					} else if op == 1 {
						cp := make([]byte, len(val))
						copy(cp, val)
						kvMu.Lock()
						kv[string(key)] = cp
						kvMu.Unlock()
						r = int64(len(val))
					} else {
						kvMu.RLock()
						v := kv[string(key)]
						kvMu.RUnlock()
						r = int64(len(v))
					}
					binary.LittleEndian.PutUint64(resp[:], uint64(r))
					if _, err := conn.Write(resp[:]); err != nil {
						return
					}
				}
			}(conn)
		}
		wWg.Wait()
		_ = ln.Close()
	}()

	var latMu sync.Mutex
	allLats := make([]int64, 0, nClients*reqsPerClient)
	var totalSum int64

	t0 := time.Now()
	var cWg sync.WaitGroup
	valBytes := []byte("payload_value_0123456789abcdef0123456789")
	for cid := 0; cid < nClients; cid++ {
		cWg.Add(1)
		go func(cid int) {
			defer cWg.Done()
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				panic(err)
			}
			defer conn.Close()
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			localLats := make([]int64, 0, reqsPerClient)
			mac := hmac.New(sha256.New, secret)
			var macSum [32]byte
			var resp [8]byte
			frame := make([]byte, 0, 128)
			var acc int64
			for i := 0; i < reqsPerClient; i++ {
				var op byte = 2
				var vb []byte
				if (i & 3) == 0 {
					op = 1
					vb = valBytes
				}
				kb := []byte(fmt.Sprintf("k_%d_%d", cid, i&255))
				flen := uint32(2 + len(kb) + 32 + len(vb))
				frame = frame[:0]
				frame = binary.LittleEndian.AppendUint32(frame, flen)
				frame = append(frame, op, byte(len(kb)))
				frame = append(frame, kb...)
				mac.Reset()
				mac.Write(frame[4:])
				mac.Write(vb)
				mac.Sum(macSum[:0])
				frame = append(frame, macSum[:]...)
				frame = append(frame, vb...)

				rt0 := time.Now()
				if _, err := conn.Write(frame); err != nil {
					panic(err)
				}
				if _, err := io.ReadFull(conn, resp[:]); err != nil {
					panic(err)
				}
				localLats = append(localLats, time.Since(rt0).Nanoseconds())
				acc += int64(binary.LittleEndian.Uint64(resp[:]))
			}
			atomic.AddInt64(&totalSum, acc)
			latMu.Lock()
			allLats = append(allLats, localLats...)
			latMu.Unlock()
		}(cid)
	}
	cWg.Wait()
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	srvWg.Wait()

	sort.Slice(allLats, func(i, j int) bool { return allLats[i] < allLats[j] })
	n := len(allLats)
	p50 := float64(allLats[n*50/100]) / 1000.0
	p99 := float64(allLats[n*99/100]) / 1000.0
	p999 := float64(allLats[n*999/1000]) / 1000.0
	fmt.Printf("BENCH tail_latency_tcp ms=%.3f p50_us=%.2f p99_us=%.2f p999_us=%.2f check=%d\n",
		elapsedMs, p50, p99, p999, totalSum)
}

func benchRipgrepMerkleMT(dir string) {
	const nFiles = 1024
	const nWorkers = 8
	re := regexp.MustCompile(`ERR-[0-9]{4}`)
	paths := make([]string, nFiles)
	for i := 0; i < nFiles; i++ {
		paths[i] = fmt.Sprintf("%s/f_%04d.log", dir, i)
	}

	t0 := time.Now()
	hitsArr := make([]int, nFiles)
	digests := make([][32]byte, nFiles)
	var wg sync.WaitGroup
	per := nFiles / nWorkers
	for w := 0; w < nWorkers; w++ {
		start := w * per
		end := start + per
		if w+1 == nWorkers {
			end = nFiles
		}
		wg.Add(1)
		go func(st, en int) {
			defer wg.Done()
			for i := st; i < en; i++ {
				data, err := os.ReadFile(paths[i])
				if err != nil {
					panic(err)
				}
				hitsArr[i] = len(re.FindAllIndex(data, -1))
				digests[i] = sha256.Sum256(data)
			}
		}(start, end)
	}
	wg.Wait()

	totalHits := 0
	h := sha256.New()
	for i := 0; i < nFiles; i++ {
		totalHits += hitsArr[i]
		h.Write(digests[i][:])
	}
	root := h.Sum(nil)
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	fmt.Printf("BENCH ripgrep_merkle_mt ms=%.3f hits=%d root=%s\n",
		elapsedMs, totalHits, hex.EncodeToString(root[:8]))
}

func benchOrderbookL3() {
	const nMsgs = 500000
	wire := make([]byte, nMsgs*32)
	var rng uint64 = 0x9E3779B97F4A7C15
	var nextOid uint64 = 1
	for i := 0; i < nMsgs; i++ {
		rng = rng*6364136223846793005 + 1442695040888963407
		r := rng >> 16
		base := i * 32
		if i > 128 && (r&7) == 0 {
			wire[base] = 2
			denom := nextOid - 1
			if denom < 1 {
				denom = 1
			}
			target := 1 + ((r >> 4) % denom)
			binary.LittleEndian.PutUint64(wire[base+16:base+24], target)
		} else {
			side := byte((r >> 3) & 1)
			px := uint32(10000 + ((r >> 8) & 255))
			qty := uint32(1 + ((r >> 16) & 63))
			wire[base] = 1
			wire[base+1] = side
			binary.LittleEndian.PutUint32(wire[base+4:base+8], px)
			binary.LittleEndian.PutUint32(wire[base+8:base+12], qty)
			binary.LittleEndian.PutUint64(wire[base+16:base+24], nextOid)
			nextOid++
		}
	}

	t0 := time.Now()
	var bidQty [256]int64
	var askQty [256]int64
	maxOid := nMsgs + 2
	ordSide := make([]byte, maxOid)
	ordPx := make([]uint16, maxOid)
	ordQty := make([]int32, maxOid)
	bestBid := -1
	bestAsk := 256
	var trades, volume, checksum int64

	for i := 0; i < nMsgs; i++ {
		base := i * 32
		kind := wire[base]
		if kind == 1 {
			side := wire[base+1]
			px := int(binary.LittleEndian.Uint32(wire[base+4:base+8]) - 10000)
			qty := int64(binary.LittleEndian.Uint32(wire[base+8 : base+12]))
			oid := int(binary.LittleEndian.Uint64(wire[base+16 : base+24]))
			if side == 0 {
				for qty > 0 && bestAsk <= px {
					avail := askQty[bestAsk]
					if avail > 0 {
						fill := qty
						if avail < fill {
							fill = avail
						}
						askQty[bestAsk] -= fill
						qty -= fill
						trades++
						volume += fill
						checksum += fill * int64(10000+bestAsk)
					}
					if askQty[bestAsk] == 0 {
						bestAsk++
						for bestAsk < 256 && askQty[bestAsk] == 0 {
							bestAsk++
						}
					}
				}
				if qty > 0 {
					bidQty[px] += qty
					if px > bestBid {
						bestBid = px
					}
					ordSide[oid] = 1
					ordPx[oid] = uint16(px)
					ordQty[oid] = int32(qty)
				}
			} else {
				for qty > 0 && bestBid >= px {
					avail := bidQty[bestBid]
					if avail > 0 {
						fill := qty
						if avail < fill {
							fill = avail
						}
						bidQty[bestBid] -= fill
						qty -= fill
						trades++
						volume += fill
						checksum += fill * int64(10000+bestBid)
					}
					if bidQty[bestBid] == 0 {
						bestBid--
						for bestBid >= 0 && bidQty[bestBid] == 0 {
							bestBid--
						}
					}
				}
				if qty > 0 {
					askQty[px] += qty
					if px < bestAsk {
						bestAsk = px
					}
					ordSide[oid] = 2
					ordPx[oid] = uint16(px)
					ordQty[oid] = int32(qty)
				}
			}
		} else if kind == 2 {
			oid := int(binary.LittleEndian.Uint64(wire[base+16 : base+24]))
			if oid < maxOid {
				rem := int64(ordQty[oid])
				if rem > 0 {
					s := ordSide[oid]
					p := int(ordPx[oid])
					ordQty[oid] = 0
					if s == 1 {
						take := rem
						if bidQty[p] < take {
							take = bidQty[p]
						}
						bidQty[p] -= take
						if p == bestBid && bidQty[p] == 0 {
							bestBid--
							for bestBid >= 0 && bidQty[bestBid] == 0 {
								bestBid--
							}
						}
					} else if s == 2 {
						take := rem
						if askQty[p] < take {
							take = askQty[p]
						}
						askQty[p] -= take
						if p == bestAsk && askQty[p] == 0 {
							bestAsk++
							for bestAsk < 256 && askQty[bestAsk] == 0 {
								bestAsk++
							}
						}
					}
				}
			}
		}
	}
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	fmt.Printf("BENCH orderbook_l3_500k ms=%.3f trades=%d vol=%d check=%d\n",
		elapsedMs, trades, volume, checksum)
}

type vecCand struct {
	score float64
	id    int
}

func benchVectorSearch100k() {
	const nVecs = 100000
	const dim = 128
	vecs := make([]float64, nVecs*dim)
	cats := make([]int64, nVecs)
	var q [dim]float64
	for d := 0; d < dim; d++ {
		q[d] = float64((d*17+3)%97) * 0.01
	}
	for i := 0; i < nVecs; i++ {
		cats[i] = int64(i & 7)
		base := i * dim
		s := int64((uint64(i) * 2654435761) >> 16)
		for d := 0; d < dim; d++ {
			vecs[base+d] = float64(((s+int64(d)*13)&255)-128) * 0.0078125
		}
	}

	t0 := time.Now()
	const nWorkers = 8
	per := nVecs / nWorkers
	partials := make([][]vecCand, nWorkers)
	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		st := w * per
		en := st + per
		if w+1 == nWorkers {
			en = nVecs
		}
		wg.Add(1)
		go func(wid, start, end int) {
			defer wg.Done()
			top := make([]vecCand, 0, 11)
			for i := start; i < end; i++ {
				if cats[i] != 3 {
					continue
				}
				row := vecs[i*dim : (i+1)*dim]
				var dot float64
				for d := 0; d < dim; d++ {
					dot += row[d] * q[d]
				}
				if len(top) < 10 || dot > top[len(top)-1].score {
					top = append(top, vecCand{dot, i})
					sort.Slice(top, func(a, b int) bool {
						if top[a].score != top[b].score {
							return top[a].score > top[b].score
						}
						return top[a].id < top[b].id
					})
					if len(top) > 10 {
						top = top[:10]
					}
				}
			}
			partials[wid] = top
		}(w, st, en)
	}
	wg.Wait()

	merged := make([]vecCand, 0, 80)
	for _, p := range partials {
		merged = append(merged, p...)
	}
	sort.Slice(merged, func(a, b int) bool {
		if merged[a].score != merged[b].score {
			return merged[a].score > merged[b].score
		}
		return merged[a].id < merged[b].id
	})
	if len(merged) > 10 {
		merged = merged[:10]
	}
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	idSum := 0
	for _, c := range merged {
		idSum += c.id
	}
	fmt.Printf("BENCH vector_search_100k ms=%.3f top0=%d sc=%d check=%d\n",
		elapsedMs, merged[0].id, int64(math.Round(merged[0].score*1000.0)), idSum)
}

func benchLogCompact250k(path string) {
	re := regexp.MustCompile(`req=[a-f0-9]{8}`)
	t0 := time.Now()
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	out := make([]byte, 0, len(data)/4)
	var kept int64
	var latSum float64
	pos := 0
	n := len(data)
	for pos < n {
		nlRel := bytes.IndexByte(data[pos:], '\n')
		var nl int
		if nlRel < 0 {
			nl = n
		} else {
			nl = pos + nlRel
		}
		line := data[pos:nl]
		pos = nl + 1
		c1 := bytes.IndexByte(line, ',')
		if c1 < 0 {
			continue
		}
		c2Rel := bytes.IndexByte(line[c1+1:], ',')
		if c2Rel < 0 {
			continue
		}
		c2 := c1 + 1 + c2Rel
		c3Rel := bytes.IndexByte(line[c2+1:], ',')
		if c3Rel < 0 {
			continue
		}
		c3 := c2 + 1 + c3Rel
		status, _ := strconv.ParseInt(string(line[c1+1:c2]), 10, 64)
		lat, _ := strconv.ParseFloat(string(line[c2+1:c3]), 64)
		if status >= 500 || lat >= 50.0 {
			loc := re.FindIndex(line[c3+1:])
			if loc != nil {
				out = append(out, line[:c1]...)
				out = append(out, '|')
				out = append(out, line[c3+1+loc[0]:c3+1+loc[1]]...)
				out = append(out, '\n')
				kept++
				latSum += lat
			}
		}
	}
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	fmt.Printf("BENCH log_compact_250k ms=%.3f kept=%d out_bytes=%d lat_sum=%d\n",
		elapsedMs, kept, len(out), int64(math.Round(latSum)))
}

func benchApiGateway200k() {
	const nReqs = 200000
	secret := []byte("gw_signing_key_tektite_v040_32by")
	paths := make([][]byte, 1024)
	sigs := make([][32]byte, 1024)
	for i := 0; i < 1024; i++ {
		org := i & 15
		proj := (i >> 4) & 7
		var s string
		switch i & 3 {
		case 0:
			s = fmt.Sprintf("/v1/orgs/org%d/projects/p%d/items/%d", org, proj, i)
		case 1:
			s = fmt.Sprintf("/v1/orgs/org%d/users/%d/profile", org, i)
		case 2:
			s = fmt.Sprintf("/v1/orgs/org%d/billing/invoices/%d", org, i)
		default:
			s = fmt.Sprintf("/v1/health/%d", org)
		}
		paths[i] = []byte(s)
		m := hmac.New(sha256.New, secret)
		m.Write(paths[i])
		copy(sigs[i][:], m.Sum(nil))
	}
	var buckets [16]atomic.Uint64
	var totalBytes atomic.Int64

	t0 := time.Now()
	const nWorkers = 8
	per := nReqs / nWorkers
	var wg sync.WaitGroup
	prefixOrgs := []byte("/v1/orgs/org")
	prefixProj := []byte("/projects/")
	prefixUsers := []byte("/users/")
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		go func(tid int) {
			defer wg.Done()
			m := hmac.New(sha256.New, secret)
			var tag [32]byte
			resp := make([]byte, 0, 128)
			var local int64
			for k := 0; k < per; k++ {
				idx := (tid*per + k) & 1023
				p := paths[idx]
				m.Reset()
				m.Write(p)
				m.Sum(tag[:0])
				if !bytes.Equal(tag[:], sigs[idx][:]) {
					continue
				}
				rid := 4
				oid := 0
				if bytes.HasPrefix(p, prefixOrgs) {
					rest := p[len(prefixOrgs):]
					sl := bytes.IndexByte(rest, '/')
					if sl < 0 {
						sl = len(rest)
					}
					v, _ := strconv.Atoi(string(rest[:sl]))
					oid = v & 15
					after := rest[sl:]
					if bytes.HasPrefix(after, prefixProj) {
						rid = 1
					} else if bytes.HasPrefix(after, prefixUsers) {
						rid = 2
					} else {
						rid = 3
					}
				}
				cnt := buckets[oid].Add(1) - 1
				resp = resp[:0]
				resp = append(resp, `{"r":`...)
				resp = strconv.AppendInt(resp, int64(rid), 10)
				resp = append(resp, `,"o":`...)
				resp = strconv.AppendInt(resp, int64(oid), 10)
				resp = append(resp, `,"n":`...)
				resp = strconv.AppendUint(resp, cnt, 10)
				resp = append(resp, '}')
				local += int64(len(resp))
			}
			totalBytes.Add(local)
		}(w)
	}
	wg.Wait()
	elapsedMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	fmt.Printf("BENCH api_gateway_200k ms=%.3f check=%d\n", elapsedMs, totalBytes.Load())
}

func main() {
	mode := "all"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	dataDir := "/tmp/tk_v040_bench_data"
	if len(os.Args) > 2 {
		dataDir = os.Args[2]
	}
	logFile := dataDir + "/logs_250k.csv"
	switch mode {
	case "tail_latency_tcp":
		benchTailLatencyTCP()
	case "ripgrep_merkle_mt":
		benchRipgrepMerkleMT(dataDir + "/rg_files")
	case "orderbook_l3_500k":
		benchOrderbookL3()
	case "vector_search_100k":
		benchVectorSearch100k()
	case "log_compact_250k":
		benchLogCompact250k(logFile)
	case "api_gateway_200k":
		benchApiGateway200k()
	default:
		benchTailLatencyTCP()
		benchRipgrepMerkleMT(dataDir + "/rg_files")
		benchOrderbookL3()
		benchVectorSearch100k()
		benchLogCompact250k(logFile)
		benchApiGateway200k()
	}
}
