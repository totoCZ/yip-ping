package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"time"
)

var (
	pingMagic = []byte("YIPPNG1\x00") // 8 bytes
	statMagic = []byte("YIPSTT1\x00") // 8 bytes
)

type probeTarget struct {
	name string
	addr string
	quic bool
	tcp  bool
	conn *net.UDPConn
	dcid [8]byte

	mu       sync.Mutex
	seq      uint64
	sentWin  int
	recvWin  int
	oooWin   int
	maxSeq   uint64
	hasSeq   bool
	rttsMs   []float64
	inflight map[uint64]time.Time
}

func (t *probeTarget) buildPacket(seq uint64, size int, buf []byte) {
	offset := 0
	if t.quic {
		offset = 16
		// Send QUIC v1 Initial header for first 3 packets and every 600th packet
		// (~10m at 1s interval) to resemble occasional new sessions.
		if seq < 3 || seq%600 == 0 {
			buf[0] = 0xC3 // Long header + fixed bit + Initial
			buf[1] = 0x00
			buf[2] = 0x00
			buf[3] = 0x00
			buf[4] = 0x01 // QUIC v1
			buf[5] = 0x08 // DCID len
			copy(buf[6:14], t.dcid[:])
			buf[14] = 0x00
			buf[15] = 0x00
		} else {
			buf[0] = 0x43 // 1-RTT Short Header + fixed bit + 4B pktnum
			copy(buf[1:9], t.dcid[:])
			binary.BigEndian.PutUint32(buf[9:13], uint32(seq))
			buf[13] = byte(seq)
			buf[14] = byte(seq >> 8)
			buf[15] = byte(seq >> 16)
		}
	}
	copy(buf[offset:offset+8], pingMagic)
	binary.BigEndian.PutUint64(buf[offset+8:offset+16], seq)
	binary.BigEndian.PutUint64(buf[offset+16:offset+24], uint64(time.Now().UnixNano()))
}

func parseEcho(buf []byte) (uint64, bool) {
	for _, off := range []int{0, 16} {
		if len(buf) >= off+24 && bytes.Equal(buf[off:off+8], pingMagic) {
			return binary.BigEndian.Uint64(buf[off+8 : off+16]), true
		}
	}
	return 0, false
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(p * float64(len(sorted)-1))
	return sorted[idx]
}

func (t *probeTarget) flushCSV(ts string) string {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Prune stale inflight entries older than 10s so memory stays tiny over 24h.
	cutoff := time.Now().Add(-10 * time.Second)
	for s, tsSent := range t.inflight {
		if tsSent.Before(cutoff) {
			delete(t.inflight, s)
		}
	}

	sent := t.sentWin
	recv := t.recvWin
	ooo := t.oooWin
	rtts := t.rttsMs
	t.sentWin = 0
	t.recvWin = 0
	t.oooWin = 0
	t.rttsMs = nil

	lossPct := 0.0
	if sent > 0 {
		lost := sent - recv
		if lost < 0 {
			lost = 0
		}
		lossPct = float64(lost) * 100.0 / float64(sent)
	}
	sort.Float64s(rtts)
	minMs, p50Ms, p95Ms, maxMs := 0.0, 0.0, 0.0, 0.0
	if len(rtts) > 0 {
		minMs = rtts[0]
		p50Ms = percentile(rtts, 0.50)
		p95Ms = percentile(rtts, 0.95)
		maxMs = rtts[len(rtts)-1]
	}
	return fmt.Sprintf("%s,%s,%d,%d,%.2f,%.3f,%.3f,%.3f,%.3f,%d",
		ts, t.name, sent, recv, lossPct, minMs, p50Ms, p95Ms, maxMs, ooo)
}

func main() {
	host := flag.String("host", "2a09:e206:c1:ff00::3", "target IPv6 address")
	interval := flag.Duration("interval", 1*time.Second, "probe interval per mode")
	window := flag.Duration("window", 60*time.Second, "summary window (CSV + report)")
	dur := flag.Duration("dur", 24*time.Hour, "total run duration (0 = forever)")
	size := flag.Int("size", 1200, "UDP payload size in bytes")
	outPath := flag.String("out", "", "optional local CSV output path on OpenWrt")
	report := flag.Bool("report", true, "send minute summary lines back to server over UDP")
	flag.Parse()

	if *size < 64 || *size > 1450 {
		fmt.Fprintln(os.Stderr, "error: -size must be 64..1450")
		os.Exit(2)
	}

	targets := []*probeTarget{
		{name: "raw45000", addr: fmt.Sprintf("[%s]:45000", *host), quic: false, inflight: make(map[uint64]time.Time)},
		{name: "raw443", addr: fmt.Sprintf("[%s]:443", *host), quic: false, inflight: make(map[uint64]time.Time)},
		{name: "quic443", addr: fmt.Sprintf("[%s]:443", *host), quic: true, inflight: make(map[uint64]time.Time)},
		{name: "tcp80", addr: fmt.Sprintf("[%s]:80", *host), tcp: true, inflight: make(map[uint64]time.Time)},
	}

	for _, t := range targets {
		if t.tcp {
			continue
		}
		_, _ = rand.Read(t.dcid[:])
		raddr, err := net.ResolveUDPAddr("udp6", t.addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve %s failed: %v\n", t.addr, err)
			os.Exit(1)
		}
		conn, err := net.DialUDP("udp6", nil, raddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dial %s failed: %v\n", t.addr, err)
			os.Exit(1)
		}
		t.conn = conn
		defer conn.Close()

		// Reader goroutine for echoed packets.
		go func(pt *probeTarget) {
			buf := make([]byte, 2048)
			for {
				n, err := pt.conn.Read(buf)
				if err != nil {
					return
				}
				seq, ok := parseEcho(buf[:n])
				if !ok {
					continue
				}
				now := time.Now()
				pt.mu.Lock()
				if sentAt, exists := pt.inflight[seq]; exists {
					delete(pt.inflight, seq)
					rttMs := now.Sub(sentAt).Seconds() * 1000.0
					pt.rttsMs = append(pt.rttsMs, rttMs)
					pt.recvWin++
					if pt.hasSeq && seq < pt.maxSeq {
						pt.oooWin++
					}
					if !pt.hasSeq || seq > pt.maxSeq {
						pt.maxSeq = seq
						pt.hasSeq = true
					}
				}
				pt.mu.Unlock()
			}
		}(t)
	}

	var outFile *os.File
	if *outPath != "" {
		var err error
		outFile, err = os.OpenFile(*outPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open -out failed: %v\n", err)
			os.Exit(1)
		}
		defer outFile.Close()
		_, _ = outFile.WriteString("ts,mode,sent,recv,loss_pct,min_ms,p50_ms,p95_ms,max_ms,ooo\n")
	}

	fmt.Println("ts,mode,sent,recv,loss_pct,min_ms,p50_ms,p95_ms,max_ms,ooo")
	fmt.Fprintf(os.Stderr, "started: host=%s interval=%s window=%s dur=%s size=%dB report=%v\n",
		*host, *interval, *window, *dur, *size, *report)

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
	}()

	var deadline <-chan time.Time
	if *dur > 0 {
		deadline = time.After(*dur)
	}

	// Stagger the 3 targets evenly inside each interval.
	step := *interval / time.Duration(len(targets))
	probeTicker := time.NewTicker(step)
	defer probeTicker.Stop()

	winTicker := time.NewTicker(*window)
	defer winTicker.Stop()

	buf := make([]byte, *size)
	_, _ = rand.Read(buf)
	idx := 0
	reportConn := targets[0].conn // raw carries stat packets back to server

	flushAll := func() {
		ts := time.Now().UTC().Format(time.RFC3339)
		for _, t := range targets {
			line := t.flushCSV(ts)
			fmt.Println(line)
			if outFile != nil {
				_, _ = outFile.WriteString(line + "\n")
			}
			if *report {
				pkt := make([]byte, len(statMagic)+len(line))
				copy(pkt, statMagic)
				copy(pkt[len(statMagic):], line)
				_, _ = reportConn.Write(pkt)
			}
		}
	}

	for {
		select {
		case <-stop:
			flushAll()
			return
		case <-deadline:
			flushAll()
			return
		case <-probeTicker.C:
			t := targets[idx]
			idx = (idx + 1) % len(targets)
			if t.tcp {
				t.mu.Lock()
				t.sentWin++
				t.mu.Unlock()
				go func(pt *probeTarget) {
					start := time.Now()
					c, err := net.DialTimeout("tcp6", pt.addr, 2*time.Second)
					if err != nil {
						return
					}
					rttMs := time.Since(start).Seconds() * 1000.0
					_ = c.Close()
					pt.mu.Lock()
					pt.recvWin++
					pt.rttsMs = append(pt.rttsMs, rttMs)
					pt.mu.Unlock()
				}(t)
				continue
			}
			t.mu.Lock()
			seq := t.seq
			t.seq++
			t.sentWin++
			t.inflight[seq] = time.Now()
			t.mu.Unlock()
			t.buildPacket(seq, *size, buf)
			_, _ = t.conn.Write(buf)
		case <-winTicker.C:
			flushAll()
		}
	}
}
