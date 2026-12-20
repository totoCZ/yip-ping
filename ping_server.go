package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
)

var (
	pingMagic = []byte("YIPPNG1\x00") // 8 bytes
	statMagic = []byte("YIPSTT1\x00") // 8 bytes
)

func hasMagic(buf []byte, magic []byte) bool {
	if len(buf) >= 8 && bytes.Equal(buf[:8], magic) {
		return true
	}
	if len(buf) >= 24 && bytes.Equal(buf[16:24], magic) {
		return true
	}
	return false
}

func classifyPacket(port int, buf []byte) string {
	if len(buf) >= 24 && bytes.Equal(buf[16:24], pingMagic) {
		return "quic443"
	}
	if port == 443 {
		return "raw443"
	}
	return fmt.Sprintf("raw%d", port)
}

func parseTClass(oob []byte) (int, bool) {
	scms, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, false
	}
	for _, scm := range scms {
		if scm.Header.Level == syscall.IPPROTO_IPV6 && scm.Header.Type == syscall.IPV6_TCLASS && len(scm.Data) >= 4 {
			tclass := int(scm.Data[0]) | int(scm.Data[1])<<8 | int(scm.Data[2])<<16 | int(scm.Data[3])<<24
			return tclass & 0xFF, true
		}
	}
	return 0, false
}

func enableRecvTClass(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func main() {
	bind := flag.String("bind", "2a09:e206:c1:ff00::3", "IPv6 address to bind")
	csvPath := flag.String("csv", "/tmp/udp-quic-probe/latency-24h.csv", "CSV log file for client minute summaries")
	flag.Parse()

	if err := os.MkdirAll(filepath.Dir(*csvPath), 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir failed: %v\n", err)
		os.Exit(1)
	}
	needHeader := false
	if _, err := os.Stat(*csvPath); os.IsNotExist(err) {
		needHeader = true
	}
	csvFile, err := os.OpenFile(*csvPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open csv failed: %v\n", err)
		os.Exit(1)
	}
	defer csvFile.Close()

	var mu sync.Mutex
	if needHeader {
		_, _ = csvFile.WriteString("ts,mode,sent,recv,loss_pct,min_ms,p50_ms,p95_ms,max_ms,ooo\n")
	}

	// Track last seen arriving DSCP/ECN per mode and print immediately on first sight or change.
	lastTClass := make(map[string]int)

	ports := []int{443, 45000}
	var conns []*net.UDPConn
	var wg sync.WaitGroup

	for _, port := range ports {
		addr, err := net.ResolveUDPAddr("udp6", fmt.Sprintf("[%s]:%d", *bind, port))
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve %d failed: %v\n", port, err)
			os.Exit(1)
		}
		conn, err := net.ListenUDP("udp6", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen %d failed: %v\n", port, err)
			os.Exit(1)
		}
		_ = conn.SetReadBuffer(2 * 1024 * 1024)
		_ = conn.SetWriteBuffer(2 * 1024 * 1024)
		if err := enableRecvTClass(conn); err != nil {
			fmt.Fprintf(os.Stderr, "warn: IPV6_RECVTCLASS failed on %d: %v\n", port, err)
		}
		conns = append(conns, conn)

		wg.Add(1)
		go func(p int, c *net.UDPConn) {
			defer wg.Done()
			buf := make([]byte, 2048)
			oob := make([]byte, 256)
			for {
				n, oobn, _, peer, err := c.ReadMsgUDP(buf, oob)
				if err != nil {
					return
				}
				if hasMagic(buf[:n], pingMagic) {
					if tc, ok := parseTClass(oob[:oobn]); ok {
						mode := classifyPacket(p, buf[:n])
						dscp := tc >> 2
						ecn := tc & 0x03
						mu.Lock()
						if prev, seen := lastTClass[mode]; !seen || prev != tc {
							lastTClass[mode] = tc
							fmt.Printf("[dscp] mode=%s port=%d tclass=0x%02x dscp=%d ecn=%d peer=[%s]:%d\n",
								mode, p, tc, dscp, ecn, peer.IP.String(), peer.Port)
						}
						mu.Unlock()
					}
					_, _ = c.WriteToUDP(buf[:n], peer)
				} else if n > 8 && bytes.Equal(buf[:8], statMagic) {
					line := string(buf[8:n])
					mu.Lock()
					_, _ = csvFile.WriteString(line + "\n")
					fmt.Printf("[stat] %s\n", line)
					mu.Unlock()
				}
			}
		}(port, conn)
	}

	// Optional TCP6 :80 listener for bare TCP handshake ("web" baseline) probes.
	tcpAddr, err := net.ResolveTCPAddr("tcp6", fmt.Sprintf("[%s]:80", *bind))
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve tcp80 failed: %v\n", err)
		os.Exit(1)
	}
	tcpLn, err := net.ListenTCP("tcp6", tcpAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen tcp80 failed: %v\n", err)
		os.Exit(1)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := tcpLn.AcceptTCP()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	fmt.Printf("Echo/stat server listening on [%s] UDP %v + TCP [80] (IPV6_RECVTCLASS enabled) -> %s\n", *bind, ports, *csvPath)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = tcpLn.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	wg.Wait()
}
