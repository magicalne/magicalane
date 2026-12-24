package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func startSocks5Server(dial dialFunc, authToken string) (int, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocks5Conn(conn, dial, authToken)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }, nil
}

func handleSocks5Conn(c net.Conn, dial dialFunc, authToken string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if authToken != "" {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var ahdr [2]byte
		if _, err := io.ReadFull(c, ahdr[:]); err != nil || ahdr[0] != 0x01 {
			return
		}
		user := make([]byte, int(ahdr[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(c, plen[:]); err != nil {
			return
		}
		pass := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		if subtle.ConstantTimeCompare(pass, []byte(authToken)) != 1 {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 0x03: // Domain
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		d := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, d); err != nil {
			return
		}
		host = string(d)
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var pbuf [2]byte
	if _, err := io.ReadFull(c, pbuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pbuf[:]))
	target := net.JoinHostPort(host, strconv.Itoa(port))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	remote, err := dial(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, c)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, remote)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

// startFramedUdpServer speaks [u16 tok_len][token][u16 len][dst] hello +
// [u16 len][dgram] framing for Magicalane's Rust TUN UDP relay.
func startFramedUdpServer(dial dialFunc, authToken string) (int, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFramedUdpConn(conn, dial, authToken)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }, nil
}

func handleFramedUdpConn(c net.Conn, dial dialFunc, authToken string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return
	}
	tokLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if tokLen > 256 {
		return
	}
	tokBytes := make([]byte, tokLen)
	if tokLen > 0 {
		if _, err := io.ReadFull(c, tokBytes); err != nil {
			return
		}
	}
	if authToken != "" && subtle.ConstantTimeCompare(tokBytes, []byte(authToken)) != 1 {
		return
	}

	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return
	}
	dstLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if dstLen == 0 || dstLen > 512 {
		return
	}
	dstBytes := make([]byte, dstLen)
	if _, err := io.ReadFull(c, dstBytes); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	target := string(dstBytes)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remote, err := dial(ctx, "udp", target)
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	done := make(chan struct{}, 2)
	go func() {
		var hdr [2]byte
		buf := make([]byte, 65536)
		for {
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				break
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			if _, err := io.ReadFull(c, buf[:n]); err != nil {
				break
			}
			if _, err := remote.Write(buf[:n]); err != nil {
				break
			}
			lastActivity.Store(time.Now().UnixNano())
		}
		done <- struct{}{}
	}()
	go func() {
		buf := make([]byte, 65536)
		var hdr [2]byte
		for {
			_ = remote.SetReadDeadline(time.Now().Add(15 * time.Second))
			n, err := remote.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					if time.Since(time.Unix(0, lastActivity.Load())) <= 60*time.Second {
						continue
					}
				}
				break
			}
			lastActivity.Store(time.Now().UnixNano())
			if n > 65535 {
				continue
			}
			binary.BigEndian.PutUint16(hdr[:], uint16(n))
			if _, err := c.Write(hdr[:]); err != nil {
				break
			}
			if _, err := c.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
}
