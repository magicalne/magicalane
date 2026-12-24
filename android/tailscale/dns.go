package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
)

func startMagicDnsServer(
	getStatus func() *ipnstate.Status,
	tsDial dialFunc,
) (int, func(), error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := make([]byte, n)
			copy(q, buf[:n])
			go func(query []byte, from net.Addr) {
				resp := answerMagicDns(query, getStatus(), tsDial)
				if len(resp) > 0 {
					_, _ = pc.WriteTo(resp, from)
				}
			}(q, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, func() { _ = pc.Close() }, nil
}

func parseDnsQuestion(buf []byte) (id uint16, rd bool, qBytes []byte, domain string, qtype uint16, ok bool) {
	if len(buf) < 17 {
		return
	}
	id = binary.BigEndian.Uint16(buf[0:2])
	flags := binary.BigEndian.Uint16(buf[2:4])
	qd := binary.BigEndian.Uint16(buf[4:6])
	if qd != 1 || (flags&0x8000) != 0 {
		return
	}
	rd = (flags & 0x0100) != 0
	pos := 12
	var labels []string
	for {
		if pos >= len(buf) {
			return
		}
		l := int(buf[pos])
		if l == 0 {
			pos++
			break
		}
		if (l&0xC0) != 0 || l > 63 || pos+1+l > len(buf) {
			return
		}
		labels = append(labels, strings.ToLower(string(buf[pos+1:pos+1+l])))
		pos += 1 + l
	}
	if pos+4 > len(buf) || len(labels) == 0 {
		return
	}
	qtype = binary.BigEndian.Uint16(buf[pos : pos+2])
	qBytes = buf[12 : pos+4]
	domain = strings.Join(labels, ".")
	ok = true
	return
}

func buildDnsResp(id uint16, rd bool, qBytes []byte, rcode uint16, answer []byte) []byte {
	flags := uint16(0x8000|0x0080) | (rcode & 0x000F)
	if rd {
		flags |= 0x0100
	}
	an := uint16(0)
	if len(answer) > 0 {
		an = 1
	}
	out := make([]byte, 12+len(qBytes)+len(answer))
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], an)
	copy(out[12:], qBytes)
	if len(answer) > 0 {
		copy(out[12+len(qBytes):], answer)
	}
	return out
}

func matchNodeIps(domain string, hostName, dnsName, suffix string, ips []netip.Addr) (v4, v6 netip.Addr) {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	hn := strings.TrimSuffix(strings.ToLower(hostName), ".")
	dn := strings.TrimSuffix(strings.ToLower(dnsName), ".")
	suf := strings.Trim(strings.ToLower(suffix), ".")
	matched := false
	if dn != "" && d == dn {
		matched = true
	} else if hn != "" && d == hn {
		matched = true
	} else if hn != "" && suf != "" && d == hn+"."+suf {
		matched = true
	}
	if !matched {
		return
	}
	for _, ip := range ips {
		if ip.Is4() && !v4.IsValid() {
			v4 = ip
		} else if ip.Is6() && !v6.IsValid() {
			v6 = ip
		}
	}
	return
}

func answerMagicDns(query []byte, st *ipnstate.Status, tsDial dialFunc) []byte {
	id, rd, qBytes, domain, qtype, ok := parseDnsQuestion(query)
	if !ok {
		return nil
	}
	if st != nil {
		suffix := st.MagicDNSSuffix
		var v4, v6 netip.Addr
		if st.Self != nil {
			v4, v6 = matchNodeIps(domain, st.Self.HostName, st.Self.DNSName, suffix, st.Self.TailscaleIPs)
		}
		if !v4.IsValid() && !v6.IsValid() {
			for _, p := range st.Peer {
				if p == nil {
					continue
				}
				v4, v6 = matchNodeIps(domain, p.HostName, p.DNSName, suffix, p.TailscaleIPs)
				if v4.IsValid() || v6.IsValid() {
					break
				}
			}
		}
		if v4.IsValid() || v6.IsValid() {
			if qtype == 1 && v4.IsValid() { // A
				ans := make([]byte, 16)
				ans[0], ans[1] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(ans[2:4], 1)
				binary.BigEndian.PutUint16(ans[4:6], 1)
				binary.BigEndian.PutUint32(ans[6:10], 30)
				binary.BigEndian.PutUint16(ans[10:12], 4)
				b := v4.As4()
				copy(ans[12:16], b[:])
				return buildDnsResp(id, rd, qBytes, 0, ans)
			}
			if qtype == 28 && v6.IsValid() { // AAAA
				ans := make([]byte, 28)
				ans[0], ans[1] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(ans[2:4], 28)
				binary.BigEndian.PutUint16(ans[4:6], 1)
				binary.BigEndian.PutUint32(ans[6:10], 30)
				binary.BigEndian.PutUint16(ans[10:12], 16)
				b := v6.As16()
				copy(ans[12:28], b[:])
				return buildDnsResp(id, rd, qBytes, 0, ans)
			}
			// Known peer, other qtype -> NODATA.
			return buildDnsResp(id, rd, qBytes, 0, nil)
		}
	}

	// Fallback: forward via tsnet to MagicDNS 100.100.100.100:53 (split DNS, etc.).
	if tsDial != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if conn, err := tsDial(ctx, "udp", "100.100.100.100:53"); err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(query); err == nil {
				rbuf := make([]byte, 4096)
				if n, err := conn.Read(rbuf); err == nil && n >= 12 {
					return rbuf[:n]
				}
			}
		}
	}
	return buildDnsResp(id, rd, qBytes, 3, nil) // NXDOMAIN
}
