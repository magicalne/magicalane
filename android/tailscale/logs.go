package main

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

const tsLogCap = 500

var (
	tsLogMu   sync.Mutex
	tsLogRing []string

	mglProxyCredRe = regexp.MustCompile(`http://mgl:[^@\s]+@`)
	proxyAuthHdrRe = regexp.MustCompile(`(?i)Proxy-Authorization:\s*Basic\s+[A-Za-z0-9+/=]+`)
)

func redactTsLog(msg string) string {
	msg = mglProxyCredRe.ReplaceAllString(msg, "http://mgl:***@")
	msg = proxyAuthHdrRe.ReplaceAllString(msg, "Proxy-Authorization: Basic ***")
	return msg
}

func classifyTsLogLevel(msg string) string {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "panic") ||
		strings.Contains(lower, "fatal") ||
		strings.Contains(lower, "error:") ||
		strings.Contains(lower, "failed") {
		return "ERROR"
	}
	if strings.Contains(lower, "warn") ||
		strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "refused") ||
		strings.Contains(lower, "fallback") ||
		strings.Contains(lower, "falling back") ||
		strings.Contains(lower, "retry") {
		return "WARN"
	}
	return "INFO"
}

func tsLogLevel(level, format string, args ...any) {
	msg := strings.TrimRight(fmt.Sprintf(format, args...), "\r\n")
	if strings.TrimSpace(msg) == "" {
		return
	}
	redacted := redactTsLog(msg)
	line := fmt.Sprintf("[%s] [%s] tsnet: %s", time.Now().UTC().Format("15:04:05"), level, redacted)

	tsLogMu.Lock()
	if len(tsLogRing) >= tsLogCap {
		copy(tsLogRing, tsLogRing[1:])
		tsLogRing[len(tsLogRing)-1] = line
	} else {
		tsLogRing = append(tsLogRing, line)
	}
	tsLogMu.Unlock()

	writePlatformLog(level, redacted)
}

func tsLogf(format string, args ...any) {
	msg := strings.TrimRight(fmt.Sprintf(format, args...), "\r\n")
	if strings.TrimSpace(msg) == "" {
		return
	}
	level := classifyTsLogLevel(msg)
	tsLogLevel(level, "%s", msg)
}

func getTsLogs(limit int) []string {
	if limit <= 0 {
		limit = tsLogCap
	}
	if limit > tsLogCap {
		limit = tsLogCap
	}
	tsLogMu.Lock()
	defer tsLogMu.Unlock()
	if len(tsLogRing) == 0 {
		return []string{}
	}
	start := 0
	if len(tsLogRing) > limit {
		start = len(tsLogRing) - limit
	}
	out := make([]string, len(tsLogRing)-start)
	copy(out, tsLogRing[start:])
	return out
}

func resetTsLogsForTest() {
	tsLogMu.Lock()
	tsLogRing = nil
	tsLogMu.Unlock()
}
