package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestTsLogsRingCapAndRedaction(t *testing.T) {
	resetTsLogsForTest()

	tsLogf("using proxy http://mgl:supersecret999@127.0.0.1:45678 and Proxy-Authorization: Basic YWJjOjEyMw==")
	logs := getTsLogs(10)
	if len(logs) != 1 {
		t.Fatalf("expected 1 log line, got %d", len(logs))
	}
	line := logs[0]
	re := regexp.MustCompile(`^\[\d{2}:\d{2}:\d{2}\] \[(INFO|WARN|ERROR)\] tsnet: `)
	if !re.MatchString(line) {
		t.Fatalf("unexpected log format: %q", line)
	}
	if strings.Contains(line, "supersecret999") || !strings.Contains(line, "http://mgl:***@127.0.0.1:45678") {
		t.Fatalf("proxy URL credential was not redacted: %q", line)
	}
	if strings.Contains(line, "YWJjOjEyMw==") || !strings.Contains(line, "Proxy-Authorization: Basic ***") {
		t.Fatalf("Proxy-Authorization header was not redacted: %q", line)
	}

	resetTsLogsForTest()
	for i := 0; i < tsLogCap+25; i++ {
		tsLogf("entry %d", i)
	}
	all := getTsLogs(tsLogCap + 100)
	if len(all) != tsLogCap {
		t.Fatalf("expected cap %d, got %d", tsLogCap, len(all))
	}
	wantFirst := fmt.Sprintf("entry %d", 25)
	if !strings.Contains(all[0], wantFirst) {
		t.Fatalf("expected oldest retained entry %q, got %q", wantFirst, all[0])
	}
	wantLast := fmt.Sprintf("entry %d", tsLogCap+24)
	if !strings.Contains(all[len(all)-1], wantLast) {
		t.Fatalf("expected newest entry %q, got %q", wantLast, all[len(all)-1])
	}
}

func TestStatusDTOHealthSerialization(t *testing.T) {
	dto := statusDTO{
		BackendState: "NoState",
		Health:       []string{"not logged in", "cannot reach control server"},
	}
	b, err := json.Marshal(dto)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded struct {
		BackendState string   `json:"backendState"`
		Health       []string `json:"health"`
	}
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.BackendState != "NoState" || len(decoded.Health) != 2 || decoded.Health[1] != "cannot reach control server" {
		t.Fatalf("unexpected decoded DTO: %+v", decoded)
	}
}

func TestFilterHealthWarnings(t *testing.T) {
	in := []string{
		"Tailscale failed to fetch the DNS configuration of your device: getting OS base config is not supported",
		"You are logged out. The last login error was: invalid pre auth key",
		"Unable to connect to the Tailscale coordination server to synchronize the state of your tailnet.",
	}
	got := filterHealthWarnings(in)
	if len(got) != 2 {
		t.Fatalf("expected 2 warnings after filtering, got %d: %v", len(got), got)
	}
	for _, w := range got {
		if strings.Contains(w, "getting OS base config is not supported") {
			t.Fatalf("expected noopManager DNS warning to be filtered, got %q", w)
		}
	}
	if !strings.Contains(got[0], "invalid pre auth key") {
		t.Fatalf("expected login error warning to be preserved, got %q", got[0])
	}
	if len(filterHealthWarnings(nil)) != 0 {
		t.Fatalf("expected empty non-nil slice for nil input")
	}
}
