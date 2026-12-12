package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hi2shark/santaizi-agent/model"
	pb "github.com/hi2shark/santaizi-agent/proto"
)

func TestExecuteHTTPProbeAgainstLocalServer(t *testing.T) {
	original := agentConfig.Capabilities
	agentConfig.Capabilities = model.DefaultCapabilities()
	t.Cleanup(func() { agentConfig.Capabilities = original })

	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	result := executeProbe(&pb.ProbeRequest{
		ProbeId: "http-local",
		Target:  &pb.ProbeRequest_Http{Http: &pb.HTTPProbeRequest{Url: server.URL, TimeoutMs: 2000}},
	})
	if !result.GetSuccessful() || result.GetKind() != pb.ProbeKind_PROBE_KIND_HTTP || result.GetHttp().GetStatusCode() != http.StatusNoContent {
		t.Fatalf("HTTP probe result=%#v", result)
	}
}

func TestExecuteProbeRejectsDisabledCapability(t *testing.T) {
	original := agentConfig.Capabilities
	agentConfig.Capabilities = model.DefaultCapabilities()
	agentConfig.Capabilities.HTTPProbe = false
	t.Cleanup(func() { agentConfig.Capabilities = original })

	result := executeProbe(&pb.ProbeRequest{
		ProbeId: "disabled",
		Target:  &pb.ProbeRequest_Http{Http: &pb.HTTPProbeRequest{Url: "http://127.0.0.1"}},
	})
	if result.GetSuccessful() || result.GetError() == "" {
		t.Fatalf("disabled probe result=%#v", result)
	}
}

func TestExecuteTCPProbeAgainstLocalListener(t *testing.T) {
	original := agentConfig.Capabilities
	agentConfig.Capabilities = model.DefaultCapabilities()
	t.Cleanup(func() { agentConfig.Capabilities = original })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = connection.Close()
		}
	}()
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	result := executeProbe(&pb.ProbeRequest{
		ProbeId: "tcp-local",
		Target:  &pb.ProbeRequest_Tcp{Tcp: &pb.TCPProbeRequest{Host: "127.0.0.1", Port: port, TimeoutMs: 2000}},
	})
	if !result.GetSuccessful() || result.GetTcp().GetResolvedIp() != "127.0.0.1" {
		t.Fatalf("TCP probe result=%#v", result)
	}
}

func TestExecuteICMPProbeFallsBackToUnprivilegedAndSecondAddressFamily(t *testing.T) {
	originalCaps := agentConfig.Capabilities
	originalLookup := lookupIPAddr
	originalRun := runICMPPinger
	agentConfig.Capabilities = model.DefaultCapabilities()
	t.Cleanup(func() {
		agentConfig.Capabilities = originalCaps
		lookupIPAddr = originalLookup
		runICMPPinger = originalRun
	})

	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("2001:db8::1")},
			{IP: net.ParseIP("192.0.2.10")},
		}, nil
	}

	var attempts []struct {
		ip         string
		privileged bool
	}
	runICMPPinger = func(ipAddress string, count int, timeout time.Duration, privileged bool) (icmpRunStats, error) {
		attempts = append(attempts, struct {
			ip         string
			privileged bool
		}{ip: ipAddress, privileged: privileged})
		if ipAddress == "192.0.2.10" {
			return icmpRunStats{}, errors.New("network is unreachable")
		}
		if privileged {
			return icmpRunStats{}, errors.New("socket: operation not permitted")
		}
		return icmpRunStats{sent: uint32(count), received: uint32(count), avgRtt: 12 * time.Millisecond}, nil
	}

	result := executeProbe(&pb.ProbeRequest{
		ProbeId: "icmp-fallback",
		Target:  &pb.ProbeRequest_Icmp{Icmp: &pb.ICMPProbeRequest{Host: "dual.example", Count: 3, TimeoutMs: 5000}},
	})
	if !result.GetSuccessful() {
		t.Fatalf("expected fallback ICMP probe to succeed, got result=%#v", result)
	}
	if result.GetIcmp().GetPacketsReceived() != 3 || result.GetDelayMs() < 11.5 || result.GetDelayMs() > 12.5 {
		t.Fatalf("unexpected ICMP stats: %#v", result)
	}
	if len(attempts) != 3 || attempts[0].ip != "192.0.2.10" || !attempts[0].privileged ||
		attempts[1].ip != "2001:db8::1" || !attempts[1].privileged ||
		attempts[2].ip != "2001:db8::1" || attempts[2].privileged {
		t.Fatalf("unexpected probe attempts sequence: %#v", attempts)
	}
}

func TestLookupIPsStripsIPv6BracketsAndInterleavesFamilies(t *testing.T) {
	ips, err := lookupIPs("[2001:db8::42]")
	if err != nil || len(ips) != 1 || ips[0] != "2001:db8::42" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
	ordered := interleaveIPFamilies([]net.IPAddr{
		{IP: net.ParseIP("2001:db8::1")},
		{IP: net.ParseIP("2001:db8::2")},
		{IP: net.ParseIP("192.0.2.1")},
		{IP: net.ParseIP("198.51.100.1")},
		{IP: net.ParseIP("203.0.113.1")},
	})
	expected := []string{"192.0.2.1", "2001:db8::1", "198.51.100.1", "2001:db8::2"}
	if len(ordered) != len(expected) {
		t.Fatalf("ordered=%v want=%v", ordered, expected)
	}
	for i := range expected {
		if ordered[i] != expected[i] {
			t.Fatalf("ordered=%v want=%v", ordered, expected)
		}
	}
}
