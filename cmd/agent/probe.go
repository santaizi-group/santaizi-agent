package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ebi-yade/altsvc-go"
	ping "github.com/prometheus-community/pro-bing"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"

	utlsx "github.com/hi2shark/santaizi-agent/pkg/utls"
	pb "github.com/hi2shark/santaizi-agent/proto"
)

var (
	dnsResolver  = &net.Resolver{PreferGo: true}
	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return dnsResolver.LookupIPAddr(ctx, host)
	}
	runICMPPinger = defaultRunICMPPinger
	httpProbeClient = &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       30 * time.Second,
	}
	http3ProbeClient = &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       30 * time.Second,
		Transport:     &http3.Transport{},
	}
)

func initProbeClients() {
	headers := http.Header{
		"Accept":          []string{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"Accept-Language": []string{"en-US,en;q=0.8"},
		"User-Agent":      []string{"Mozilla/5.0 Santaizi-Agent"},
	}
	httpProbeClient.Transport = utlsx.NewUTLSHTTPRoundTripperWithProxy(
		utls.HelloChrome_Auto, new(utls.Config), http.DefaultTransport, nil, &headers,
	)
}

func executeProbe(request *pb.ProbeRequest) *pb.ProbeResult {
	result := &pb.ProbeResult{ProbeId: request.GetProbeId()}
	defer func() { result.CompletedAtUnixNano = time.Now().UnixNano() }()
	if request.GetProbeId() == "" {
		result.Error = "probe_id is required"
		return result
	}
	switch target := request.GetTarget().(type) {
	case *pb.ProbeRequest_Http:
		result.Kind = pb.ProbeKind_PROBE_KIND_HTTP
		if !agentConfig.Capabilities.HTTPProbe {
			result.Error = "HTTP probe capability is disabled"
			return result
		}
		executeHTTPProbe(target.Http, result)
	case *pb.ProbeRequest_Icmp:
		result.Kind = pb.ProbeKind_PROBE_KIND_ICMP
		if !agentConfig.Capabilities.ICMPProbe {
			result.Error = "ICMP probe capability is disabled"
			return result
		}
		executeICMPProbe(target.Icmp, result)
	case *pb.ProbeRequest_Tcp:
		result.Kind = pb.ProbeKind_PROBE_KIND_TCP
		if !agentConfig.Capabilities.TCPProbe {
			result.Error = "TCP probe capability is disabled"
			return result
		}
		executeTCPProbe(target.Tcp, result)
	default:
		result.Error = "unsupported probe kind"
	}
	return result
}

func executeHTTPProbe(request *pb.HTTPProbeRequest, result *pb.ProbeResult) {
	parsed, err := url.ParseRequestURI(request.GetUrl())
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		result.Error = "HTTP probe requires an http or https URL"
		return
	}
	timeout := boundedProbeTimeout(request.GetTimeoutMs(), 30*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		result.Error = err.Error()
		return
	}
	started := time.Now()
	response, err := httpProbeClient.Do(httpRequest)
	result.DelayMs = float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		result.Error = err.Error()
		return
	}
	defer response.Body.Close()
	_, readErr := io.Copy(io.Discard, response.Body)
	detail := &pb.HTTPProbeResult{StatusCode: uint32(response.StatusCode)}
	if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
		certificate := response.TLS.PeerCertificates[0]
		detail.TlsIssuer = certificate.Issuer.CommonName
		detail.TlsExpiresAtUnix = certificate.NotAfter.Unix()
	}
	result.Detail = &pb.ProbeResult_Http{Http: detail}
	if readErr != nil {
		result.Error = readErr.Error()
		return
	}
	if response.StatusCode < 200 || response.StatusCode >= 400 {
		result.Error = response.Status
		return
	}
	if altSvc := response.Header.Get("Alt-Svc"); altSvc != "" {
		if err := validateAlternativeService(ctx, parsed, altSvc); err != nil {
			result.Error = err.Error()
			return
		}
	}
	result.Successful = true
}

func validateAlternativeService(ctx context.Context, original *url.URL, header string) error {
	services, err := altsvc.Parse(header)
	if err != nil {
		return err
	}
	originalPort := original.Port()
	if originalPort == "" {
		if original.Scheme == "https" {
			originalPort = "443"
		} else {
			originalPort = "80"
		}
	}
	for _, service := range services {
		host := service.AltAuthority.Host
		if host == "" {
			host = original.Hostname()
		}
		port := service.AltAuthority.Port
		if port == "" || (host == original.Hostname() && port == originalPort) {
			continue
		}
		alternative := "https://" + net.JoinHostPort(host, port) + "/"
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, alternative, nil)
		if err != nil {
			return err
		}
		request.Host = original.Hostname()
		client := httpProbeClient
		if strings.HasPrefix(service.ProtocolID, "h3") {
			client = http3ProbeClient
		}
		response, err := client.Do(request)
		if err != nil {
			return fmt.Errorf("alternative service: %w", err)
		}
		_, readErr := io.Copy(io.Discard, response.Body)
		closeErr := response.Body.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if response.StatusCode < 200 || response.StatusCode >= 400 {
			return errors.New(response.Status)
		}
		break
	}
	return nil
}

const maxCandidateIPs = 4

type icmpRunStats struct {
	sent     uint32
	received uint32
	avgRtt   time.Duration
}

func defaultRunICMPPinger(ipAddress string, count int, timeout time.Duration, privileged bool) (icmpRunStats, error) {
	pinger, err := ping.NewPinger(ipAddress)
	if err != nil {
		return icmpRunStats{}, err
	}
	pinger.SetLogger(ping.NoopLogger{})
	pinger.SetPrivileged(privileged)
	pinger.Count = count
	pinger.Timeout = timeout
	if err := pinger.Run(); err != nil {
		return icmpRunStats{}, err
	}
	statistics := pinger.Statistics()
	return icmpRunStats{
		sent:     uint32(statistics.PacketsSent),
		received: uint32(statistics.PacketsRecv),
		avgRtt:   statistics.AvgRtt,
	}, nil
}

func isICMPPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "access is denied") ||
		strings.Contains(msg, "not permitted")
}

func candidateBudget(remaining time.Duration, remainingCandidates int, floor time.Duration) time.Duration {
	if remainingCandidates <= 1 {
		return remaining
	}
	share := remaining / time.Duration(remainingCandidates)
	if share < floor {
		share = floor
	}
	if share > remaining {
		return remaining
	}
	return share
}

func executeICMPProbe(request *pb.ICMPProbeRequest, result *pb.ProbeResult) {
	if strings.TrimSpace(request.GetHost()) == "" {
		result.Error = "ICMP probe host is required"
		return
	}
	ipAddresses, err := lookupIPs(request.GetHost())
	if err != nil {
		result.Error = err.Error()
		return
	}
	count := request.GetCount()
	if count == 0 {
		count = 5
	}
	if count > 10 {
		count = 10
	}
	timeout := boundedProbeTimeout(request.GetTimeoutMs(), 20*time.Second)
	started := time.Now()
	deadline := started.Add(timeout)

	var (
		lastStats *icmpRunStats
		lastErr   error
	)
	for idx, ipAddress := range ipAddresses {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		budget := candidateBudget(remaining, len(ipAddresses)-idx, 2*time.Second)
		stats, runErr := runICMPPinger(ipAddress, int(count), budget, true)
		if runErr != nil && isICMPPermissionError(runErr) {
			// 无 CAP_NET_RAW / 非 root 时回退到非特权 ping socket（SOCK_DGRAM）。
			if fallbackRemaining := time.Until(deadline); fallbackRemaining > 0 {
				fallbackBudget := candidateBudget(fallbackRemaining, len(ipAddresses)-idx, 2*time.Second)
				stats, runErr = runICMPPinger(ipAddress, int(count), fallbackBudget, false)
			}
		}
		if runErr != nil {
			lastErr = runErr
			continue
		}
		statsCopy := stats
		lastStats = &statsCopy
		if stats.received > 0 {
			result.Detail = &pb.ProbeResult_Icmp{Icmp: &pb.ICMPProbeResult{
				PacketsSent: stats.sent, PacketsReceived: stats.received,
			}}
			result.DelayMs = float64(stats.avgRtt.Microseconds()) / 1000
			result.Successful = true
			return
		}
	}

	result.DelayMs = float64(time.Since(started).Microseconds()) / 1000
	if lastStats != nil {
		result.Detail = &pb.ProbeResult_Icmp{Icmp: &pb.ICMPProbeResult{
			PacketsSent: lastStats.sent, PacketsReceived: lastStats.received,
		}}
	}
	if lastErr != nil {
		result.Error = lastErr.Error()
		return
	}
	result.Error = "no ICMP reply received"
}

func executeTCPProbe(request *pb.TCPProbeRequest, result *pb.ProbeResult) {
	if strings.TrimSpace(request.GetHost()) == "" || request.GetPort() == 0 || request.GetPort() > 65535 {
		result.Error = "TCP probe requires a host and valid port"
		return
	}
	ipAddresses, err := lookupIPs(request.GetHost())
	if err != nil {
		result.Error = err.Error()
		return
	}
	timeout := boundedProbeTimeout(request.GetTimeoutMs(), 10*time.Second)
	deadline := time.Now().Add(timeout)

	var (
		lastIP    = ipAddresses[0]
		lastErr   error
		lastDelay float64
	)
	for idx, ipAddress := range ipAddresses {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		budget := candidateBudget(remaining, len(ipAddresses)-idx, time.Second)
		address := net.JoinHostPort(ipAddress, fmt.Sprint(request.GetPort()))
		dialer := net.Dialer{Timeout: budget}
		started := time.Now()
		connection, dialErr := dialer.DialContext(context.Background(), "tcp", address)
		lastDelay = float64(time.Since(started).Microseconds()) / 1000
		lastIP = ipAddress
		if dialErr == nil {
			_ = connection.Close()
			result.DelayMs = lastDelay
			result.Detail = &pb.ProbeResult_Tcp{Tcp: &pb.TCPProbeResult{ResolvedIp: ipAddress}}
			result.Successful = true
			return
		}
		lastErr = dialErr
	}
	result.DelayMs = lastDelay
	result.Detail = &pb.ProbeResult_Tcp{Tcp: &pb.TCPProbeResult{ResolvedIp: lastIP}}
	if lastErr != nil {
		result.Error = lastErr.Error()
		return
	}
	result.Error = "tcp probe timed out"
}

func boundedProbeTimeout(milliseconds uint32, fallback time.Duration) time.Duration {
	if milliseconds == 0 {
		return fallback
	}
	timeout := time.Duration(milliseconds) * time.Millisecond
	if timeout < time.Second {
		return time.Second
	}
	if timeout > time.Minute {
		return time.Minute
	}
	return timeout
}

func interleaveIPFamilies(addresses []net.IPAddr) []string {
	seen := make(map[string]struct{}, len(addresses))
	var v4, v6 []string
	for _, addr := range addresses {
		if addr.IP == nil {
			continue
		}
		ip := addr.IP.String()
		if _, exists := seen[ip]; exists {
			continue
		}
		seen[ip] = struct{}{}
		if addr.IP.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	out := make([]string, 0, min(len(v4)+len(v6), maxCandidateIPs))
	for i := 0; len(out) < maxCandidateIPs && (i < len(v4) || i < len(v6)); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
			if len(out) >= maxCandidateIPs {
				break
			}
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}

func lookupIP(hostOrIP string) (string, error) {
	ips, err := lookupIPs(hostOrIP)
	if err != nil {
		return "", err
	}
	return ips[0], nil
}

func lookupIPs(hostOrIP string) ([]string, error) {
	bare := strings.TrimSpace(hostOrIP)
	bare = strings.TrimPrefix(bare, "[")
	bare = strings.TrimSuffix(bare, "]")
	bare = strings.TrimSpace(bare)
	if bare == "" {
		return nil, errors.New("host is required")
	}
	if parsed := net.ParseIP(bare); parsed != nil {
		return []string{parsed.String()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addresses, err := lookupIPAddr(ctx, bare)
	if err != nil {
		return nil, err
	}
	candidates := interleaveIPFamilies(addresses)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("cannot resolve %s", bare)
	}
	return candidates, nil
}
