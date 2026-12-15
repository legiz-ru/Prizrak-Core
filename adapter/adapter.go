package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/convert"
	"github.com/metacubex/mihomo/common/queue"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/common/xsync"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/mmdb"
	"github.com/metacubex/mihomo/component/pingconfig"
	"github.com/metacubex/mihomo/component/smart"
	"github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
	mtls "github.com/metacubex/tls"
)

var UnifiedDelay = atomic.NewBool(false)

var (
	banStatus = map[int]bool{
		http.StatusForbidden:          true, // 403
		http.StatusMethodNotAllowed:   true, // 405
		http.StatusMisdirectedRequest: true, // 421
		http.StatusNotImplemented:     true, // 501
		http.StatusServiceUnavailable: true, // 503
		520:                           true, // Cloudflare 520
		599:                           true, // timeout
	}
)

const (
	defaultHistoriesNum = 10
)

type internalProxyState struct {
	alive   atomic.Bool
	history *queue.Queue[C.DelayHistory]
}

type Proxy struct {
	C.ProxyAdapter
	alive   atomic.Bool
	history *queue.Queue[C.DelayHistory]
	extra   xsync.Map[string, *internalProxyState]
}

// Adapter implements C.Proxy
func (p *Proxy) Adapter() C.ProxyAdapter {
	return p.ProxyAdapter
}

// AliveForTestUrl implements C.Proxy
func (p *Proxy) AliveForTestUrl(url string) bool {
	if state, ok := p.extra.Load(url); ok {
		return state.alive.Load()
	}

	return p.alive.Load()
}

// DialContext implements C.ProxyAdapter
func (p *Proxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := p.ProxyAdapter.DialContext(ctx, metadata)
	return conn, err
}

// ListenPacketContext implements C.ProxyAdapter
func (p *Proxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	pc, err := p.ProxyAdapter.ListenPacketContext(ctx, metadata)
	return pc, err
}

// DelayHistory implements C.Proxy
func (p *Proxy) DelayHistory() []C.DelayHistory {
	queueM := p.history.Copy()
	histories := []C.DelayHistory{}
	for _, item := range queueM {
		histories = append(histories, item)
	}
	return histories
}

// DelayHistoryForTestUrl implements C.Proxy
func (p *Proxy) DelayHistoryForTestUrl(url string) []C.DelayHistory {
	var queueM []C.DelayHistory

	if state, ok := p.extra.Load(url); ok {
		queueM = state.history.Copy()
	}
	histories := []C.DelayHistory{}
	for _, item := range queueM {
		histories = append(histories, item)
	}
	return histories
}

// ExtraDelayHistories return all delay histories for each test URL
// implements C.Proxy
func (p *Proxy) ExtraDelayHistories() map[string]C.ProxyState {
	histories := map[string]C.ProxyState{}

	p.extra.Range(func(k string, v *internalProxyState) bool {
		testUrl := k
		state := v

		queueM := state.history.Copy()
		var history []C.DelayHistory

		for _, item := range queueM {
			history = append(history, item)
		}

		histories[testUrl] = C.ProxyState{
			Alive:   state.alive.Load(),
			History: history,
		}
		return true
	})
	return histories
}

// LastDelayForTestUrl return last history record of the specified URL. if proxy is not alive, return the max value of uint16.
// implements C.Proxy
func (p *Proxy) LastDelayForTestUrl(url string) (delay uint16) {
	var maxDelay uint16 = 0xffff

	alive := false
	var history C.DelayHistory

	if state, ok := p.extra.Load(url); ok {
		alive = state.alive.Load()
		if profile := pingconfig.Lookup(url); profile != nil && profile.Sampling > 1 {
			// judged by the window, as AliveForTestUrl is
			_, history.Delay = pingconfig.WindowStats(state.history.Copy(), time.Now(), profile.Window())
		} else {
			history = state.history.Last()
		}
	}

	if !alive || history.Delay == 0 {
		return maxDelay
	}
	return history.Delay
}

// MarshalJSON implements C.ProxyAdapter
func (p *Proxy) MarshalJSON() ([]byte, error) {
	inner, err := p.ProxyAdapter.MarshalJSON()
	if err != nil {
		return inner, err
	}

	mapping := map[string]any{}
	_ = json.Unmarshal(inner, &mapping)
	mapping["history"] = p.DelayHistory()
	mapping["extra"] = p.ExtraDelayHistories()
	mapping["alive"] = p.alive.Load()
	mapping["name"] = p.Name()
	mapping["udp"] = p.SupportUDP()
	mapping["uot"] = p.SupportUOT()

	proxyInfo := p.ProxyInfo()
	mapping["xudp"] = proxyInfo.XUDP
	mapping["tfo"] = proxyInfo.TFO
	mapping["mptcp"] = proxyInfo.MPTCP
	mapping["smux"] = proxyInfo.SMUX
	mapping["interface"] = proxyInfo.Interface
	mapping["routing-mark"] = proxyInfo.RoutingMark
	mapping["provider-name"] = proxyInfo.ProviderName
	mapping["dialer-proxy"] = proxyInfo.DialerProxy

	return json.Marshal(mapping)
}

// URLTest get the delay for the specified URL
// implements C.Proxy
//
// When url has a ping-config profile, the delay still comes from url, and
// the profile's destination is asked after it: a node that does not answer
// there in time fails the test. With the profile's connectivity set, a
// failure while the device itself is offline is not recorded.
func (p *Proxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (t uint16, err error) {
	// marked, so that a proxy can tell the test from traffic: xdrive keeps
	// its spare sessions warm for traffic only
	ctx = C.WithHealthCheck(ctx)
	var satisfied bool
	profile := pingconfig.Lookup(url)
	// what a ping-config check found, for its log line
	var check destinationCheck

	defer func() {
		alive := err == nil
		online := false
		if (!alive || !satisfied) && profile != nil && profile.Connectivity != "" {
			if !pingconfig.Online(profile.Connectivity, func() error { return directProbe(profile.Connectivity, profile.Timeout) }) {
				log.Debugln("%s failed %s while the network is down; not recorded", p.Name(), url)
				return
			}
			online = true
		}
		passed := alive && satisfied
		record := C.DelayHistory{Time: time.Now()}
		if alive {
			record.Delay = t
		}

		p.alive.Store(alive)
		p.history.Put(record)
		if p.history.Len() > defaultHistoriesNum {
			p.history.Pop()
		}

		limit := defaultHistoriesNum
		if profile != nil {
			limit = profile.HistoryLimit(defaultHistoriesNum)
		}
		state, _ := p.extra.LoadOrStoreFn(url, func() *internalProxyState {
			return &internalProxyState{
				history: queue.New[C.DelayHistory](int64(limit)),
				alive:   atomic.NewBool(true),
			}
		})

		if !satisfied {
			record.Delay = 0
			alive = false
		}

		state.history.Put(record)
		for state.history.Len() > int64(limit) {
			state.history.Pop()
		}
		if profile != nil && profile.Sampling > 1 {
			alive, _ = pingconfig.WindowStats(state.history.Copy(), record.Time, profile.Window())
		}
		state.alive.Store(alive)
		if profile != nil {
			log.Debugln("%s", check.line(p.Name(), url, profile, err, passed, online, alive))
		}
	}()

	unifiedDelay := UnifiedDelay.Load()

	addr, err := urlToMetadata(url)
	if err != nil {
		return
	}

	start := time.Now()
	instance, err := p.DialContext(ctx, &addr)
	if err != nil {
		return
	}
	defer func() {
		_ = instance.Close()
	}()

	req, err := http.NewRequest(http.MethodHead, url, nil)
	if err != nil {
		return
	}
	req = req.WithContext(ctx)

	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return
	}

	client := probeClient(instance, tlsConfig)
	defer client.CloseIdleConnections()

	resp, err := client.Do(req)

	if err != nil {
		return
	}

	_ = resp.Body.Close()

	// the first answer's delay, which a second that does not come leaves
	// (mihomo-proxy-ros core_patches/url_test)
	elapsed := time.Since(start)
	if unifiedDelay {
		second := time.Now()
		var ignoredErr error
		var secondResp *http.Response
		secondResp, ignoredErr = client.Do(req)
		if ignoredErr == nil {
			resp = secondResp
			_ = resp.Body.Close()
			elapsed = time.Since(second)
		} else {
			if strings.HasPrefix(url, "http://") {
				log.Errorln("%s failed to get the second response from %s: %v", p.Name(), url, ignoredErr)
				log.Warnln("It is recommended to use HTTPS for provider.health-check.url and group.url to ensure better reliability. Due to some proxy providers hijacking test addresses and not being compatible with repeated HEAD requests, using HTTP may result in failed tests.")
			}
		}
	}

	if resp != nil {
		check.status = resp.StatusCode
	}
	satisfied = resp != nil && (expectedStatus == nil || expectedStatus.Check(uint16(resp.StatusCode)))
	t = uint16(elapsed / time.Millisecond)
	if t == 0 {
		// a zero delay means a failed test to callers, so report a test
		// that completed in under a millisecond as 1 ms
		t = 1
	}
	check.delay = t

	if satisfied && profile != nil && profile.AsksDestination() {
		check.asked = true
		destStart := time.Now()
		check.bytes, check.err = p.checkDestination(ctx, profile, url, client, tlsConfig)
		check.elapsed = time.Since(destStart)
		if check.err != nil {
			err = check.err
			t = 0
		}
	}
	return
}

// destinationCheck is what a ping-config check found: the url's answer and
// delay, and the answer of the profile's destination, which decides alive.
type destinationCheck struct {
	delay   uint16 // ms; 0 when the url failed
	status  int    // the url's status; 0 without an answer
	asked   bool
	bytes   int64
	elapsed time.Duration
	err     error
}

// line is the check's debug line: its outcome, the destination's answer
// that decided it, the url's delay and the node's verdict.
func (c destinationCheck) line(name, url string, profile *pingconfig.Profile, err error, passed, online, alive bool) string {
	var b strings.Builder
	if passed {
		b.WriteString("Ping-config passed")
	} else {
		b.WriteString("Ping-config failed")
	}
	fmt.Fprintf(&b, ", proxy: %s, destination: %s, ", name, c.describe(profile))
	switch {
	case passed:
		fmt.Fprintf(&b, "delay: %d ms from url %s", c.delay, url)
	case c.asked:
		fmt.Fprintf(&b, "url %s answered in %d ms", url, c.delay)
	default:
		fmt.Fprintf(&b, "url %s failed: %s", url, c.urlFailure(err))
	}
	if online {
		b.WriteString(", network is up")
	}
	fmt.Fprintf(&b, ", alive: %t", alive)
	if alive && !passed {
		b.WriteString(" by the sampling window")
	}
	return b.String()
}

// describe is the destination part of the check's line.
func (c destinationCheck) describe(profile *pingconfig.Profile) string {
	if !profile.AsksDestination() {
		return "the url itself"
	}
	ask := profile.Method + " " + profile.Destination
	switch {
	case !c.asked:
		return "not asked"
	case c.err != nil:
		return fmt.Sprintf("%s failed after %d ms: %v", ask, c.elapsed.Milliseconds(), c.err)
	case profile.Method == http.MethodGet:
		return fmt.Sprintf("%s answered %d bytes in %d ms", ask, c.bytes, c.elapsed.Milliseconds())
	default:
		return fmt.Sprintf("%s answered in %d ms", ask, c.elapsed.Milliseconds())
	}
}

// urlFailure is why the url itself failed.
func (c destinationCheck) urlFailure(err error) string {
	switch {
	case err != nil:
		return err.Error()
	case c.status != 0:
		return fmt.Sprintf("answered %d", c.status)
	default:
		return "no answer"
	}
}

// probeClient is the HTTP client of a delay test, over one dialed conn.
func probeClient(instance net.Conn, tlsConfig *mtls.Config) *http.Client {
	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return instance, nil
		},
		// from http.DefaultTransport
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsConfig,
	}

	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// checkDestination asks a ping-config profile's destination through the
// node, within the profile's timeout. On the address of url it goes over
// the test's own connection when that still carries a request, else over
// a new one.
// The size of the body read is returned for the log.
func (p *Proxy) checkDestination(ctx context.Context, profile *pingconfig.Profile, url string, client *http.Client, tlsConfig *mtls.Config) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, profile.Timeout)
	defer cancel()

	if sameAddress(url, profile.Destination) {
		answered, n, err := askDestination(ctx, client, profile)
		if answered || err == nil || ctx.Err() != nil {
			return n, err
		}
		// the connection did not carry another request: a new one
	}

	addr, err := urlToMetadata(profile.Destination)
	if err != nil {
		return 0, err
	}
	instance, err := p.DialContext(ctx, &addr)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = instance.Close()
	}()
	fresh := probeClient(instance, tlsConfig)
	defer fresh.CloseIdleConnections()
	_, n, err := askDestination(ctx, fresh, profile)
	return n, err
}

// askDestination makes the profile's request. answered is true once a
// response came, so a failure after it is the node's, not the connection's;
// n is how much of a GET's body was read.
func askDestination(ctx context.Context, client *http.Client, profile *pingconfig.Profile) (answered bool, n int64, err error) {
	req, err := http.NewRequestWithContext(ctx, profile.Method, profile.Destination, nil)
	if err != nil {
		return false, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return true, 0, fmt.Errorf("destination answered %d", resp.StatusCode)
	}
	if profile.Method == http.MethodGet {
		n, err = io.Copy(io.Discard, io.LimitReader(resp.Body, pingconfig.MaxBody))
		if err != nil {
			return true, n, fmt.Errorf("destination body after %d bytes: %w", n, err)
		}
		profile.NoteBody(n)
	}
	return true, n, nil
}

// sameAddress says whether two urls reach the same scheme, host and port.
func sameAddress(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return ua.Scheme == ub.Scheme && strings.EqualFold(ua.Hostname(), ub.Hostname()) && portOf(ua) == portOf(ub)
}

func portOf(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// directProbe asks rawURL DIRECT, past every proxy: whether the device
// itself is online.
func directProbe(rawURL string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	addr, err := urlToMetadata(rawURL)
	if err != nil {
		return err
	}
	instance, err := outbound.NewDirect().DialContext(ctx, &addr)
	if err != nil {
		return err
	}
	defer func() {
		_ = instance.Close()
	}()
	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return err
	}
	client := probeClient(instance, tlsConfig)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func NewProxy(adapter C.ProxyAdapter) *Proxy {
	return &Proxy{
		ProxyAdapter: adapter,
		history:      queue.New[C.DelayHistory](defaultHistoriesNum),
		alive:        atomic.NewBool(true),
	}
}

func urlToMetadata(rawURL string) (addr C.Metadata, err error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}

	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			err = fmt.Errorf("%s scheme not Support", rawURL)
			return
		}
	}

	err = addr.SetRemoteAddress(net.JoinHostPort(u.Hostname(), port))
	return
}

func (p *Proxy) StatusTest(ctx context.Context, rawURL string) (status uint16, ok bool, err error) {
	resp, transport, err := p.statusRequest(ctx, rawURL, nil, nil)
	if transport != nil {
		defer transport.CloseIdleConnections()
	}

	var statusCode int
	if err != nil {
		if netErr, okNet := err.(net.Error); okNet && netErr.Timeout() {
			statusCode = 599
		} else if err == context.Canceled || err == context.DeadlineExceeded {
			statusCode = 599
		} else {
			return 1, false, err
		}
	} else {
		statusCode = resp.StatusCode
		ok = !banStatus[statusCode]
		if !ok {
			if statusCode == http.StatusForbidden {
				if resp.Header.Get("Server") == "cloudflare" {
					ok = true
				}
			}
			if statusCode == 520 {
				if resp.Header.Get("Server") != "cloudflare" {
					ok = true
				}
			}
		}
		_ = resp.Body.Close()
	}

	return uint16(statusCode), ok, nil
}

// StatusProbe fetches rawURL through the proxy for the smart group's answer checks and,
// unlike StatusTest, leaves cross-host redirects unfollowed for the caller to classify.
func (p *Proxy) StatusProbe(ctx context.Context, rawURL string) (*smart.ProbeResult, error) {
	header := http.Header{}
	header.Set("Accept-Encoding", "identity")

	checkRedirect := func(req *http.Request, via []*http.Request) error {
		// only an identical host[:port] keeps following; another host would test another site
		if !sameHostPort(req.URL, via[0].URL) {
			return http.ErrUseLastResponse
		}
		return nil
	}

	resp, transport, err := p.statusRequest(ctx, rawURL, header, checkRedirect)
	if transport != nil {
		defer transport.CloseIdleConnections()
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	return &smart.ProbeResult{
		StatusCode: resp.StatusCode,
		Header:     resp.Header,
		Body:       readBodySnippet(resp.Body, smart.ProbeBodyLimit, smart.ProbeBodyWait),
	}, nil
}

// readBodySnippet never drains a streaming body; the caller closing it releases the read.
func readBodySnippet(body io.Reader, limit int, wait time.Duration) []byte {
	snippet := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(io.LimitReader(body, int64(limit)))
		snippet <- data
	}()
	select {
	case data := <-snippet:
		return data
	case <-time.After(wait):
		return nil
	}
}

// ExitProbe asks the trace endpoints through this node where its traffic lands, trying
// the fallbacks until one answers; the address serves the ASN lookup and is never returned.
func (p *Proxy) ExitProbe(ctx context.Context, wantASN bool) (*smart.ExitProbeResult, error) {
	var lastErr error
	for _, rawURL := range smart.ExitTraceURLs {
		if ctx.Err() != nil {
			break
		}
		result, err := p.exitProbe(ctx, rawURL, wantASN, false)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", rawURL, err)
			continue
		}
		return result, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, lastErr
}

func (p *Proxy) TargetExitProbe(ctx context.Context, host string, wantASN bool) (*smart.ExitProbeResult, error) {
	if host == "" {
		return nil, errors.New("empty target host")
	}
	return p.exitProbe(ctx, "https://"+host+"/cdn-cgi/trace", wantASN, true)
}

func (p *Proxy) exitProbe(ctx context.Context, rawURL string, wantASN bool, followOffHost bool) (*smart.ExitProbeResult, error) {
	header := http.Header{}
	header.Set("Accept-Encoding", "identity")

	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if sameHostPort(req.URL, via[len(via)-1].URL) {
			return nil
		}
		if followOffHost && len(via) == 1 {
			return nil
		}
		return http.ErrUseLastResponse
	}

	resp, transport, err := p.statusRequest(ctx, rawURL, header, checkRedirect)
	if transport != nil {
		defer transport.CloseIdleConnections()
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &smart.TraceUnanswerableError{Reason: fmt.Sprintf("exit trace answered %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, smart.ExitProbeBodyLimit))
	if err != nil {
		return nil, err
	}
	region, ip := smart.ParseExitAnswer(body)
	if region == "" {
		return nil, &smart.TraceUnanswerableError{Reason: "exit trace has no region"}
	}
	result := &smart.ExitProbeResult{Region: region}
	if ip.IsValid() {
		result.Key = smart.ExitKey(ip)
	}
	if wantASN && ip.IsValid() {
		// ASNInstance stops the process without a loadable database, so Verify guards it
		if path := C.Path.ASN(); path != "" && mmdb.Verify(path) {
			asn, _ := mmdb.ASNInstance().LookupASN(ip.AsSlice())
			result.ASN = asn
		}
	}
	return result, nil
}

// sameHostPort ignores an explicit default port, so a redirect that only spells out :443
// keeps being followed.
func sameHostPort(a, b *url.URL) bool {
	normalize := func(u *url.URL) string {
		port := u.Port()
		if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
			return u.Hostname()
		}
		return net.JoinHostPort(u.Hostname(), port)
	}
	return strings.EqualFold(normalize(a), normalize(b))
}

// statusRequest sends a GET through the proxy with a browser preset; the transport it
// returns (nil when the request could not be built) holds connections the caller must close.
// extraHeader overrides preset headers; checkRedirect runs after the 3-redirect limit.
func (p *Proxy) statusRequest(ctx context.Context, rawURL string, extraHeader http.Header, checkRedirect func(req *http.Request, via []*http.Request) error) (*http.Response, *http.Transport, error) {
	if _, err := urlToMetadata(rawURL); err != nil {
		return nil, nil, err
	}

	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return nil, nil, err
	}

	preset := convert.RandBrowserPreset()
	fingerprint, ok2 := tls.GetFingerprint(preset.FingerprintName)
	if !ok2 {
		return nil, nil, fmt.Errorf("failed to get TLS fingerprint: %s", preset.FingerprintName)
	}

	// Resolve the target per hop instead of pinning the one from rawURL: redirects
	// may point at another host, and every hop has to be dialed through the proxy.
	dialProxy := func(dialCtx context.Context, targetAddr string) (net.Conn, error) {
		var metadata C.Metadata
		if err := metadata.SetRemoteAddress(targetAddr); err != nil {
			return nil, err
		}
		return p.DialContext(dialCtx, &metadata)
	}

	// force ForceAttemptHTTP2 to false and use BuildWebsocketHandshakeState to custom http1.1 type for clear status code detection
	transport := &http.Transport{
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     false,
		// DialContext is required even though the probe URL is https: on a redirect to
		// a plain-http URL the Transport uses this hook, and when it is nil it silently
		// falls back to its package-level zeroDialer, which resolves through
		// net.DefaultResolver and trips the guard installed in main().
		DialContext: func(dialCtx context.Context, network, targetAddr string) (net.Conn, error) {
			return dialProxy(dialCtx, targetAddr)
		},
		DialTLSContext: func(dialCtx context.Context, network, targetAddr string) (net.Conn, error) {
			serverName, _, splitErr := net.SplitHostPort(targetAddr)
			if splitErr != nil {
				return nil, splitErr
			}
			rawConn, err := dialProxy(dialCtx, targetAddr)
			if err != nil {
				return nil, err
			}
			uCfg := tls.UConfig(tlsConfig)
			uCfg.ServerName = serverName
			uConn := tls.UClient(rawConn, uCfg, fingerprint)
			if err := tls.BuildWebsocketHandshakeState(uConn, uCfg); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			if err := uConn.HandshakeContext(dialCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return uConn, nil
		},
	}

	client := http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			if checkRedirect != nil {
				return checkRedirect(req, via)
			}
			return nil
		},
	}

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, transport, err
	}
	req = req.WithContext(ctx)
	req.Header = preset.Headers.Clone()
	for key, values := range extraHeader {
		req.Header[key] = values
	}

	resp, err := client.Do(req)
	return resp, transport, err
}
