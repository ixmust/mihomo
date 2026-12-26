package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/tsubasa/crypto"
	"github.com/metacubex/mihomo/transport/tsubasa/relay"
)

var (
	errTsubasaClosed    = errors.New("tsubasa: adapter is closed")
	errTsubasaNoStreams = errors.New("tsubasa: the server does not take streams (run the server with streams enabled, e.g. tsubasa-tun -streams)")
)

// Tsubasa carries TCP and UDP through tsubasa's reliable-stream layer: the
// adapter keeps one tsubasa session to the server, opens a stream per TCP
// connection and a datagram stream per UDP flow.
type Tsubasa struct {
	*Base
	option *TsubasaOption
	addr   string
	cfg    relay.Config
	prefer C.DNSPrefer

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	client   *relay.Client
	starting chan struct{}
	startErr error
	closed   bool
}

type TsubasaOption struct {
	BasicOption
	Name     string `proxy:"name"`
	Server   string `proxy:"server"`
	Port     int    `proxy:"port"`
	Password string `proxy:"password"`
	UDP      bool   `proxy:"udp,omitempty"`

	FEC       *bool   `proxy:"fec,omitempty"`
	FECGen    int     `proxy:"fec-gen,omitempty"`
	FECMin    int     `proxy:"fec-min,omitempty"`
	FECMax    int     `proxy:"fec-max,omitempty"`
	FECTarget float64 `proxy:"fec-target,omitempty"`
	HARQ      *bool   `proxy:"harq,omitempty"`

	Obfs       bool   `proxy:"obfs,omitempty"`
	ObfsPrefix string `proxy:"obfs-prefix,omitempty"`
	Look       string `proxy:"look,omitempty"`
	SNI        string `proxy:"sni,omitempty"`

	Transport string `proxy:"transport,omitempty"`
	Paths     int    `proxy:"paths,omitempty"`
	PortRange string `proxy:"port-range,omitempty"`
	PortHop   int    `proxy:"port-hop,omitempty"`
	Hop       int    `proxy:"hop,omitempty"`

	MTU       int    `proxy:"mtu,omitempty"`
	Window    string `proxy:"window,omitempty"`
	Policy    string `proxy:"policy,omitempty"`
	Calibrate *bool  `proxy:"calibrate,omitempty"`
	PMTU      *bool  `proxy:"pmtu,omitempty"`

	Keepalive    *int  `proxy:"keepalive,omitempty"`
	Reorder      *bool `proxy:"reorder,omitempty"`
	ReorderHold  int   `proxy:"reorder-hold,omitempty"` // milliseconds
	ReorderDepth int   `proxy:"reorder-depth,omitempty"`

	CC               bool   `proxy:"cc,omitempty"`
	Autotune         int    `proxy:"autotune,omitempty"` // seconds
	StreamWindow     string `proxy:"stream-window,omitempty"`
	ConnWindow       string `proxy:"conn-window,omitempty"`
	StreamSendBuffer int    `proxy:"stream-send-buffer,omitempty"`
	NoTailRepair     bool   `proxy:"no-tail-repair,omitempty"`
}

func NewTsubasa(option TsubasaOption) (*Tsubasa, error) {
	cfg, err := buildTsubasaConfig(option)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	ctx, cancel := context.WithCancel(context.Background())
	t := &Tsubasa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tsubasa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
		addr:   addr,
		cfg:    cfg,
		prefer: option.IPVersion,
		ctx:    ctx,
		cancel: cancel,
	}
	if w := relay.ObfsWarning(option.Obfs || cfg.Look != "", addr); w != "" {
		log.Warnln("[tsubasa] %s: %s", option.Name, w)
	}
	if w := relay.FakeTCPWarning(cfg.Transport, option.Obfs, cfg.ObfsPrefix, cfg.Look, addr); w != "" {
		log.Warnln("[tsubasa] %s: %s", option.Name, w)
	}
	return t, nil
}

func buildTsubasaConfig(option TsubasaOption) (relay.Config, error) {
	if option.Server == "" {
		return relay.Config{}, errors.New("tsubasa: server is empty")
	}
	if option.Port < 1 || option.Port > 65535 {
		return relay.Config{}, fmt.Errorf("tsubasa: invalid port %d", option.Port)
	}
	if option.Password == "" {
		return relay.Config{}, errors.New("tsubasa: password is empty")
	}
	if option.DialerProxy != "" {
		return relay.Config{}, errors.New("tsubasa: dialer-proxy is not supported")
	}

	transport := strings.ToLower(strings.TrimSpace(option.Transport))
	switch transport {
	case "", "udp":
		transport = "udp"
	case "auto", "faketcp-auto":
		transport = "auto"
	case "faketcp":
	case "tcp":
		return relay.Config{}, errors.New("tsubasa: transport=tcp is not supported (it cannot carry streams)")
	default:
		return relay.Config{}, fmt.Errorf("tsubasa: bad transport %q (want udp, faketcp or auto)", option.Transport)
	}

	win, err := relay.ParseWindowIPTotal(option.Window)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: %w", err)
	}
	pol, err := relay.ParsePolicy(option.Policy)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: %w", err)
	}
	streamWindow, err := relay.ParseConnWindow(option.StreamWindow)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: stream-window: %w", err)
	}
	connWindow, err := relay.ParseConnWindow(option.ConnWindow)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: conn-window: %w", err)
	}

	mtu := option.MTU
	if mtu == 0 {
		mtu = 1452
	}
	fecGen := option.FECGen
	if fecGen == 0 {
		fecGen = 16
	}
	fecTarget := option.FECTarget
	if fecTarget == 0 {
		fecTarget = 0.001
	}

	cfg := relay.Config{
		PSK:       crypto.DerivePSK(option.Password),
		Win:       win,
		MaxWire:   mtu,
		Policy:    pol,
		Calibrate: boolOr(option.Calibrate, true),
		FEC: relay.FECConfig{
			Enabled:        boolOr(option.FEC, false),
			MaxGen:         fecGen,
			MinRedundancy:  option.FECMin,
			MaxRedundancy:  option.FECMax,
			ResidualTarget: fecTarget,
			HARQ:           boolOr(option.HARQ, true),
		},
		Measure:          option.CC || option.Autotune > 0,
		CC:               option.CC,
		Autotune:         time.Duration(option.Autotune) * time.Second,
		Obfs:             option.Obfs,
		ObfsPrefix:       strings.ToLower(strings.TrimSpace(option.ObfsPrefix)),
		Look:             strings.ToLower(strings.TrimSpace(option.Look)),
		LookName:         option.SNI,
		Transport:        transport,
		Reorder:          boolOr(option.Reorder, true),
		ReorderHold:      time.Duration(option.ReorderHold) * time.Millisecond,
		ReorderDepth:     option.ReorderDepth,
		Logger:           stdlog.New(tsubasaLogWriter{}, "", 0),
		Paths:            option.Paths,
		PortRange:        option.PortRange,
		Hop:              time.Duration(option.Hop) * time.Second,
		PortHop:          time.Duration(option.PortHop) * time.Second,
		StreamWindow:     streamWindow,
		ConnWindow:       connWindow,
		StreamSendBuffer: option.StreamSendBuffer,
		NoTailRepair:     option.NoTailRepair,
	}
	cfg.Calib.DiscoverMTU = boolOr(option.PMTU, true)
	if err := cfg.Validate(); err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: %w", err)
	}
	return cfg, nil
}

func boolOr(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

type tsubasaLogWriter struct{}

func (tsubasaLogWriter) Write(p []byte) (int, error) {
	log.Debugln("[tsubasa] %s", strings.TrimRight(string(p), "\r\n"))
	return len(p), nil
}

// tsubasaIdlePackets is the application side of a stream-only client session:
// it carries no datagrams of its own and keeps the relay loop's 1s read wait.
type tsubasaIdlePackets struct{ ctx context.Context }

func (p *tsubasaIdlePackets) ReadPacket() ([]byte, error) {
	select {
	case <-p.ctx.Done():
	case <-time.After(time.Second):
	}
	return nil, relay.ErrNoPacket
}

func (p *tsubasaIdlePackets) WritePacket([]byte) error { return nil }
func (p *tsubasaIdlePackets) Close() error             { return nil }

func (t *Tsubasa) ensureClient(ctx context.Context) (*relay.Client, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errTsubasaClosed
	}
	if t.client != nil {
		c := t.client
		t.mu.Unlock()
		return c, nil
	}
	if t.starting == nil {
		t.starting = make(chan struct{})
		go t.start(t.starting)
	}
	ch := t.starting
	t.mu.Unlock()

	select {
	case <-ch:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.client != nil {
		return t.client, nil
	}
	if t.startErr != nil {
		return nil, t.startErr
	}
	return nil, errTsubasaClosed
}

func (t *Tsubasa) start(ch chan struct{}) {
	client, err := t.buildClient()
	t.mu.Lock()
	if err == nil && t.closed {
		client = nil
		err = errTsubasaClosed
	}
	if err == nil {
		t.client = client
	} else {
		t.startErr = err
	}
	t.starting = nil
	t.mu.Unlock()
	close(ch)
}

func (t *Tsubasa) buildClient() (*relay.Client, error) {
	server, err := resolveUDPAddr(t.ctx, "udp", t.addr, t.prefer)
	if err != nil {
		return nil, fmt.Errorf("tsubasa: resolve server %s: %w", t.addr, err)
	}
	cfg := t.cfg
	cfg.Control = dialer.ControlForOptions(server.AddrPort().Addr().Unmap(), t.DialOptions()...)
	client := relay.NewPacketClient(&tsubasaIdlePackets{ctx: t.ctx}, []*net.UDPAddr{server}, cfg, t.keepalive())
	if err := client.Start(t.ctx); err != nil {
		return nil, fmt.Errorf("tsubasa: start session with %s: %w", t.addr, err)
	}
	return client, nil
}

func (t *Tsubasa) keepalive() time.Duration {
	if t.option.Keepalive == nil {
		return 15 * time.Second
	}
	return time.Duration(*t.option.Keepalive) * time.Second
}

// DialContext implements C.ProxyAdapter
func (t *Tsubasa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	client, err := t.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	if !client.StreamsAvailable() {
		return nil, errTsubasaNoStreams
	}
	target := metadata.RemoteAddress()
	c, err := client.OpenStream(target)
	if err != nil {
		if errors.Is(err, relay.ErrNoStreams) {
			return nil, errTsubasaNoStreams
		}
		return nil, fmt.Errorf("tsubasa: open stream to %s: %w", target, err)
	}
	return NewConn(c, t), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (t *Tsubasa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !t.option.UDP {
		return nil, C.ErrNotSupport
	}
	if err := t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	client, err := t.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	if !client.DatagramsAvailable() {
		return nil, errTsubasaNoStreams
	}
	target := metadata.RemoteAddress()
	flow, err := client.OpenUDP(target)
	if err != nil {
		if errors.Is(err, relay.ErrNoStreams) {
			return nil, errTsubasaNoStreams
		}
		return nil, fmt.Errorf("tsubasa: open udp flow to %s: %w", target, err)
	}
	remote := net.Addr(net.UDPAddrFromAddrPort(metadata.AddrPort()))
	pc := &tsubasaPacketConn{
		flow:   flow,
		remote: remote,
		local:  &net.UDPAddr{},
	}
	return NewPacketConn(pc, t), nil
}

// SupportUDP implements C.ProxyAdapter
func (t *Tsubasa) SupportUDP() bool {
	return t.option.UDP
}

// ProxyInfo implements C.ProxyAdapter
func (t *Tsubasa) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (t *Tsubasa) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	client := t.client
	t.client = nil
	t.mu.Unlock()
	t.cancel()
	if client != nil {
		select {
		case <-client.WireClosed():
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

type tsubasaPacketConn struct {
	flow   relay.DatagramFlow
	remote net.Addr
	local  net.Addr
}

var _ net.PacketConn = (*tsubasaPacketConn)(nil)

func (c *tsubasaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b, err := c.flow.ReadDatagram()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, b)
	if n < len(b) {
		return n, c.remote, io.ErrShortBuffer
	}
	return n, c.remote, nil
}

func (c *tsubasaPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if err := c.flow.SendDatagram(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *tsubasaPacketConn) Close() error                      { return c.flow.Close() }
func (c *tsubasaPacketConn) LocalAddr() net.Addr               { return c.local }
func (c *tsubasaPacketConn) SetDeadline(t time.Time) error     { return c.flow.SetReadDeadline(t) }
func (c *tsubasaPacketConn) SetReadDeadline(t time.Time) error { return c.flow.SetReadDeadline(t) }
func (c *tsubasaPacketConn) SetWriteDeadline(time.Time) error  { return nil }
