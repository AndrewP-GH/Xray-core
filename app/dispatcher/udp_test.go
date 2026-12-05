package dispatcher

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type portRoute struct {
	routing.Context
	tag string
}

func (r portRoute) GetOutboundGroupTags() []string { return nil }
func (r portRoute) GetOutboundTag() string         { return r.tag }
func (r portRoute) GetRuleTag() string             { return "" }

type portRouter struct{ routing.DefaultRouter }

func (portRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	switch {
	case ctx.GetProtocol() == "bittorrent":
		return portRoute{ctx, "bt"}, nil
	case ctx.GetTargetPort() == 53:
		return portRoute{ctx, "dns"}, nil
	}
	return portRoute{ctx, "proxy"}, nil
}

type echoHandler struct {
	outbound.Handler
	tag        string
	stripUDP   bool
	hold       chan struct{}
	mu         sync.Mutex
	dispatches int
	readErr    error
}

func (h *echoHandler) Tag() string { return h.tag }

func (h *echoHandler) Dispatch(ctx context.Context, link *transport.Link) {
	h.mu.Lock()
	h.dispatches++
	h.mu.Unlock()
	if h.hold != nil {
		<-h.hold
	}
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			h.mu.Lock()
			h.readErr = err
			h.mu.Unlock()
			break
		}
		for _, b := range mb {
			reply := buf.New()
			reply.WriteString(h.tag + ":" + b.String())
			if !h.stripUDP {
				reply.UDP = b.UDP
			}
			b.Release()
			if link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply}) != nil {
				break
			}
		}
	}
	common.Close(link.Writer)
	common.Interrupt(link.Reader)
}

func (h *echoHandler) result() (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dispatches, h.readErr
}

type keepWriterHandler struct{ outbound.Handler }

func (keepWriterHandler) Tag() string { return "proxy" }

func (keepWriterHandler) Dispatch(ctx context.Context, link *transport.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			return
		}
	}
}

type asyncReplyHandler struct {
	outbound.Handler
	blockedWrite chan error
}

func (asyncReplyHandler) Tag() string { return "proxy" }

func (h asyncReplyHandler) Dispatch(ctx context.Context, link *transport.Link) {
	go func() {
		mb, _ := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		first := buf.New()
		first.WriteString("first")
		common.Must(link.Writer.WriteMultiBuffer(buf.MultiBuffer{first}))
		go func() {
			time.Sleep(100 * time.Millisecond)
			common.Close(link.Writer)
		}()
		reply := buf.New()
		reply.WriteString("blocked")
		h.blockedWrite <- link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply})
	}()
}

type tagManager struct {
	outbound.Manager
	handlers map[string]outbound.Handler
}

func (m tagManager) GetHandler(tag string) outbound.Handler { return m.handlers[tag] }
func (m tagManager) GetDefaultHandler() outbound.Handler    { return m.handlers["proxy"] }

type scriptReader []buf.MultiBuffer

func (r *scriptReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(*r) == 0 {
		return buf.MultiBuffer{nil}, io.EOF
	}
	mb := (*r)[0]
	*r = (*r)[1:]
	return mb, nil
}

var (
	destA = net.UDPDestination(net.ParseAddress("1.1.1.1"), 443)
	destB = net.UDPDestination(net.ParseAddress("2.2.2.2"), 443)
	destR = net.UDPDestination(net.ParseAddress("10.0.0.53"), 53)
)

func newUDPTest(t *testing.T, handlers ...outbound.Handler) (*DefaultDispatcher, context.Context) {
	m := tagManager{handlers: map[string]outbound.Handler{}}
	for _, h := range handlers {
		m.handlers[h.Tag()] = h
	}
	d := new(DefaultDispatcher)
	common.Must(d.Init(nil, m, portRouter{}, nil, nil))
	return d, session.ContextWithInbound(t.Context(), &session.Inbound{Tag: "in"})
}

func dispatchUDP(ctx context.Context, d *DefaultDispatcher, reader buf.Reader, writer buf.Writer) chan error {
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, destA, &transport.Link{Reader: reader, Writer: writer}) }()
	return done
}

func packet(dest net.Destination, payload []byte) buf.MultiBuffer {
	b := buf.New()
	b.Write(payload)
	b.UDP = &dest
	return buf.MultiBuffer{b}
}

func readReplies(t *testing.T, reader *pipe.Reader, n int) map[string]*net.Destination {
	t.Helper()
	replies := map[string]*net.Destination{}
	for len(replies) < n {
		mb, err := reader.ReadMultiBufferTimeout(5 * time.Second)
		if err != nil {
			t.Fatalf("replies %v: %v", replies, err)
		}
		for _, b := range mb {
			replies[b.String()] = b.UDP
			b.Release()
		}
	}
	return replies
}

func waitDone(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		common.Must(err)
	case <-time.After(5 * time.Second):
		t.Fatal("DispatchLink did not return")
	}
}

func TestDispatchLinkRoutesEachUDPDestination(t *testing.T) {
	proxy, dnsOut := &echoHandler{tag: "proxy"}, &echoHandler{tag: "dns", stripUDP: true}
	d, ctx := newUDPTest(t, proxy, dnsOut)
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, upReader, downWriter)
	for _, p := range []struct {
		dest    net.Destination
		payload string
	}{{destA, "a1"}, {destB, "b1"}, {destR, "r1"}, {destA, "a2"}} {
		common.Must(upWriter.WriteMultiBuffer(packet(p.dest, []byte(p.payload))))
	}
	replies := readReplies(t, downReader, 4)
	for reply, source := range map[string]net.Destination{"proxy:a1": destA, "proxy:b1": destB, "dns:r1": destR, "proxy:a2": destA} {
		if got, ok := replies[reply]; !ok || got == nil || *got != source {
			t.Fatalf("reply %q source = %v, want %v; replies %v", reply, got, source, replies)
		}
	}
	common.Must(upWriter.Close())
	waitDone(t, done)
	if n, _ := proxy.result(); n != 1 {
		t.Fatalf("proxy dispatches = %d, want 1", n)
	}
	if n, _ := dnsOut.result(); n != 1 {
		t.Fatalf("dns dispatches = %d, want 1", n)
	}
}

func TestDispatchLinkSniffsEachUDPDestination(t *testing.T) {
	proxy, bt := &echoHandler{tag: "proxy"}, &echoHandler{tag: "bt"}
	d, ctx := newUDPTest(t, proxy, bt)
	ctx = context.WithValue(ctx, core.XrayKey(1), new(core.Instance))
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{Enabled: true}})
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, upReader, downWriter)
	utpSyn := make([]byte, 20)
	utpSyn[0] = 0x41
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	common.Must(upWriter.WriteMultiBuffer(packet(destB, utpSyn)))
	replies := readReplies(t, downReader, 2)
	common.Must(upWriter.Close())
	waitDone(t, done)
	for reply := range replies {
		if !strings.HasPrefix(reply, "proxy:a1") && !strings.HasPrefix(reply, "bt:") {
			t.Fatalf("unexpected reply %q", reply)
		}
	}
}

func TestDispatchLinkSkipsNilBufferOnUDPEOF(t *testing.T) {
	d, ctx := newUDPTest(t, &echoHandler{tag: "proxy"})
	_, downWriter := pipe.New()
	waitDone(t, dispatchUDP(ctx, d, &scriptReader{packet(destA, []byte("a1"))}, downWriter))
}

func TestDispatchLinkReturnsWhenHandlerKeepsUDPWriter(t *testing.T) {
	d, ctx := newUDPTest(t, keepWriterHandler{})
	upReader, upWriter := pipe.New()
	_, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	common.Must(upWriter.Close())
	waitDone(t, done)
}

func TestDispatchLinkUnblocksUDPReplyOnClose(t *testing.T) {
	h := asyncReplyHandler{blockedWrite: make(chan error, 1)}
	d, ctx := newUDPTest(t, h)
	upReader, upWriter := pipe.New()
	_, downWriter := pipe.New(pipe.WithSizeLimit(0))
	dispatchUDP(ctx, d, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	select {
	case <-h.blockedWrite:
	case <-time.After(5 * time.Second):
		t.Fatal("reply write stayed blocked after the handler closed its writer")
	}
}

func TestDispatchLinkInterruptsUDPRoutesOnAbort(t *testing.T) {
	proxy := &echoHandler{tag: "proxy"}
	d, ctx := newUDPTest(t, proxy)
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, upReader, downWriter)
	common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte("a1"))))
	readReplies(t, downReader, 1)
	upWriter.Interrupt()
	waitDone(t, done)
	if _, err := proxy.result(); err != io.ErrClosedPipe {
		t.Fatalf("route read error = %v, want %v", err, io.ErrClosedPipe)
	}
}

func TestDispatchLinkKeepsUDPBackpressure(t *testing.T) {
	proxy := &echoHandler{tag: "proxy", hold: make(chan struct{})}
	d, ctx := newUDPTest(t, proxy)
	ctx = policy.ContextWithBufferPolicy(ctx, policy.Buffer{PerConnection: 0})
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	done := dispatchUDP(ctx, d, upReader, downWriter)
	for _, p := range []string{"a1", "a2", "a3"} {
		common.Must(upWriter.WriteMultiBuffer(packet(destA, []byte(p))))
	}
	time.Sleep(100 * time.Millisecond)
	close(proxy.hold)
	readReplies(t, downReader, 3)
	common.Must(upWriter.Close())
	waitDone(t, done)
}
