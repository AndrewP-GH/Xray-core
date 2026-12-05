package dispatcher

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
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
	if ctx.GetTargetPort() == 53 {
		return portRoute{ctx, "dns"}, nil
	}
	return portRoute{ctx, "proxy"}, nil
}

type echoHandler struct {
	outbound.Handler
	tag        string
	stripUDP   bool
	mu         sync.Mutex
	dispatches int
}

func (h *echoHandler) Tag() string { return h.tag }

func (h *echoHandler) Dispatch(ctx context.Context, link *transport.Link) {
	h.mu.Lock()
	h.dispatches++
	h.mu.Unlock()
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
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

type tagManager struct {
	outbound.Manager
	handlers map[string]*echoHandler
}

func (m tagManager) GetHandler(tag string) outbound.Handler {
	if h, ok := m.handlers[tag]; ok {
		return h
	}
	return nil
}
func (m tagManager) GetDefaultHandler() outbound.Handler { return m.handlers["proxy"] }

func TestDispatchLinkRoutesEachUDPDestination(t *testing.T) {
	proxy, dnsOut := &echoHandler{tag: "proxy"}, &echoHandler{tag: "dns", stripUDP: true}
	d := new(DefaultDispatcher)
	common.Must(d.Init(nil, tagManager{handlers: map[string]*echoHandler{"proxy": proxy, "dns": dnsOut}}, portRouter{}, nil, nil))

	a := net.UDPDestination(net.ParseAddress("1.1.1.1"), 443)
	b := net.UDPDestination(net.ParseAddress("2.2.2.2"), 443)
	r := net.UDPDestination(net.ParseAddress("10.0.0.53"), 53)
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Tag: "in"})
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, a, &transport.Link{Reader: upReader, Writer: downWriter}) }()

	for _, p := range []struct {
		dest    net.Destination
		payload string
	}{{a, "a1"}, {b, "b1"}, {r, "r1"}, {a, "a2"}} {
		pkt := buf.New()
		pkt.WriteString(p.payload)
		pkt.UDP = &p.dest
		common.Must(upWriter.WriteMultiBuffer(buf.MultiBuffer{pkt}))
	}

	replies := map[string]*net.Destination{}
	for len(replies) < 4 {
		mb, err := downReader.ReadMultiBufferTimeout(5 * time.Second)
		if err != nil {
			t.Fatalf("replies %v: %v", replies, err)
		}
		for _, pkt := range mb {
			replies[pkt.String()] = pkt.UDP
			pkt.Release()
		}
	}
	for reply, source := range map[string]net.Destination{"proxy:a1": a, "proxy:b1": b, "dns:r1": r, "proxy:a2": a} {
		if got, ok := replies[reply]; !ok || got == nil || *got != source {
			t.Fatalf("reply %q source = %v, want %v; replies %v", reply, got, source, replies)
		}
	}

	common.Must(upWriter.Close())
	select {
	case err := <-done:
		common.Must(err)
	case <-time.After(5 * time.Second):
		t.Fatal("DispatchLink did not return after the inbound closed")
	}
	if proxy.dispatches != 1 || dnsOut.dispatches != 1 {
		t.Fatalf("dispatches proxy=%d dns=%d, want 1 and 1", proxy.dispatches, dnsOut.dispatches)
	}
}
