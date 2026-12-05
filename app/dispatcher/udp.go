package dispatcher

import (
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type udpRouter struct {
	sync.Mutex
	writeMu  sync.Mutex
	d        *DefaultDispatcher
	ctx      context.Context
	link     *transport.Link
	outbound session.Outbound
	content  *session.Content
	access   *log.AccessMessage
	routes   map[net.Destination]*pipe.Writer
	tags     map[string]*pipe.Writer
	active   int
	closed   bool
	done     chan struct{}
}

func (d *DefaultDispatcher) udpDispatch(ctx context.Context, link *transport.Link, destination net.Destination) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	r := &udpRouter{
		d:        d,
		ctx:      ctx,
		link:     link,
		outbound: *ob,
		routes:   make(map[net.Destination]*pipe.Writer),
		tags:     make(map[string]*pipe.Writer),
		done:     make(chan struct{}),
	}
	if content := session.ContentFromContext(ctx); content != nil {
		c := *content
		c.Protocol, c.Attributes = "", nil
		r.content = &c
	}
	if access := log.AccessMessageFromContext(ctx); access != nil {
		a := *access
		r.access = &a
	}
	ctx, handler, detour := d.pickHandler(ctx, destination)
	if handler == nil {
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}
	r.Lock()
	w := r.start(ctx, handler, detour, nil)
	r.routes[ob.OriginalTarget] = w
	r.tags[handler.Tag()] = w
	r.Unlock()
	go r.demux(ob.OriginalTarget)
	<-r.done
}

func (r *udpRouter) demux(first net.Destination) {
	for {
		mb, err := r.link.Reader.ReadMultiBuffer()
		if err != nil {
			break
		}
		for _, b := range mb {
			destination := first
			if b.UDP != nil {
				destination = *b.UDP
			}
			if w := r.writer(destination); w != nil {
				w.WriteMultiBuffer(buf.MultiBuffer{b})
			} else {
				b.Release()
			}
		}
	}
	r.Lock()
	defer r.Unlock()
	for _, w := range r.routes {
		if w != nil {
			common.Close(w)
		}
	}
}

func (r *udpRouter) writer(destination net.Destination) *pipe.Writer {
	r.Lock()
	w, found := r.routes[destination]
	r.Unlock()
	if found {
		return w
	}
	ctx := r.context(destination)
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if content := session.ContentFromContext(ctx); content != nil && content.SniffingRequest.Enabled {
		if result, err := NewSniffer(ctx).SniffMetadata(ctx); err == nil {
			content.Protocol = result.Protocol()
			r.d.overrideDestination(ctx, result, content.SniffingRequest, destination, ob)
		}
	}
	ctx, handler, detour := r.d.pickHandler(ctx, destination)
	r.Lock()
	defer r.Unlock()
	if r.closed {
		return nil
	}
	if handler != nil {
		shared := ob.Target == destination
		if w = r.tags[handler.Tag()]; w == nil || !shared {
			w = r.start(ctx, handler, detour, &destination)
			if shared {
				r.tags[handler.Tag()] = w
			}
		}
	}
	r.routes[destination] = w
	return w
}

func (r *udpRouter) context(destination net.Destination) context.Context {
	outbounds := slices.Clone(session.OutboundsFromContext(r.ctx))
	ob := r.outbound
	ob.OriginalTarget, ob.Target, ob.RouteTarget = destination, destination, net.Destination{}
	outbounds[len(outbounds)-1] = &ob
	ctx := session.ContextWithOutbounds(r.ctx, outbounds)
	if r.content != nil {
		c := *r.content
		ctx = session.ContextWithContent(ctx, &c)
	}
	if r.access != nil {
		a := *r.access
		a.To = destination
		ctx = log.ContextWithAccessMessage(ctx, &a)
	}
	return ctx
}

func (r *udpRouter) start(ctx context.Context, handler outbound.Handler, detour string, source *net.Destination) *pipe.Writer {
	reader, writer := pipe.New(pipe.DiscardOverflow(), pipe.WithSizeLimit(16*1024))
	r.active++
	go func() {
		runHandler(ctx, handler, detour, &transport.Link{Reader: reader, Writer: &udpReplyWriter{router: r, source: source}})
		r.stop(writer)
	}()
	return writer
}

func (r *udpRouter) stop(w *pipe.Writer) {
	r.Lock()
	defer r.Unlock()
	common.Close(w)
	maps.DeleteFunc(r.routes, func(_ net.Destination, v *pipe.Writer) bool { return v == w })
	maps.DeleteFunc(r.tags, func(_ string, v *pipe.Writer) bool { return v == w })
	r.active--
	if r.active == 0 {
		r.closed = true
		common.Close(r.link.Writer)
		common.Interrupt(r.link.Reader)
		close(r.done)
	}
}

type udpReplyWriter struct {
	router *udpRouter
	source *net.Destination
}

func (w *udpReplyWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.source != nil {
		for _, b := range mb {
			if b.UDP == nil {
				source := *w.source
				b.UDP = &source
			}
		}
	}
	w.router.writeMu.Lock()
	defer w.router.writeMu.Unlock()
	return w.router.link.Writer.WriteMultiBuffer(mb)
}
