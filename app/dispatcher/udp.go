package dispatcher

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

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
	handlers int
	writers  int
	closed   bool
	done     chan struct{}
}

func (d *DefaultDispatcher) udpDispatch(ctx context.Context, link *transport.Link, destination net.Destination) {
	outbounds := session.OutboundsFromContext(ctx)
	r := &udpRouter{
		d:        d,
		ctx:      ctx,
		link:     link,
		outbound: *outbounds[len(outbounds)-1],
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
	r.routes[r.outbound.OriginalTarget] = w
	r.tags[handler.Tag()] = w
	r.Unlock()
	go r.demux()
	<-r.done
}

func (r *udpRouter) demux() {
	var err error
	for err == nil {
		var mb buf.MultiBuffer
		mb, err = r.link.Reader.ReadMultiBuffer()
		for _, b := range mb {
			if b == nil {
				continue
			}
			destination := r.outbound.OriginalTarget
			if b.UDP != nil {
				destination = *b.UDP
			}
			if w := r.writer(destination, b); w != nil {
				w.WriteMultiBuffer(buf.MultiBuffer{b})
			} else {
				b.Release()
			}
		}
	}
	r.Lock()
	defer r.Unlock()
	for _, w := range r.routes {
		if errors.Is(err, io.EOF) {
			common.Close(w)
		} else {
			w.Interrupt()
		}
	}
}

func (r *udpRouter) writer(destination net.Destination, first *buf.Buffer) *pipe.Writer {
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
		if result, err := sniffDatagram(ctx, first, content.SniffingRequest.MetadataOnly); err == nil {
			content.Protocol = result.Protocol()
			r.d.overrideDestination(ctx, result, content.SniffingRequest, destination, ob)
		}
	}
	ctx, handler, detour := r.d.pickHandler(ctx, destination)
	if handler == nil {
		return nil
	}
	r.Lock()
	defer r.Unlock()
	if r.closed {
		return nil
	}
	shared := ob.Target == destination
	if w = r.tags[handler.Tag()]; w == nil || !shared {
		w = r.start(ctx, handler, detour, &destination)
		if shared {
			r.tags[handler.Tag()] = w
		}
	}
	r.routes[destination] = w
	return w
}

func sniffDatagram(ctx context.Context, datagram *buf.Buffer, metadataOnly bool) (SniffResult, error) {
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	payload := buf.NewWithSize(datagram.Len())
	payload.Write(datagram.Bytes())
	writer.WriteMultiBuffer(buf.MultiBuffer{payload})
	writer.Close()
	cReader := &cachedReader{reader: reader}
	defer cReader.Interrupt()
	return sniffer(ctx, cReader, metadataOnly, net.Network_UDP)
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
	reader, writer := pipe.New(pipe.OptionsFromContext(r.ctx)...)
	r.handlers++
	r.writers++
	go func() {
		runHandler(ctx, handler, detour, &transport.Link{Reader: reader, Writer: &udpReplyWriter{router: r, route: writer, source: source}})
		r.handlerReturned()
	}()
	return writer
}

func (r *udpRouter) handlerReturned() {
	r.Lock()
	defer r.Unlock()
	r.handlers--
	if r.handlers > 0 {
		return
	}
	select {
	case <-r.done:
	default:
		close(r.done)
	}
}

func (r *udpRouter) writerEnded(route *pipe.Writer, interrupted bool) {
	r.Lock()
	defer r.Unlock()
	common.Close(route)
	maps.DeleteFunc(r.routes, func(_ net.Destination, w *pipe.Writer) bool { return w == route })
	maps.DeleteFunc(r.tags, func(_ string, w *pipe.Writer) bool { return w == route })
	r.writers--
	if r.writers > 0 {
		return
	}
	r.closed = true
	if interrupted {
		common.Interrupt(r.link.Writer)
	} else {
		common.Close(r.link.Writer)
	}
	common.Interrupt(r.link.Reader)
}

type udpReplyWriter struct {
	router *udpRouter
	route  *pipe.Writer
	source *net.Destination
	sealed atomic.Bool
	once   sync.Once
}

func (w *udpReplyWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.source != nil {
		for _, b := range mb {
			if b.UDP == nil {
				b.UDP = new(*w.source)
			}
		}
	}
	w.router.writeMu.Lock()
	defer w.router.writeMu.Unlock()
	if w.sealed.Load() {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	return w.router.link.Writer.WriteMultiBuffer(mb)
}

func (w *udpReplyWriter) Close() error {
	w.end(false)
	return nil
}

func (w *udpReplyWriter) Interrupt() {
	w.end(true)
}

func (w *udpReplyWriter) end(interrupted bool) {
	w.sealed.Store(true)
	w.once.Do(func() { w.router.writerEnded(w.route, interrupted) })
}
