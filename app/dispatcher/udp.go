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
	writeMu     sync.Mutex
	d           *DefaultDispatcher
	ctx         context.Context
	link        *transport.Link
	outbound    session.Outbound
	content     *session.Content
	access      *log.AccessMessage
	routes      map[net.Destination]*pipe.Writer
	tags        map[string]*pipe.Writer
	handlers    int
	writers     int
	interrupted bool
	closed      bool
	finished    bool
	done        chan struct{}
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
	routes := slices.Collect(maps.Values(r.routes))
	r.Unlock()
	for _, w := range routes {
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
	if metadataOnly || datagram.IsEmpty() {
		return NewSniffer(ctx).SniffMetadata(ctx)
	}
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
		runHandler(ctx, handler, detour, &transport.Link{Reader: reader, Writer: &udpReplyWriter{router: r, source: source}})
		r.handlerReturned(writer)
	}()
	return writer
}

func (r *udpRouter) handlerReturned(route *pipe.Writer) {
	r.Lock()
	maps.DeleteFunc(r.routes, func(_ net.Destination, w *pipe.Writer) bool { return w == route })
	maps.DeleteFunc(r.tags, func(_ string, w *pipe.Writer) bool { return w == route })
	r.handlers--
	last := r.handlers == 0
	if last {
		r.closed = true
		close(r.done)
	}
	finish, interrupted := r.finish()
	r.Unlock()
	route.Interrupt()
	if last {
		common.Interrupt(r.link.Reader)
	}
	if finish {
		r.closeWriter(interrupted)
	}
}

func (r *udpRouter) writerEnded(interrupted bool) {
	r.Lock()
	r.writers--
	r.interrupted = interrupted
	finish, interrupted := r.finish()
	r.Unlock()
	if finish {
		r.closeWriter(interrupted)
	}
}

func (r *udpRouter) finish() (bool, bool) {
	if r.handlers > 0 || r.writers > 0 || r.finished {
		return false, false
	}
	r.finished = true
	return true, r.interrupted
}

func (r *udpRouter) closeWriter(interrupted bool) {
	if interrupted {
		common.Interrupt(r.link.Writer)
	} else {
		common.Close(r.link.Writer)
	}
}

func (r *udpRouter) interruptClosingWriter() {
	r.Lock()
	finished := r.finished
	r.Unlock()
	if finished {
		common.Interrupt(r.link.Writer)
	}
}

type udpReplyWriter struct {
	router *udpRouter
	source *net.Destination
	sealed atomic.Bool
	ended  atomic.Bool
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
	if w.ended.CompareAndSwap(false, true) {
		w.router.writerEnded(interrupted)
	} else if interrupted {
		w.router.interruptClosingWriter()
	}
}
