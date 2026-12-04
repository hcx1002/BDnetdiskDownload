package main

import (
	"net"
	"sync"
	"time"
)

const (
	maxConcurrentConns = 256
	readHeaderTimeout  = 15 * time.Second
	handshakeTimeout   = 15 * time.Second
	idleTimeout        = 90 * time.Second
	maxHeaderBytes     = 1 << 20
)

// ConnTracker keeps the set of live connections so shutdown can close them.
type ConnTracker struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func NewConnTracker() *ConnTracker {
	return &ConnTracker{conns: make(map[net.Conn]struct{})}
}

func (t *ConnTracker) Add(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.conns[c] = struct{}{}
	return true
}

func (t *ConnTracker) Remove(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

func (t *ConnTracker) CloseAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	conns := make([]net.Conn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	t.conns = make(map[net.Conn]struct{})
	t.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// LimitPool shares one connection budget and tracker across all listeners.
type LimitPool struct {
	tracker *ConnTracker
	sem     chan struct{}
}

func NewLimitPool(max int) *LimitPool {
	if max <= 0 {
		max = maxConcurrentConns
	}
	return &LimitPool{tracker: NewConnTracker(), sem: make(chan struct{}, max)}
}

func (p *LimitPool) Wrap(ln net.Listener) net.Listener {
	return &LimitListener{Listener: ln, pool: p}
}

func (p *LimitPool) CloseAll() { p.tracker.CloseAll() }

// LimitListener bounds accepted connections and tracks them for shutdown.
type LimitListener struct {
	net.Listener
	pool *LimitPool
}

func (l *LimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.pool.sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		lc := &limitConn{Conn: c, listener: l}
		if !l.pool.tracker.Add(lc) {
			<-l.pool.sem
			c.Close()
			return nil, net.ErrClosed
		}
		return lc, nil
	}
}

func (l *LimitListener) release(c net.Conn) {
	<-l.pool.sem
	l.pool.tracker.Remove(c)
}

type limitConn struct {
	net.Conn
	listener *LimitListener
	once     sync.Once
}

func (c *limitConn) Close() error {
	c.once.Do(func() { c.listener.release(c) })
	return c.Conn.Close()
}
