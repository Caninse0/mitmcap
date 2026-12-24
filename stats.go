package main

import "sync/atomic"

type counter struct{ v atomic.Int64 }

func (c *counter) Inc()        { c.v.Add(1) }
func (c *counter) Add(n int64) { c.v.Add(n) }
func (c *counter) Load() int64 { return c.v.Load() }
func (c *counter) Dec()        { c.v.Add(-1) }

type proxyStats struct {
	tlsPeekTotal   counter
	tlsPeekErr     counter
	tlsTermTotal   counter
	tunnelConns    counter
	tunnelDialFail counter
	echBypass      counter
	overloadBypass counter
	mitmConns      counter // gauge
	tlsDialOrigDst counter
	injectTotal    counter
}
