package connectors

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage"
)

// failedOpenBackoff is how long a connector that failed to open is not retried
// (unless its stored config changes). Without it every request to a connector
// whose upstream is down re-runs discovery against that struggling upstream.
const failedOpenBackoff = 15 * time.Second

// Connector is a connector with resource version metadata.
type Connector struct {
	Type            string
	ResourceVersion string
	Connector       connector.Connector
	GrantTypes      []string
}

// ResolveFunc builds the underlying connector implementation for a stored
// connector. The server injects it so that connector construction (the local
// password DB and the connector-config registry) stays in the server package.
type ResolveFunc func(storage.Connector) (connector.Connector, error)

// openCall is an in-flight Open shared by concurrent Get calls for one id.
type openCall struct {
	done chan struct{}
	conn Connector
	err  error
}

// openFailure remembers the last failed Open for a connector.
type openFailure struct {
	err     error
	at      time.Time
	version string
}

// Cache resolves connectors from storage and keeps the opened instances in
// memory, refreshing an entry when its stored resource version changes. It is
// the sole owner of the connector map and its mutex.
type Cache struct {
	mu       sync.Mutex
	conns    map[string]Connector
	inflight map[string]*openCall
	failed   map[string]openFailure
	storage  storage.Storage
	resolve  ResolveFunc
}

// NewCache returns an empty cache backed by the given storage and resolver.
func NewCache(storage storage.Storage, resolve ResolveFunc) *Cache {
	return &Cache{
		conns:    make(map[string]Connector),
		inflight: make(map[string]*openCall),
		failed:   make(map[string]openFailure),
		storage:  storage,
		resolve:  resolve,
	}
}

// Open builds the connector for the given stored connector and records it in the
// cache, replacing any existing entry for the same ID.
func (c *Cache) Open(conn storage.Connector) (Connector, error) {
	impl, err := c.resolve(conn)
	if err != nil {
		err = fmt.Errorf("failed to open connector: %v", err)
		c.mu.Lock()
		c.failed[conn.ID] = openFailure{err: err, at: time.Now(), version: conn.ResourceVersion}
		c.mu.Unlock()
		recordOpen(conn.ID, false)
		return Connector{}, err
	}

	opened := Connector{
		Type:            conn.Type,
		ResourceVersion: conn.ResourceVersion,
		Connector:       impl,
		GrantTypes:      conn.GrantTypes,
	}

	c.mu.Lock()
	c.conns[conn.ID] = opened
	delete(c.failed, conn.ID)
	c.mu.Unlock()
	recordOpen(conn.ID, true)

	return opened, nil
}

// Set records an already-opened connector under the given id, replacing any
// existing entry. It is used to inject connectors that are not built from stored
// config (for example the built-in local connector, or mocks in tests).
func (c *Cache) Set(id string, conn Connector) {
	c.mu.Lock()
	c.conns[id] = conn
	c.mu.Unlock()
}

// Cached returns the connector currently held for id without consulting storage.
func (c *Cache) Cached(id string) (Connector, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	conn, ok := c.conns[id]
	return conn, ok
}

// Len reports the number of cached connectors.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns)
}

// Close removes the connector from the in-memory cache.
func (c *Cache) Close(id string) {
	c.mu.Lock()
	delete(c.conns, id)
	delete(c.failed, id)
	c.mu.Unlock()
}

// Get returns the connector with the given id, opening (or reopening) it when it
// is missing from the cache or its stored resource version has changed.
//
// Concurrent Gets for the same connector share one Open, and a connector that
// just failed to open is not retried until failedOpenBackoff has passed (or its
// stored config changes), so one down upstream cannot be hammered by requests.
func (c *Cache) Get(ctx context.Context, id string) (Connector, error) {
	storageConnector, err := c.storage.GetConnector(ctx, id)
	if err != nil {
		return Connector{}, fmt.Errorf("failed to get connector object from storage: %v", err)
	}

	c.mu.Lock()
	conn, ok := c.conns[id]
	if ok && storageConnector.ResourceVersion == conn.ResourceVersion {
		c.mu.Unlock()
		return conn, nil
	}

	// Not cached, or updated in storage since we last opened it.
	if f, bad := c.failed[id]; bad && f.version == storageConnector.ResourceVersion && time.Since(f.at) < failedOpenBackoff {
		c.mu.Unlock()
		return Connector{}, f.err
	}
	if call, ok := c.inflight[id]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.conn, call.err
		case <-ctx.Done():
			return Connector{}, ctx.Err()
		}
	}
	call := &openCall{done: make(chan struct{})}
	c.inflight[id] = call
	c.mu.Unlock()

	call.conn, call.err = c.Open(storageConnector)

	c.mu.Lock()
	delete(c.inflight, id)
	c.mu.Unlock()
	close(call.done)
	return call.conn, call.err
}
