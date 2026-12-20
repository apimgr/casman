package server

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/casman/src/server/store"
)

type ipRequestWindow struct {
	times []time.Time
}

// IPBlockManager owns active temporary blocks and in-memory flood windows.
type IPBlockManager struct {
	db       *store.DB
	mu       sync.Mutex
	blocks   map[string]store.IPBlock
	windows  map[string]*ipRequestWindow
	reported map[string]time.Time
}

// NewIPBlockManager loads unexpired blocks from persistent storage.
func NewIPBlockManager(db *store.DB) (*IPBlockManager, error) {
	manager := &IPBlockManager{db: db, blocks: make(map[string]store.IPBlock), windows: make(map[string]*ipRequestWindow), reported: make(map[string]time.Time)}
	if db == nil {
		return manager, nil
	}
	if _, err := db.DeleteExpiredIPBlocks(context.Background(), time.Now()); err != nil {
		return nil, err
	}
	blocks, err := db.ListIPBlocks(context.Background(), time.Now())
	if err != nil {
		return nil, err
	}
	for _, block := range blocks {
		manager.blocks[block.IP] = block
	}
	return manager, nil
}

func (m *IPBlockManager) IsBlocked(ip string, now time.Time) (store.IPBlock, bool) {
	address, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return store.IPBlock{}, false
	}
	key := address.Unmap().String()
	m.mu.Lock()
	defer m.mu.Unlock()
	block, ok := m.blocks[key]
	if !ok {
		return store.IPBlock{}, false
	}
	if block.ExpiresAt != nil && !now.Before(*block.ExpiresAt) {
		delete(m.blocks, key)
		return store.IPBlock{}, false
	}
	return block, true
}

// ObserveRequest tracks each request before rate limiting, including requests
// that will later receive a 429 response.
func (m *IPBlockManager) ObserveRequest(ip, class string, classLimit, globalLimit, multiplier int, window, blockDuration time.Duration, autoBlock bool, now time.Time) (store.IPBlock, bool, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || classLimit < 1 || globalLimit < 1 || multiplier < 1 || window <= 0 {
		return store.IPBlock{}, false, nil
	}
	key := address.Unmap().String()
	if now.IsZero() {
		now = time.Now()
	}
	deadline := now.Add(-window)
	m.mu.Lock()
	defer m.mu.Unlock()
	if block, ok := m.blocks[key]; ok && (block.ExpiresAt == nil || now.Before(*block.ExpiresAt)) {
		return store.IPBlock{}, false, nil
	}
	global := m.windows[key]
	if global == nil {
		global = &ipRequestWindow{}
		m.windows[key] = global
	}
	global.times = pruneRequestTimes(global.times, deadline)
	global.times = append(global.times, now)
	classKey := key + "\x00" + class
	perClass := m.windows[classKey]
	if perClass == nil {
		perClass = &ipRequestWindow{}
		m.windows[classKey] = perClass
	}
	perClass.times = pruneRequestTimes(perClass.times, deadline)
	perClass.times = append(perClass.times, now)
	triggered := len(perClass.times) > classLimit*multiplier || len(global.times) > globalLimit*multiplier
	if last, ok := m.reported[key]; ok {
		if last.After(deadline) {
			triggered = false
		} else {
			delete(m.reported, key)
		}
	}
	if !triggered {
		return store.IPBlock{}, false, nil
	}
	m.reported[key] = now
	if !autoBlock {
		return store.IPBlock{}, true, nil
	}
	if blockDuration <= 0 {
		blockDuration = time.Hour
	}
	expires := now.Add(blockDuration).UTC()
	block := store.IPBlock{IP: key, Type: store.IPBlockTemporary, Reason: "request_flood", BlockedAt: now.UTC(), ExpiresAt: &expires, OffenseCount: 1, AutoBlocked: true}
	if m.db != nil {
		if err := m.db.UpsertIPBlock(context.Background(), block); err != nil {
			return store.IPBlock{}, true, err
		}
	}
	m.blocks[key] = block
	return block, true, nil
}

func pruneRequestTimes(times []time.Time, deadline time.Time) []time.Time {
	kept := times[:0]
	for _, stamp := range times {
		if stamp.After(deadline) {
			kept = append(kept, stamp)
		}
	}
	return kept
}

// RemoveAllowlisted deletes automatically created blocks covered by the new
// allowlist and returns them for unblocked audit events.
func (m *IPBlockManager) RemoveAllowlisted(prefixes []netip.Prefix, now time.Time) ([]store.IPBlock, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var removed []store.IPBlock
	if m.db != nil {
		var err error
		removed, err = m.db.DeleteIPBlocksMatching(context.Background(), prefixes, now)
		if err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for ip, block := range m.blocks {
		address, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		matched := false
		for _, prefix := range prefixes {
			if prefix.Contains(address) {
				matched = true
				break
			}
		}
		if matched && block.Type == store.IPBlockTemporary && block.AutoBlocked {
			delete(m.blocks, ip)
			m.deleteRequestWindows(ip)
			if m.db == nil {
				removed = append(removed, block)
			}
		}
	}
	return removed, nil
}

// CleanupExpired removes expired blocks from persistence and memory.
func (m *IPBlockManager) CleanupExpired(now time.Time) ([]store.IPBlock, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var expired []store.IPBlock
	if m.db != nil {
		blocks, err := m.db.ListExpiredIPBlocks(context.Background(), now)
		if err != nil {
			return nil, err
		}
		expired = blocks
		if _, err := m.db.DeleteExpiredIPBlocks(context.Background(), now); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for ip, block := range m.blocks {
		if block.ExpiresAt != nil && !now.Before(*block.ExpiresAt) {
			if m.db == nil {
				expired = append(expired, block)
			}
			delete(m.blocks, ip)
			m.deleteRequestWindows(ip)
		}
	}
	return expired, nil
}

func (m *IPBlockManager) deleteRequestWindows(ip string) {
	delete(m.windows, ip)
	delete(m.reported, ip)
	prefix := ip + "\x00"
	for key := range m.windows {
		if strings.HasPrefix(key, prefix) {
			delete(m.windows, key)
		}
	}
}
