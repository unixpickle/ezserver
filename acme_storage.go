package ezserver

import (
	"context"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
)

// memoryStorage preserves the no-disk-cache behavior of an empty ACMECacheDir.
type memoryStorage struct {
	mu    sync.Mutex
	items map[string]memoryItem
	locks map[string]chan struct{}
}

type memoryItem struct {
	data     []byte
	modified time.Time
}

func newMemoryStorage() *memoryStorage {
	return &memoryStorage{
		items: make(map[string]memoryItem),
		locks: make(map[string]chan struct{}),
	}
}

func (s *memoryStorage) Lock(ctx context.Context, name string) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		ch, locked := s.locks[name]
		if !locked {
			s.locks[name] = make(chan struct{})
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (s *memoryStorage) Unlock(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch, ok := s.locks[name]; ok {
		delete(s.locks, name)
		close(ch)
	}
	return nil
}

func (s *memoryStorage) Store(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[key] = memoryItem{data: append([]byte(nil), value...), modified: time.Now()}
	return nil
}

func (s *memoryStorage) Load(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.items[key]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), item.data...), nil
}

func (s *memoryStorage) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.items {
		if k == key || strings.HasPrefix(k, storagePrefix(key)) {
			delete(s.items, k)
		}
	}
	return nil
}

func (s *memoryStorage) Exists(ctx context.Context, key string) bool {
	_, err := s.Stat(ctx, key)
	return err == nil
}

func (s *memoryStorage) List(_ context.Context, path string, recursive bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix := storagePrefix(path)
	keys := make(map[string]bool)
	for key := range s.items {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := strings.TrimPrefix(key, prefix)
		// Include virtual directory entries, just like FileStorage.
		for i, part := range strings.Split(rest, "/") {
			if i == 0 {
				key = prefix + part
			} else {
				key += "/" + part
			}
			keys[key] = true
			if !recursive {
				break
			}
		}
	}
	var result []string
	for key := range keys {
		result = append(result, key)
	}
	sort.Strings(result)
	return result, nil
}

func (s *memoryStorage) Stat(_ context.Context, key string) (certmagic.KeyInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if item, ok := s.items[key]; ok {
		return certmagic.KeyInfo{
			Key: key, Size: int64(len(item.data)), Modified: item.modified, IsTerminal: true,
		}, nil
	}
	for k := range s.items {
		if strings.HasPrefix(k, storagePrefix(key)) {
			return certmagic.KeyInfo{Key: key}, nil
		}
	}
	return certmagic.KeyInfo{}, fs.ErrNotExist
}

func storagePrefix(key string) string {
	if key == "" {
		return ""
	}
	return strings.TrimSuffix(key, "/") + "/"
}
