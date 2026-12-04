package ezserver

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"testing"
)

func TestMemoryStorage(t *testing.T) {
	ctx := context.Background()
	s := newMemoryStorage()
	data := []byte("value")
	if err := s.Store(ctx, "certs/example/key", data); err != nil {
		t.Fatal(err)
	}
	data[0] = '!'
	got, err := s.Load(ctx, "certs/example/key")
	if err != nil || string(got) != "value" {
		t.Fatalf("load: %q, %v", got, err)
	}
	got[0] = '!'
	got, _ = s.Load(ctx, "certs/example/key")
	if string(got) != "value" {
		t.Fatal("load exposed internal storage")
	}
	for _, recursive := range []bool{false, true} {
		got, err := s.List(ctx, "certs", recursive)
		want := []string{"certs/example"}
		if recursive {
			want = append(want, "certs/example/key")
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("list recursive=%v: %v, %v", recursive, got, err)
		}
	}
	info, err := s.Stat(ctx, "certs/example/key")
	if err != nil || !info.IsTerminal || info.Size != 5 || info.Modified.IsZero() {
		t.Fatalf("stat file: %+v, %v", info, err)
	}
	info, err = s.Stat(ctx, "certs/example")
	if err != nil || info.IsTerminal || !s.Exists(ctx, "certs") {
		t.Fatalf("stat directory: %+v, %v", info, err)
	}
	if err := s.Delete(ctx, "certs/exam"); err != nil || !s.Exists(ctx, "certs/example/key") {
		t.Fatal("delete matched a partial path component")
	}
	if err := s.Delete(ctx, "certs/example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, "certs/example/key"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("deleted key: %v", err)
	}
	if s.Exists(ctx, "certs") {
		t.Fatal("deleted directory still exists")
	}
}

func TestMemoryStorageLock(t *testing.T) {
	s := newMemoryStorage()
	ctx := context.Background()
	if err := s.Lock(ctx, "name"); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Lock(cancelled, "name"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled lock: %v", err)
	}
	acquired := make(chan error, 1)
	go func() { acquired <- s.Lock(ctx, "name") }()
	select {
	case err := <-acquired:
		t.Fatalf("acquired held lock: %v", err)
	default:
	}
	if err := s.Unlock(ctx, "name"); err != nil {
		t.Fatal(err)
	}
	if err := <-acquired; err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(ctx, "name"); err != nil {
		t.Fatal(err)
	}
}
