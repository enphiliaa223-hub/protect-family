package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestMemoryAllowsThenBlocks(t *testing.T) {
	l := NewMemory()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		res, err := l.Allow(ctx, "k", 3, time.Minute)
		if err != nil {
			t.Fatalf("Allow: %v", err)
		}
		if !res.Allowed {
			t.Fatalf("kali ke-%d harus diizinkan", i+1)
		}
	}
	res, err := l.Allow(ctx, "k", 3, time.Minute)
	if err != nil {
		t.Fatalf("Allow: %v", err)
	}
	if res.Allowed {
		t.Fatal("kali ke-4 harus diblokir")
	}
	if res.RetryAfter <= 0 {
		t.Fatal("RetryAfter harus > 0")
	}
}

func TestMemoryBucketIndependent(t *testing.T) {
	l := NewMemory()
	ctx := context.Background()
	res, _ := l.Allow(ctx, "a", 1, time.Minute)
	if !res.Allowed {
		t.Fatal("a pertama harus diizinkan")
	}
	res, _ = l.Allow(ctx, "b", 1, time.Minute)
	if !res.Allowed {
		t.Fatal("b tidak dipengaruhi a")
	}
	res, _ = l.Allow(ctx, "a", 1, time.Minute)
	if res.Allowed {
		t.Fatal("a kedua harus diblokir")
	}
}

func TestMemoryWindowExpires(t *testing.T) {
	l := NewMemory()
	ctx := context.Background()
	window := 30 * time.Millisecond
	res, _ := l.Allow(ctx, "k", 1, window)
	if !res.Allowed {
		t.Fatal("pertama harus diizinkan")
	}
	res, _ = l.Allow(ctx, "k", 1, window)
	if res.Allowed {
		t.Fatal("kedua harus diblokir")
	}
	time.Sleep(window)
	res, _ = l.Allow(ctx, "k", 1, window)
	if !res.Allowed {
		t.Fatal("setelah window lewat harus diizinkan lagi")
	}
}

func TestNoopAlwaysAllows(t *testing.T) {
	var n Noop
	for i := 0; i < 100; i++ {
		res, err := n.Allow(context.Background(), "k", 1, time.Minute)
		if err != nil || !res.Allowed {
			t.Fatalf("Noop harus selalu izin: %v %v", res, err)
		}
	}
}
