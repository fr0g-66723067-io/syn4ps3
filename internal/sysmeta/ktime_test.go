package sysmeta

import (
	"testing"
	"time"
)

func TestKtimeToWallTimeZeroIsNow(t *testing.T) {
	before := time.Now().UTC()
	got := KtimeToWallTime(0)
	after := time.Now().UTC()
	if got.Before(before.Add(-time.Second)) || got.After(after.Add(time.Second)) {
		t.Fatalf("KtimeToWallTime(0) = %v, want near now (%v..%v)", got, before, after)
	}
	if got.Location() != time.UTC {
		t.Fatalf("KtimeToWallTime(0) location = %v, want UTC", got.Location())
	}
}

func TestKtimeToWallTimeUnixPassthrough(t *testing.T) {
	want := time.Date(2026, 12, 15, 10, 20, 30, 123456789, time.UTC)
	ns := uint64(want.UnixNano())
	if got := KtimeToWallTime(ns); !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("KtimeToWallTime(unix ns) = %v, want %v", got, want)
	}
}

func TestKtimeToWallTimeWithBootMonotonic(t *testing.T) {
	boot := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	ktimeNS := uint64(5 * time.Second)
	got := KtimeToWallTimeWithBoot(ktimeNS, boot)
	want := boot.Add(5 * time.Second)
	if !got.Equal(want) {
		t.Fatalf("KtimeToWallTimeWithBoot = %v, want %v", got, want)
	}
	if got.Year() == 1970 {
		t.Fatalf("monotonic timestamp rendered as 1970: %v", got)
	}
}

func TestKtimeToWallTimeMonotonicNotEpoch(t *testing.T) {
	got := KtimeToWallTime(uint64(10 * time.Minute))
	if got.Year() < 2020 {
		t.Fatalf("KtimeToWallTime(10m) = %v, want a recent wall-clock year", got)
	}
	if got.Location() != time.UTC {
		t.Fatalf("KtimeToWallTime location = %v, want UTC", got.Location())
	}
}
