package broker

import (
	"math"
	"testing"
	"time"
)

func TestRequestTimeout(t *testing.T) {
	tests := []struct {
		name    string
		connect time.Duration
		read    time.Duration
		proxies int
		want    time.Duration
	}{
		{
			name:    "one proxy",
			connect: 10 * time.Second,
			read:    4 * time.Second,
			proxies: 1,
			want:    (10 + 2*4) * 2 * time.Second,
		},
		{
			name:    "just below cap",
			connect: time.Second,
			read:    time.Second,
			proxies: 58, // n*(n+1) = 59*60 = 3540s
			want:    59 * 60 * time.Second,
		},
		{
			name:    "just above cap",
			connect: time.Second,
			read:    time.Second,
			proxies: 59, // n*(n+1) = 60*61 = 3660s
			want:    time.Hour,
		},
		{
			name:    "large proxy count multiplication overflow",
			connect: 10 * time.Second,
			read:    15 * time.Second,
			proxies: 1_000_000,
			want:    time.Hour,
		},
		{
			name:    "large proxy count inner overflow",
			connect: 10 * time.Second,
			read:    time.Second,
			proxies: 10_000_000_000,
			want:    time.Hour,
		},
		{
			name:    "large read timeout overflow",
			connect: 10 * time.Second,
			read:    10 * time.Hour,
			proxies: 1,
			want:    time.Hour,
		},
		{
			name:    "max int proxy count",
			connect: 10 * time.Second,
			read:    15 * time.Second,
			proxies: math.MaxInt,
			want:    time.Hour,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := requestTimeout(tc.connect, tc.read, tc.proxies)
			if got != tc.want {
				t.Fatalf("requestTimeout(%v, %v, %d) = %v, want %v",
					tc.connect, tc.read, tc.proxies, got, tc.want)
			}
			if got < 0 || got > time.Hour {
				t.Fatalf("timeout %v outside (0, %v]", got, time.Hour)
			}
		})
	}
}
