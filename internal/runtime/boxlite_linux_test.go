//go:build linux && cgo

package runtime

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogBufferKeepsTail(t *testing.T) {
	l := newLogBuffer(4)
	var all []byte
	for i := range 50 {
		chunk := bytes.Repeat([]byte{byte('a' + i%26)}, i%11)
		all = append(all, chunk...)
		_, _ = l.Write(chunk)
		want := all[max(0, len(all)-4):]
		if got := l.snapshot(); !bytes.Equal(got, want) {
			t.Fatalf("write %d: snapshot = %q, want %q", i, got, want)
		}
		snap, _, unsub := l.subscribe()
		unsub()
		if !bytes.Equal(snap, want) {
			t.Fatalf("write %d: subscribe = %q, want %q", i, snap, want)
		}
		if len(l.buf) > 8 {
			t.Fatalf("write %d: %d bytes kept, want at most 8", i, len(l.buf))
		}
	}
}

func TestLogBufferReportsDroppedChunks(t *testing.T) {
	l := newLogBuffer(1024)
	_, ch, unsub := l.subscribe()
	defer unsub()
	write := func(n int) {
		for range n {
			_, _ = l.Write([]byte("x"))
		}
	}
	expect := func(want string) {
		t.Helper()
		if got := string(<-ch); got != want {
			t.Fatalf("chunk = %q, want %q", got, want)
		}
	}

	write(followerBacklog + 3)
	for range followerBacklog {
		expect("x")
	}
	write(1)
	expect("[cela] dropped 3 log chunks\n")
	expect("x")

	// Chunks dropped just before the end are reported too.
	write(followerBacklog + 2)
	l.closeSubscribers()
	for range followerBacklog {
		expect("x")
	}
	expect("[cela] dropped 2 log chunks\n")
	if chunk, ok := <-ch; ok {
		t.Errorf("unexpected chunk %q after close", chunk)
	}
}

func TestCappedBuffer(t *testing.T) {
	var b cappedBuffer
	full := strings.Repeat("x", maxExecOutputBytes)
	if n, err := b.Write([]byte(full)); n != len(full) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if b.String() != full {
		t.Error("output of exactly the limit was changed")
	}
	for range 2 {
		if n, err := b.Write([]byte("more")); n != 4 || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if b.String() != full+execTruncatedMarker {
		t.Error("output over the limit was not cut and marked")
	}
}
