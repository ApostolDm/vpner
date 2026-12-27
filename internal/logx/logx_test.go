package logx

import (
	"strings"
	"testing"
)

func BenchmarkStreamFragments(b *testing.B) {
	w := NewStreamWriter("test", LevelDebug)
	fragment := []byte(strings.Repeat("x", 256))
	end := []byte("\n")
	for b.Loop() {
		for range 32 {
			w.Write(fragment)
		}
		w.Write(end)
	}
}

type capturedLog []Event

func (c *capturedLog) Log(level Level, message string) {
	*c = append(*c, Event{Level: LevelTag(level), Message: message})
}

func TestStreamFragments(t *testing.T) {
	defer SetSink(out)
	var got capturedLog
	SetSink(&got)
	w := NewStreamWriter("node", LevelWarn)
	for _, fragment := range []string{"[In", "fo] 100% done\r\n\n[Error]", " failed\n", strings.Repeat("x", maxStreamLine+1), "tail\nnext\n"} {
		if n, err := w.Write([]byte(fragment)); err != nil || n != len(fragment) {
			t.Fatalf("write = %d, %v", n, err)
		}
	}
	if len(got) != 4 || got[0].Level != "INFO" || got[0].Message != "[node] [Info] 100% done" ||
		got[1].Level != "ERROR" || got[1].Message != "[node] [Error] failed" ||
		!strings.HasSuffix(got[2].Message, "x [truncated]") || got[3].Message != "[node] next" {
		t.Errorf("incorrect stream messages (count %d)", len(got))
	}
}

func TestRecentEventsAreValidText(t *testing.T) {
	// Recent events are returned as protobuf strings in the Status RPC.
	defer SetSink(out)
	var got capturedLog
	SetSink(&got)
	w := NewStreamWriter("node", LevelWarn)
	_, _ = w.Write([]byte("bad byte \xff\n"))
	recent := Recent()
	if last := recent[len(recent)-1]; last.Message != "[node] bad byte �" {
		t.Fatalf("invalid text in status: %q", last.Message)
	}
}
