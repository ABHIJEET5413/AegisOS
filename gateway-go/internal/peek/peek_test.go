package peek

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTailRingBufferWrapAroundAndDualWindowMultiMBIntegrity(t *testing.T) {
	// 1. O(1) TailRingBuffer wrap-around accuracy
	ring := NewTailRingBuffer(8)
	ring.Write([]byte("12345"))
	ring.Write([]byte("67890"))
	ring.Write([]byte("ABC"))
	if got := string(ring.Bytes()); got != "67890ABC" {
		t.Fatalf("ring buffer wrap-around mismatch: got %q want %q", got, "67890ABC")
	}

	// 2. Synchronous dual-window capture (136 KB <= 128 KB + 16 KB) captures head AND tail before forwarding
	payload136 := []byte(`{"pad":"` + strings.Repeat("X", 132000) + `","tail":"TRAILING_MARKER"}`)
	req136 := httptest.NewRequest(http.MethodPost, "/api/data", bytes.NewReader(payload136))
	req136.Header.Set("Content-Type", "application/json")
	res136 := DualWindowPeek(req136, DefaultHeadBytes, DefaultTailBytes, 5*1024*1024, nil)
	if !res136.FullyBuffered || !strings.Contains(res136.InspectText, "TRAILING_MARKER") {
		t.Fatalf("expected 136 KB body fully buffered with trailing marker, buffered=%v", res136.FullyBuffered)
	}
	replayed136, _ := io.ReadAll(req136.Body)
	if !bytes.Equal(replayed136, payload136) {
		t.Fatalf("136 KB replayed stream mutated")
	}

	// 3. Multi-MB (>1.5 MB) streaming upload: O(1) RAM, exact SHA-256 integrity, AND EOF tail callback captures exact tail!
	bigPayload := []byte(`{"head":"START","pad":"` + strings.Repeat("hello_stream_", 130000) + `","tail":"END_ATTACK_MARKER"}`)
	wantSum := sha256.Sum256(bigPayload)
	var seenTail string
	var seenTotal int64
	reqBig := httptest.NewRequest(http.MethodPost, "/api/upload", bytes.NewReader(bigPayload))
	reqBig.Header.Set("Content-Type", "application/json")
	resBig := DualWindowPeek(reqBig, DefaultHeadBytes, DefaultTailBytes, 5*1024*1024, func(tail []byte, total int64) {
		seenTail = string(tail)
		seenTotal = total
	})
	if resBig.FullyBuffered {
		t.Fatalf("1.5 MB upload must NOT be fully buffered in RAM!")
	}
	replayedBig, err := io.ReadAll(reqBig.Body)
	if err != nil {
		t.Fatalf("read streaming body: %v", err)
	}
	gotSum := sha256.Sum256(replayedBig)
	if hex.EncodeToString(gotSum[:]) != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("1.5 MB SHA-256 mismatch!")
	}
	if seenTotal != int64(len(bigPayload)) || !strings.Contains(seenTail, "END_ATTACK_MARKER") {
		t.Fatalf("EOF tail callback missed trailing marker: total=%d len=%d", seenTotal, len(seenTail))
	}

	// 4. Genuine binary payload (image/png) bypasses peeking completely
	binData := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	reqBin := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(binData))
	reqBin.Header.Set("Content-Type", "image/png")
	resBin := DualWindowPeek(reqBin, DefaultHeadBytes, DefaultTailBytes, 5*1024*1024, nil)
	if len(resBin.HeadBytes) != 0 || resBin.InspectText != "" {
		t.Fatalf("binary image/png should bypass peeking")
	}
	gotBin, _ := io.ReadAll(reqBin.Body)
	if !bytes.Equal(gotBin, binData) {
		t.Fatalf("binary image stream modified")
	}
}
