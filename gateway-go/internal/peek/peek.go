package peek

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
)

const (
	DefaultHeadBytes = 131072 // 128 KB head inspection window
	DefaultTailBytes = 16384  // 16 KB tail inspection window
)

var binaryContentPrefixes = []string{
	"image/",
	"video/",
	"audio/",
	"font/",
	"application/octet-stream",
	"application/pdf",
	"application/zip",
	"application/gzip",
	"application/x-gzip",
	"application/wasm",
}

// IsBinaryContentType returns true for genuine binary uploads that must stream untouched.
func IsBinaryContentType(ct string) bool {
	base := strings.TrimSpace(strings.Split(strings.ToLower(ct), ";")[0])
	if base == "" {
		return false
	}
	for _, p := range binaryContentPrefixes {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	return false
}

// IsInspectableContentType returns true for text, JSON, XML, form, GraphQL, gRPC, and multipart bodies.
func IsInspectableContentType(ct string) bool {
	if ct == "" {
		return true
	}
	base := strings.TrimSpace(strings.Split(strings.ToLower(ct), ";")[0])
	if IsBinaryContentType(base) {
		return false
	}
	return strings.HasPrefix(base, "text/") ||
		base == "application/json" ||
		base == "application/x-www-form-urlencoded" ||
		base == "application/xml" ||
		base == "application/graphql" ||
		base == "application/javascript" ||
		base == "application/ld+json" ||
		base == "multipart/form-data" ||
		strings.HasPrefix(base, "application/grpc") ||
		strings.HasSuffix(base, "+json") ||
		strings.HasSuffix(base, "+xml")
}

// TailRingBuffer maintains the trailing N bytes of a stream in strictly O(1) RAM.
type TailRingBuffer struct {
	mu      sync.Mutex
	buf     []byte
	cap     int
	pos     int
	filled  bool
	written int64
}

// NewTailRingBuffer allocates a bounded ring buffer of `capacity` bytes.
func NewTailRingBuffer(capacity int) *TailRingBuffer {
	if capacity <= 0 {
		capacity = DefaultTailBytes
	}
	return &TailRingBuffer{
		buf: make([]byte, capacity),
		cap: capacity,
	}
}

// Write appends bytes into the circular buffer without growing memory beyond `cap`.
func (t *TailRingBuffer) Write(p []byte) {
	if len(p) == 0 || t.cap <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.written += int64(len(p))
	if len(p) >= t.cap {
		copy(t.buf, p[len(p)-t.cap:])
		t.pos = 0
		t.filled = true
		return
	}
	first := t.cap - t.pos
	if len(p) <= first {
		copy(t.buf[t.pos:], p)
		t.pos += len(p)
		if t.pos == t.cap {
			t.pos = 0
			t.filled = true
		}
		return
	}
	copy(t.buf[t.pos:], p[:first])
	rem := len(p) - first
	copy(t.buf[0:], p[first:])
	t.pos = rem
	t.filled = true
}

// Bytes returns the exact trailing bytes in chronological order.
func (t *TailRingBuffer) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.filled {
		out := make([]byte, t.pos)
		copy(out, t.buf[:t.pos])
		return out
	}
	out := make([]byte, t.cap)
	first := copy(out, t.buf[t.pos:])
	copy(out[first:], t.buf[:t.pos])
	return out
}

// DualWindowResult holds the bounded inspection slices and streaming tail tracker.
type DualWindowResult struct {
	HeadBytes       []byte
	TailBytes       []byte // Populated synchronously when total body <= HeadLimit+TailLimit
	InspectText     string // Combined Head (+ separator + Tail when present) for Layer 1 / Engine inspect
	FullyBuffered   bool   // True when entire body fit within HeadLimit+TailLimit (<= 144 KB)
	TailRing        *TailRingBuffer
	BytesObserved   int64
	ContentLength   int64
	ExceedsMaxBytes bool
}

type streamingTeeReadCloser struct {
	reader   io.Reader
	closer   io.Closer
	tailRing *TailRingBuffer
	maxBytes int64
	seen     int64
	mu       sync.Mutex
	onEOF    func(tail []byte, totalBytes int64)
	eofFired bool
}

func (s *streamingTeeReadCloser) Read(p []byte) (int, error) {
	n, err := s.reader.Read(p)
	if n > 0 {
		s.mu.Lock()
		s.seen += int64(n)
		seenNow := s.seen
		s.mu.Unlock()
		if s.maxBytes > 0 && seenNow > s.maxBytes {
			return n, ErrPayloadTooLarge
		}
		if s.tailRing != nil {
			s.tailRing.Write(p[:n])
		}
	}
	if err == io.EOF {
		s.fireEOF()
	}
	return n, err
}

func (s *streamingTeeReadCloser) fireEOF() {
	s.mu.Lock()
	if s.eofFired {
		s.mu.Unlock()
		return
	}
	s.eofFired = true
	seen := s.seen
	cb := s.onEOF
	s.mu.Unlock()
	if cb != nil && s.tailRing != nil {
		cb(s.tailRing.Bytes(), seen)
	}
}

func (s *streamingTeeReadCloser) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}

// ErrPayloadTooLarge signals body exceeded configured MaxBodyBytes while streaming.
var ErrPayloadTooLarge = io.ErrShortBuffer

// DualWindowPeek performs O(1)-RAM bounded head (128 KB) + tail (16 KB) inspection on `r.Body`:
//   - Genuine binary payloads stream straight through untouched.
//   - Payloads <= headBytes + tailBytes (e.g., 128 KB - 144 KB padded attacks!) are captured
//     completely in <= 144 KB RAM so BOTH head and trailing bytes are inspected synchronously
//     before forwarding a single byte upstream!
//   - Multi-MB payloads > 144 KB peek only the 128 KB head synchronously, then stream remaining
//     bytes directly to upstream while updating a 16 KB circular TailRingBuffer in O(1) RAM;
//     when streaming finishes, `onStreamingTail` receives the exact last 16 KB!
func DualWindowPeek(
	r *http.Request,
	headBytes int,
	tailBytes int,
	maxBodyBytes int64,
	onStreamingTail func(tail []byte, totalBytes int64),
) DualWindowResult {
	res := DualWindowResult{ContentLength: r.ContentLength}
	if r.Body == nil || (r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete) {
		return res
	}
	if maxBodyBytes > 0 && r.ContentLength > maxBodyBytes {
		res.ExceedsMaxBytes = true
		return res
	}
	ct := r.Header.Get("Content-Type")
	if !IsInspectableContentType(ct) {
		return res
	}
	if headBytes <= 0 {
		headBytes = DefaultHeadBytes
	}
	if tailBytes <= 0 {
		tailBytes = DefaultTailBytes
	}

	effHead := headBytes
	syncCap := effHead + tailBytes

	origBody := r.Body
	// Read at most syncCap + 1 bytes to know with 100% certainty whether EOF was reached within 144 KB
	probeBuf, err := io.ReadAll(io.LimitReader(origBody, int64(syncCap+1)))
	if err != nil && len(probeBuf) == 0 {
		return res
	}
	if maxBodyBytes > 0 && int64(len(probeBuf)) > maxBodyBytes {
		res.ExceedsMaxBytes = true
		return res
	}

	if len(probeBuf) <= syncCap {
		// Entire payload fit within bounded 144 KB window!
		res.FullyBuffered = true
		res.BytesObserved = int64(len(probeBuf))
		if res.ContentLength < res.BytesObserved {
			res.ContentLength = res.BytesObserved
		}
		if len(probeBuf) <= effHead {
			res.HeadBytes = probeBuf
			res.InspectText = string(probeBuf)
		} else {
			res.HeadBytes = probeBuf[:effHead]
			res.TailBytes = probeBuf[effHead:]
			res.InspectText = string(probeBuf)
		}
		r.Body = &streamingTeeReadCloser{
			reader: bytes.NewReader(probeBuf),
			closer: origBody,
		}
		return res
	}

	// Multi-MB stream (> 144 KB): keep ONLY 128 KB head + 16 KB rolling tail ring in RAM!
	res.FullyBuffered = false
	res.BytesObserved = int64(len(probeBuf))
	if res.ContentLength < res.BytesObserved {
		res.ContentLength = res.BytesObserved
	}
	res.HeadBytes = probeBuf[:effHead]
	res.InspectText = string(probeBuf[:effHead])

	ring := NewTailRingBuffer(tailBytes)
	res.TailRing = ring

	// Replay probeBuf followed by remaining origBody stream, feeding every byte through TailRingBuffer
	chained := io.MultiReader(bytes.NewReader(probeBuf), origBody)
	r.Body = &streamingTeeReadCloser{
		reader:   chained,
		closer:   origBody,
		tailRing: ring,
		maxBytes: maxBodyBytes,
		onEOF:    onStreamingTail,
	}
	return res
}
