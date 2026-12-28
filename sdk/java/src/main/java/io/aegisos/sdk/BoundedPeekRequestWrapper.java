package io.aegisos.sdk;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Streaming-safe HttpServletRequestWrapper implementing bounded Dual-Window (`128 KB head + 16 KB tail`)
 * body peeking without buffering multi-MB uploads in memory:
 *   - Genuine binary payloads stream directly untouched.
 *   - Payloads <= head + tail (144 KB) are captured in full for synchronous pre-handler inspection.
 *   - Multi-MB payloads > 144 KB replay the peeked prefix and stream all remaining bytes byte-for-byte
 *     intact to downstream Spring / Servlet controllers while tracking the last 16 KB in O(1) RAM.
 */
public final class BoundedPeekRequestWrapper extends HttpServletRequestWrapper {
    private static final Set<String> BODY_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");
    private static final String[] BINARY_PREFIXES = {
            "image/", "video/", "audio/", "font/",
            "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/wasm"
    };

    private final byte[] peekedPrefix;
    private final InputStream origStream;
    private final boolean fullyBuffered;
    private final String inspectText;
    private final TailRingBuffer tailRing;
    private final long observedContentLength;

    public BoundedPeekRequestWrapper(HttpServletRequest req, int headBytes, int tailBytes) throws IOException {
        super(req);
        String method = req.getMethod() != null ? req.getMethod().toUpperCase() : "GET";
        String ct = req.getContentType() != null ? req.getContentType().toLowerCase() : "";
        long declared = req.getContentLengthLong();

        if (!BODY_METHODS.contains(method) || isBinary(ct)) {
            this.peekedPrefix = new byte[0];
            this.origStream = null;
            this.fullyBuffered = false;
            this.inspectText = "";
            this.tailRing = null;
            this.observedContentLength = Math.max(0, declared);
            return;
        }

        boolean isMultipart = ct.contains("multipart/form-data");
        int effHead = isMultipart ? Math.min(headBytes, 32768) : headBytes;
        int syncCap = isMultipart ? effHead : effHead + Math.max(0, tailBytes);

        InputStream rawIn = req.getInputStream();
        ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.min(syncCap, 16384));
        byte[] tmp = new byte[8192];
        boolean reachedEof = false;
        while (baos.size() < syncCap + 1) {
            int want = Math.min(tmp.length, (syncCap + 1) - baos.size());
            int n = rawIn.read(tmp, 0, want);
            if (n < 0) {
                reachedEof = true;
                break;
            }
            if (n > 0) baos.write(tmp, 0, n);
        }

        byte[] captured = baos.toByteArray();
        this.peekedPrefix = captured;
        this.origStream = reachedEof ? null : rawIn;
        this.fullyBuffered = reachedEof && captured.length <= syncCap;
        this.observedContentLength = Math.max(declared, captured.length);

        if (this.fullyBuffered) {
            this.inspectText = new String(captured, StandardCharsets.UTF_8);
            this.tailRing = null;
        } else {
            int headLen = Math.min(captured.length, effHead);
            this.inspectText = new String(captured, 0, headLen, StandardCharsets.UTF_8);
            this.tailRing = (!isMultipart && tailBytes > 0) ? new TailRingBuffer(tailBytes) : null;
            if (this.tailRing != null) this.tailRing.write(captured, 0, captured.length);
        }
    }

    public static boolean isBinary(String contentType) {
        if (contentType == null || contentType.isBlank()) return false;
        String base = contentType.split(";")[0].trim().toLowerCase();
        for (String p : BINARY_PREFIXES) {
            if (base.startsWith(p)) return true;
        }
        return false;
    }

    public String getInspectText() { return inspectText; }
    public byte[] getPeekedPrefix() { return peekedPrefix; }
    public boolean isFullyBuffered() { return fullyBuffered; }
    public long getObservedContentLength() { return observedContentLength; }
    public byte[] getCapturedTailBytes() { return tailRing != null ? tailRing.toBytes() : new byte[0]; }

    @Override
    public ServletInputStream getInputStream() throws IOException {
        if (peekedPrefix.length == 0 && origStream == null && !fullyBuffered) {
            return super.getInputStream();
        }
        return new ReplayedServletInputStream(peekedPrefix, origStream, tailRing);
    }

    @Override
    public BufferedReader getReader() throws IOException {
        String enc = getCharacterEncoding() != null ? getCharacterEncoding() : StandardCharsets.UTF_8.name();
        return new BufferedReader(new InputStreamReader(getInputStream(), enc));
    }

    private static final class TailRingBuffer {
        private final byte[] buf;
        private int pos = 0;
        private boolean filled = false;

        TailRingBuffer(int cap) { this.buf = new byte[Math.max(1024, cap)]; }

        synchronized void write(byte[] src, int off, int len) {
            if (len <= 0) return;
            if (len >= buf.length) {
                System.arraycopy(src, off + len - buf.length, buf, 0, buf.length);
                pos = 0;
                filled = true;
                return;
            }
            int first = buf.length - pos;
            if (len <= first) {
                System.arraycopy(src, off, buf, pos, len);
                pos += len;
                if (pos == buf.length) { pos = 0; filled = true; }
                return;
            }
            System.arraycopy(src, off, buf, pos, first);
            int rem = len - first;
            System.arraycopy(src, off + first, buf, 0, rem);
            pos = rem;
            filled = true;
        }

        synchronized byte[] toBytes() {
            if (!filled) {
                byte[] out = new byte[pos];
                System.arraycopy(buf, 0, out, 0, pos);
                return out;
            }
            byte[] out = new byte[buf.length];
            int first = buf.length - pos;
            System.arraycopy(buf, pos, out, 0, first);
            System.arraycopy(buf, 0, out, first, pos);
            return out;
        }
    }

    private static final class ReplayedServletInputStream extends ServletInputStream {
        private final byte[] prefix;
        private int prefixPos = 0;
        private final InputStream rest;
        private final TailRingBuffer tailRing;
        private boolean eof = false;

        ReplayedServletInputStream(byte[] prefix, InputStream rest, TailRingBuffer tailRing) {
            this.prefix = prefix;
            this.rest = rest;
            this.tailRing = tailRing;
        }

        @Override
        public int read() throws IOException {
            byte[] b = new byte[1];
            int n = read(b, 0, 1);
            return n <= 0 ? -1 : (b[0] & 0xFF);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            if (prefixPos < prefix.length) {
                int take = Math.min(len, prefix.length - prefixPos);
                System.arraycopy(prefix, prefixPos, b, off, take);
                prefixPos += take;
                return take;
            }
            if (rest == null) {
                eof = true;
                return -1;
            }
            int n = rest.read(b, off, len);
            if (n < 0) {
                eof = true;
                return -1;
            }
            if (tailRing != null && n > 0) tailRing.write(b, off, n);
            return n;
        }

        @Override public boolean isFinished() { return eof; }
        @Override public boolean isReady() { return true; }
        @Override public void setReadListener(ReadListener readListener) {}
    }
}
