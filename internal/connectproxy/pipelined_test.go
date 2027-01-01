package connectproxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/michaellandi/agentgated/internal/filter"
)

// readConnectResponse reads the proxy's response to a CONNECT request and
// returns its status code.
func readConnectResponse(t *testing.T, br *bufio.Reader) int {
	t.Helper()
	tp := textproto.NewReader(br)
	statusLine, err := tp.ReadLine()
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if _, err := tp.ReadMIMEHeader(); err != nil {
		t.Fatalf("read headers: %v", err)
	}
	var proto string
	var code int
	if _, err := fmt.Sscanf(statusLine, "%s %d", &proto, &code); err != nil {
		t.Fatalf("parse status line %q: %v", statusLine, err)
	}
	return code
}

// TestConnectRelaysBytesPipelinedWithRequest covers a client that sends
// tunnel data in the same write as its CONNECT request (or immediately
// after it, before reading the 200 response). The request parser reads
// ahead, so those bytes can already be buffered by the time the tunnel
// opens; they must still reach the upstream instead of being dropped.
func TestConnectRelaysBytesPipelinedWithRequest(t *testing.T) {
	backend := echoServer(t)
	proxyAddr := startProxy(t, filter.Filter{Mode: filter.None})

	for _, size := range []int{13, 4096, 10000} {
		t.Run(fmt.Sprintf("payload_%d", size), func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()

			payload := bytes.Repeat([]byte("x"), size)
			for i := range payload {
				payload[i] = byte('a' + i%26)
			}
			req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backend, backend)
			if _, err := conn.Write(append([]byte(req), payload...)); err != nil {
				t.Fatalf("write request: %v", err)
			}

			br := bufio.NewReader(conn)
			if code := readConnectResponse(t, br); code != http.StatusOK {
				t.Fatalf("status = %d, want 200", code)
			}

			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			got := make([]byte, size)
			if _, err := io.ReadFull(br, got); err != nil {
				t.Fatalf("reading echoed payload: %v (pipelined bytes were lost)", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echoed payload differs from what was sent")
			}
		})
	}
}

// TestConnectPipelinedBytesStillHalfClose checks that wrapping the client
// connection to preserve buffered bytes keeps TCP half-close working: once
// the client shuts down its write side, the upstream must see EOF.
func TestConnectPipelinedBytesStillHalfClose(t *testing.T) {
	// Backend that reads until EOF, then replies with the byte count.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				data, _ := io.ReadAll(c)
				fmt.Fprintf(c, "got %d", len(data))
			}()
		}
	}()
	backend := ln.Addr().String()
	proxyAddr := startProxy(t, filter.Filter{Mode: filter.None})

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nhello", backend, backend)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	if code := readConnectResponse(t, br); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if _, err := conn.Write([]byte(" world")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if strings.TrimSpace(string(resp)) != "got 11" {
		t.Fatalf("backend response = %q, want %q", resp, "got 11")
	}
}
