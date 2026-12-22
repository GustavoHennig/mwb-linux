package protocol

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

const testPairingKey = "TestSecurityKey!!"

// session opens an authenticated channel over a real socket, with one end
// dialing and the other accepting, and returns client and server streams.
func session(t *testing.T, clientKey, serverKey string, clientClip, serverClip, sameRole bool) (client, server *AuthStream, clientErr, serverErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		if err != nil {
			serverErr = err
			return
		}
		prefix := make([]byte, MagicSize)
		raw.SetReadDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
		if _, serverErr = io.ReadFull(raw, prefix); serverErr != nil {
			return
		}
		server, serverErr = OpenAuthenticated(raw, io.MultiReader(bytes.NewReader(prefix), raw), serverKey, sameRole, serverClip)
		if serverErr != nil {
			_ = raw.Close()
		}
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	raw.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	client, clientErr = OpenAuthenticated(raw, raw, clientKey, true, clientClip)
	<-done
	if clientErr != nil {
		_ = raw.Close()
	}
	if serr := serverErr; serr != nil && !errors.Is(serr, ErrAuthFailed) && !errors.Is(serr, ErrChannelMismatch) {
		t.Fatalf("server open: %v", serr)
	}
	return client, server, clientErr, serverErr
}

func TestAuthenticatedStream_RoundTrip(t *testing.T) {
	for _, isClipboard := range []bool{false, true} {
		client, server, cerr, serr := session(t, testPairingKey, testPairingKey, isClipboard, isClipboard, false)
		if cerr != nil || serr != nil {
			t.Fatalf("open: client=%v server=%v", cerr, serr)
		}

		payload := bytes.Repeat([]byte("mwb"), MaxPayload/3+7) // several records, last one short
		go func() {
			if _, err := client.Write(payload); err != nil {
				t.Error(err)
			}
			if err := client.CompleteWriting(); err != nil {
				t.Error(err)
			}
		}()
		got, err := io.ReadAll(server)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("clipboard=%v: round trip gave %d bytes, want %d", isClipboard, len(got), len(payload))
		}

		// The other direction is independent.
		if _, err := server.Write([]byte("reply")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "reply" {
			t.Fatalf("reply = %q, %v", buf, err)
		}
	}
}

func TestAuthenticatedStream_WrongKeyIsRejected(t *testing.T) {
	client, server, cerr, serr := session(t, testPairingKey, "WrongSecurityKey!", false, false, false)
	if client != nil || server != nil {
		t.Fatal("streams were published without matching keys")
	}
	if !errors.Is(cerr, ErrAuthFailed) || !errors.Is(serr, ErrAuthFailed) {
		t.Fatalf("errors = client %v, server %v; want ErrAuthFailed on both", cerr, serr)
	}
}

func TestAuthenticatedStream_RejectsOtherChannelAndRole(t *testing.T) {
	tests := []struct {
		name                             string
		clientClip, serverClip, sameRole bool
	}{
		{name: "control client, clipboard server", serverClip: true},
		{name: "clipboard client, control server", clientClip: true},
		{name: "two clients", sameRole: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, cerr, serr := session(t, testPairingKey, testPairingKey, tt.clientClip, tt.serverClip, tt.sameRole)
			if !errors.Is(cerr, ErrChannelMismatch) || !errors.Is(serr, ErrChannelMismatch) {
				t.Errorf("errors = client %v, server %v; want ErrChannelMismatch on both", cerr, serr)
			}
		})
	}
}

// A peer on the AES-CBC protocol answers the hello with something else; the
// dialing end must be told so it can redial in that protocol.
func TestAuthenticatedStream_OlderPeerIsUnsupportedProtocol(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		raw, _ := ln.Accept()
		if raw == nil {
			return
		}
		buf := make([]byte, HelloSize)
		_, _ = io.ReadFull(raw, buf)
		if !IsProtocolMagic(buf) {
			t.Error("hello does not start with the protocol magic")
		}
		_, _ = raw.Write([]byte("0123456789abcdef0123456789abcdef01234567"))
		raw.Close()
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	_, err = OpenAuthenticated(raw, raw, testPairingKey, true, false)
	if !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("err = %v, want ErrUnsupportedProtocol", err)
	}
}

func TestAuthenticatedStream_TamperedRecordFails(t *testing.T) {
	client, server, cerr, serr := session(t, testPairingKey, testPairingKey, false, false, false)
	if cerr != nil || serr != nil {
		t.Fatalf("open: %v %v", cerr, serr)
	}
	buf := make([]byte, 1)
	if _, err := client.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	// Corrupt the stream by appending a forged empty record with a stale
	// nonce: the sequence check must reject it instead of reporting EOF.
	_, _ = client.w.Write(make([]byte, recordHeaderSize+tagSize))
	if _, err := io.ReadFull(server, buf); err != nil || buf[0] != 42 {
		t.Fatalf("first record = %v, %v", buf, err)
	}
	if _, err := io.ReadFull(server, buf); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("forged record = %v, want an authentication failure", err)
	}
}

func TestAuthenticatedStream_EndMarkerIsEOF(t *testing.T) {
	client, server, cerr, serr := session(t, testPairingKey, testPairingKey, false, false, false)
	if cerr != nil || serr != nil {
		t.Fatalf("open: %v %v", cerr, serr)
	}
	go func() {
		_, _ = client.Write([]byte("abc"))
		_ = client.CompleteWriting()
	}()
	got, err := io.ReadAll(server)
	if err != nil || string(got) != "abc" {
		t.Fatalf("read %q, %v", got, err)
	}
	if _, err := client.Write([]byte("late")); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("write after CompleteWriting = %v, want ErrStreamClosed", err)
	}
	if err := client.CompleteWriting(); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("second CompleteWriting = %v, want ErrStreamClosed", err)
	}
}

func TestAuthenticatedStream_TransportClosesWithoutMarker(t *testing.T) {
	client, server, cerr, serr := session(t, testPairingKey, testPairingKey, false, false, false)
	if cerr != nil || serr != nil {
		t.Fatalf("open: %v %v", cerr, serr)
	}
	_ = client.w.(net.Conn).Close()
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read = %v, want io.EOF", err)
	}
}

func TestAuthenticatedStream_ConcurrentDirections(t *testing.T) {
	client, server, cerr, serr := session(t, testPairingKey, testPairingKey, false, false, false)
	if cerr != nil || serr != nil {
		t.Fatalf("open: %v %v", cerr, serr)
	}
	payload := make([]byte, 200*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, dir := range []struct {
		from *AuthStream
		to   *AuthStream
	}{{client, server}, {server, client}} {
		wg.Add(2)
		go func(from *AuthStream) {
			defer wg.Done()
			if _, err := from.Write(payload); err != nil {
				t.Error(err)
			}
			_ = from.CompleteWriting()
		}(dir.from)
		go func(to *AuthStream) {
			defer wg.Done()
			got, err := io.ReadAll(to)
			if err != nil || !bytes.Equal(got, payload) {
				t.Errorf("direction %p: got %d bytes, %v", to, len(got), err)
			}
		}(dir.to)
	}
	wg.Wait()
}
