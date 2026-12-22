// internal/protocol/auth.go
package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// --- PowerToys >= 0.103.3551: AuthenticatedStream (PR #52944) ---
//
// PowerToys replaced the AES-CBC streams above. Every TCP connection now opens
// with a cleartext hello that names the protocol version, the channel purpose
// and the endpoint role, plus a random challenge from each side:
//
//	"MWB\x01" | isClipboard (1 byte) | isClient (1 byte) | challenge (32 bytes)
//
// Both hellos, ordered client first, are the PBKDF2 salt, so the two
// directional AES-256-GCM keys are fresh per connection and bound to both
// challenges. Application data then travels in records:
//
//	length (2 bytes, big endian) | ciphertext (length bytes) | tag (16 bytes)
//
// The length is the record's associated data and the nonce is the record's
// sequence number, zero-extended to 12 bytes, so a record cannot be reordered,
// replayed or truncated without failing the tag. Record zero is empty on both
// sides: it proves possession of each key before anything else is sent, and an
// empty record later marks the authenticated end of a direction.
const (
	// ProtocolMagic is the version marker at the head of every stream.
	ProtocolMagic = "MWB\x01"
	// MagicSize is len(ProtocolMagic): the bytes that identify the protocol.
	MagicSize = len(ProtocolMagic)
	// HelloSize is the length of the cleartext hello.
	HelloSize = MagicSize + 2 + challengeSize
	// MaxPayload is the largest plaintext a single record carries.
	MaxPayload = 16 * 1024

	challengeSize      = 32
	recordHeaderSize   = 2
	tagSize            = 16
	nonceSize          = 12
	authKeySize        = 32
	pbkdf2IterAdjusted = 100000
)

var (
	// ErrUnsupportedProtocol means the peer's first bytes are not the
	// ProtocolMagic, so it runs PowerToys older than 0.103.3551 (or is not MWB).
	ErrUnsupportedProtocol = errors.New("peer does not speak the MWB\\x01 protocol")
	// ErrChannelMismatch means the peer's hello names another channel or role.
	ErrChannelMismatch = errors.New("peer hello names a different channel or role")
	// ErrAuthFailed means a record failed its GCM tag: the security keys differ.
	ErrAuthFailed = errors.New("peer record could not be verified")
	// ErrStreamClosed means the local side was already completed or aborted.
	ErrStreamClosed = errors.New("authenticated stream is closed")
)

// IsProtocolMagic reports whether prefix opens an AuthenticatedStream.
func IsProtocolMagic(prefix []byte) bool {
	return bytes.HasPrefix(prefix, []byte(ProtocolMagic))
}

// AuthStream is one TCP connection's authenticated channel. Reads and writes
// are each safe for concurrent use, one goroutine per direction.
type AuthStream struct {
	w     io.Writer
	r     io.Reader
	send  cipher.AEAD
	recv  cipher.AEAD
	read  sync.Mutex
	write sync.Mutex

	sendSeq, recvSeq uint32
	record           []byte // plaintext of the record being drained
	offset           int
	eof              bool // peer's end marker, or transport EOF
	wrote            bool // end marker sent
	failed           error
}

// OpenAuthenticated performs the hello exchange over w and r and returns the
// stream once both sides have confirmed their keys. isClient is the endpoint
// that dialed; isClipboard selects the clipboard channel rather than control.
func OpenAuthenticated(w io.Writer, r io.Reader, securityKey string, isClient, isClipboard bool) (*AuthStream, error) {
	if securityKey == "" {
		return nil, fmt.Errorf("pairing key is required")
	}

	local := make([]byte, HelloSize)
	copy(local, ProtocolMagic)
	local[MagicSize] = boolByte(isClipboard)
	local[MagicSize+1] = boolByte(isClient)
	if _, err := rand.Read(local[HelloSize-challengeSize:]); err != nil {
		return nil, fmt.Errorf("generate challenge: %w", err)
	}
	if _, err := w.Write(local); err != nil {
		return nil, fmt.Errorf("send hello: %w", err)
	}

	remote := make([]byte, HelloSize)
	if _, err := io.ReadFull(r, remote); err != nil {
		// The dialing end has already spoken: a peer that hangs up here did not
		// understand the hello, which is how an older PowerToys takes it.
		return nil, fmt.Errorf("%w: read peer hello: %w", ErrUnsupportedProtocol, err)
	}
	if !IsProtocolMagic(remote) {
		return nil, ErrUnsupportedProtocol
	}
	if remote[MagicSize] != local[MagicSize] || remote[MagicSize+1] != boolByte(!isClient) {
		return nil, fmt.Errorf("%w: channel=%d role=%d", ErrChannelMismatch, remote[MagicSize], remote[MagicSize+1])
	}

	// The transcript is ordered by role, not by who spoke first.
	transcript := make([]byte, 0, HelloSize*2)
	if isClient {
		transcript = append(append(transcript, local...), remote...)
	} else {
		transcript = append(append(transcript, remote...), local...)
	}
	keys, err := pbkdf2.Key(sha512.New, securityKey, transcript, pbkdf2IterAdjusted, authKeySize*2)
	if err != nil {
		return nil, fmt.Errorf("derive session keys: %w", err)
	}

	s := &AuthStream{w: w, r: r}
	if s.send, err = newGCM(keys[:authKeySize]); err != nil {
		return nil, err
	}
	if s.recv, err = newGCM(keys[authKeySize:]); err != nil {
		return nil, err
	}
	if !isClient {
		// The server sends with the second key and receives with the first.
		s.send, s.recv = s.recv, s.send
	}

	// Record zero proves each side holds its key before anything is published.
	if err := s.writeRecord(nil); err != nil {
		return nil, err
	}
	if n, err := s.readRecord(); err != nil {
		return nil, err
	} else if n != 0 {
		return nil, fmt.Errorf("expected connection confirmation, got a %d byte record", n)
	}
	s.record = nil
	return s, nil
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	return cipher.NewGCM(block)
}

func nonce(sequence uint32) []byte {
	n := make([]byte, nonceSize)
	binary.BigEndian.PutUint32(n[nonceSize-4:], sequence)
	return n
}

// writeRecord seals data as the next outbound record. A nil data is the end
// marker, which is followed by nothing.
func (s *AuthStream) writeRecord(data []byte) error {
	header := make([]byte, recordHeaderSize)
	binary.BigEndian.PutUint16(header, uint16(len(data)))
	record := s.send.Seal(header, nonce(s.sendSeq), data, header)
	s.sendSeq++
	if _, err := s.w.Write(record); err != nil {
		return s.abort(fmt.Errorf("send record: %w", err))
	}
	return nil
}

// readRecord opens the next inbound record and stores its plaintext.
// A zero length means the peer completed its direction; the transport ending
// without the marker is reported as plain EOF too, since PowerToys closes the
// control channel without one.
func (s *AuthStream) readRecord() (int, error) {
	header := make([]byte, recordHeaderSize)
	if _, err := io.ReadFull(s.r, header); err != nil {
		s.eof = true
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(header))
	if length > MaxPayload {
		return 0, s.abort(fmt.Errorf("record length %d exceeds %d", length, MaxPayload))
	}
	wire := make([]byte, length+tagSize)
	if _, err := io.ReadFull(s.r, wire); err != nil {
		s.eof = true
		return 0, err
	}
	plain, err := s.recv.Open(wire[:0], nonce(s.recvSeq), wire, header)
	s.recvSeq++
	if err != nil {
		return 0, s.abort(ErrAuthFailed)
	}
	s.record, s.offset = plain, 0
	return len(plain), nil
}

// abort records err as the stream's terminal state and closes the direction.
func (s *AuthStream) abort(err error) error {
	if s.failed == nil {
		s.failed = err
	}
	return err
}

// Read returns plaintext from the peer's records. It returns io.EOF after the
// peer's end marker, or any error that fails a record, after which the stream
// is unusable: a gap, repeat or reordering is terminal for the connection.
func (s *AuthStream) Read(p []byte) (int, error) {
	s.read.Lock()
	defer s.read.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if s.eof {
		return 0, io.EOF
	}
	if s.failed != nil {
		return 0, s.failed
	}
	if s.record == nil {
		n, err := s.readRecord()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, io.EOF
			}
			return 0, err
		}
		if n == 0 {
			s.eof = true
			s.record = nil
			return 0, io.EOF
		}
	}
	n := copy(p, s.record[s.offset:])
	s.offset += n
	if s.offset == len(s.record) {
		s.record = nil
	}
	return n, nil
}

// Write splits p into records and seals each one.
func (s *AuthStream) Write(p []byte) (int, error) {
	s.write.Lock()
	defer s.write.Unlock()
	if s.wrote || s.failed != nil {
		return 0, ErrStreamClosed
	}
	total := 0
	for len(p) > 0 {
		n := min(len(p), MaxPayload)
		if err := s.writeRecord(p[:n]); err != nil {
			return total, err
		}
		p, total = p[n:], total+n
	}
	return total, nil
}

// CompleteWriting sends the end marker. The peer only treats the direction as
// finished once it reads it; closing the socket instead is an error there.
func (s *AuthStream) CompleteWriting() error {
	s.write.Lock()
	defer s.write.Unlock()
	if s.wrote || s.failed != nil {
		return ErrStreamClosed
	}
	s.wrote = true
	return s.writeRecord(nil)
}

// ReadEnd expects nothing but the peer's end marker.
func (s *AuthStream) ReadEnd() error {
	var b [1]byte
	_, err := s.Read(b[:])
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected data after end of stream")
}
