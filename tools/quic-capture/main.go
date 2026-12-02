// quic-capture records the HTTP/3 fingerprint of QUIC clients for curl_impersonate.
//
// It serves HTTP/3 on a UDP address and prints "ready" once listening, then one JSON line
// per connection: the QUIC ClientHello (decrypted from the client's Initial packets), the
// connection ID lengths, the first packet number, the client's SETTINGS in wire order and
// the request headers in wire order. Each response is a page that reloads itself until the
// path has been seen -connections times; every connection is closed after one request so
// the next load opens a new one. Responses clear the client's Alt-Svc cache, so a client that
// switched to HTTP/3 through the TCP capture's Alt-Svc header returns to TCP on reload and
// the two transports alternate until both have enough connections.
package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
)

// QUIC v1 initial salt (RFC 9001 section 5.2).
var initialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

const (
	frameData     = 0x00
	frameHeaders  = 0x01
	frameSettings = 0x04
	frameGoaway   = 0x07
	streamControl = 0x00
	h3NoError     = 0x100
)

type record struct {
	Path         string      `json:"path"`
	ClientHello  string      `json:"client_hello"`
	DCIDLength   int         `json:"dcid_length"`
	SCIDLength   int         `json:"scid_length"`
	PacketNumber int64       `json:"packet_number"`
	Settings     [][2]uint64 `json:"settings"`
	Headers      [][2]string `json:"headers"`
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "UDP address to serve HTTP/3 on")
	certFile := flag.String("cert", "", "PEM certificate chain")
	keyFile := flag.String("key", "", "PEM private key")
	connections := flag.Int("connections", 2, "connections to capture per path")
	flag.Parse()
	// The recorder wraps the UDP socket, so quic-go cannot tune its buffers; that is harmless here.
	os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	if *certFile == "" || *keyFile == "" {
		fmt.Fprintln(os.Stderr, "usage: quic-capture -cert FILE -key FILE [-listen ADDR] [-connections N]")
		os.Exit(2)
	}
	if err := run(*listen, *certFile, *keyFile, *connections); err != nil {
		fmt.Fprintln(os.Stderr, "quic-capture:", err)
		os.Exit(1)
	}
}

func run(listen, certFile, keyFile string, connections int) error {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	recorder := &recorder{PacketConn: udp, clients: map[string]*client{}}
	tlsConfig := &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             []string{"h3"},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	listener, err := quic.Listen(recorder, tlsConfig, &quic.Config{MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		return err
	}
	server := &server{recorder: recorder, connections: connections, seen: map[string]int{}}
	fmt.Println("ready")
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return err
		}
		go server.handle(conn)
	}
}

// recorder passes datagrams to quic-go and decrypts the client Initial packets on the way.
type recorder struct {
	net.PacketConn
	mu      sync.Mutex
	clients map[string]*client
}

type client struct {
	aead         cipher.AEAD
	iv           []byte
	hp           cipher.Block
	dcidLength   int
	scidLength   int
	packetNumber int64
	crypto       []byte
	filled       []bool
	hello        []byte
}

func (r *recorder) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := r.PacketConn.ReadFrom(p)
	if err == nil {
		r.inspect(addr.String(), append([]byte(nil), p[:n]...))
	}
	return n, addr, err
}

// take returns the captured ClientHello state of *addr* and forgets it.
func (r *recorder) take(addr string) *client {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.clients[addr]
	delete(r.clients, addr)
	return c
}

func (r *recorder) inspect(addr string, datagram []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(datagram) > 7 && datagram[0]&0x80 != 0 {
		if binary.BigEndian.Uint32(datagram[1:5]) != 1 {
			return
		}
		initial := (datagram[0]>>4)&3 == 0
		pos := 5
		dcidLength := int(datagram[pos])
		pos++
		if pos+dcidLength+1 > len(datagram) {
			return
		}
		dcid := datagram[pos : pos+dcidLength]
		pos += dcidLength
		scidLength := int(datagram[pos])
		pos += 1 + scidLength
		if initial {
			token, size := varint(datagram[min(pos, len(datagram)):])
			if size == 0 {
				return
			}
			pos += size + int(token)
		}
		length, size := varint(datagram[min(pos, len(datagram)):])
		if size == 0 {
			return
		}
		pos += size
		end := pos + int(length)
		if end > len(datagram) || pos > end {
			return
		}
		if initial {
			r.initial(addr, datagram[:end], pos, dcid, scidLength)
		}
		datagram = datagram[end:]
	}
}

func (r *recorder) initial(addr string, packet []byte, pnOffset int, dcid []byte, scidLength int) {
	c := r.clients[addr]
	if c == nil {
		var err error
		if c, err = newClient(dcid, scidLength); err != nil {
			return
		}
		r.clients[addr] = c
	}
	if c.hello != nil || pnOffset+20 > len(packet) {
		return
	}
	mask := make([]byte, aes.BlockSize)
	c.hp.Encrypt(mask, packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	pnLength := int(packet[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLength; i++ {
		packet[pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(packet[pnOffset+i])
	}
	nonce := append([]byte(nil), c.iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	plain, err := c.aead.Open(nil, nonce, packet[pnOffset+pnLength:], packet[:pnOffset+pnLength])
	if err != nil {
		return
	}
	if c.packetNumber < 0 {
		c.packetNumber = int64(pn)
	}
	c.frames(plain)
}

func newClient(dcid []byte, scidLength int) (*client, error) {
	initial, err := hkdf.Extract(sha256.New, dcid, initialSalt)
	if err != nil {
		return nil, err
	}
	secret := expandLabel(initial, "client in", 32)
	block, err := aes.NewCipher(expandLabel(secret, "quic key", 16))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(expandLabel(secret, "quic hp", 16))
	if err != nil {
		return nil, err
	}
	return &client{
		aead: aead, iv: expandLabel(secret, "quic iv", 12), hp: hp,
		dcidLength: len(dcid), scidLength: scidLength, packetNumber: -1,
	}, nil
}

func expandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}

// frames collects the CRYPTO frames of a decrypted Initial payload.
func (c *client) frames(p []byte) {
	for len(p) > 0 {
		switch p[0] {
		case 0x00, 0x01: // PADDING, PING
			p = p[1:]
		case 0x02, 0x03: // ACK, ACK_ECN
			ecn := p[0] == 0x03
			p = p[1:]
			values := make([]uint64, 4)
			if p = varints(p, values); p == nil {
				return
			}
			ranges := make([]uint64, 2*values[2])
			if ecn {
				ranges = append(ranges, 0, 0, 0)
			}
			if p = varints(p, ranges); p == nil {
				return
			}
		case 0x06: // CRYPTO
			values := make([]uint64, 2)
			if p = varints(p[1:], values); p == nil || uint64(len(p)) < values[1] {
				return
			}
			c.place(int(values[0]), p[:values[1]])
			p = p[values[1]:]
		default:
			return
		}
	}
	c.assemble()
}

func (c *client) place(offset int, data []byte) {
	end := offset + len(data)
	if end > 1<<17 {
		return
	}
	for len(c.crypto) < end {
		c.crypto = append(c.crypto, 0)
		c.filled = append(c.filled, false)
	}
	copy(c.crypto[offset:], data)
	for i := offset; i < end; i++ {
		c.filled[i] = true
	}
}

func (c *client) assemble() {
	if len(c.filled) < 4 || !c.filled[0] || !c.filled[1] || !c.filled[2] || !c.filled[3] {
		return
	}
	size := 4 + (int(c.crypto[1])<<16 | int(c.crypto[2])<<8 | int(c.crypto[3]))
	if len(c.filled) < size {
		return
	}
	for _, filled := range c.filled[:size] {
		if !filled {
			return
		}
	}
	c.hello = c.crypto[:size]
}

func varint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	size := 1 << (b[0] >> 6)
	if len(b) < size {
		return 0, 0
	}
	value := uint64(b[0] & 0x3f)
	for i := 1; i < size; i++ {
		value = value<<8 | uint64(b[i])
	}
	return value, size
}

// varints decodes len(values) varints from b and returns the rest, or nil when truncated.
func varints(b []byte, values []uint64) []byte {
	for i := range values {
		value, size := varint(b)
		if size == 0 {
			return nil
		}
		values[i] = value
		b = b[size:]
	}
	return b
}

func appendVarint(b []byte, value uint64) []byte {
	switch {
	case value < 1<<6:
		return append(b, byte(value))
	case value < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(value)|0x4000)
	case value < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(value)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(b, value|0xc000000000000000)
	}
}

func readVarint(r *bufio.Reader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	value := uint64(first & 0x3f)
	for i := 1; i < 1<<(first>>6); i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		value = value<<8 | uint64(b)
	}
	return value, nil
}

// readFrame returns the next HTTP/3 frame of *r*.
func readFrame(r *bufio.Reader) (uint64, []byte, error) {
	kind, err := readVarint(r)
	if err != nil {
		return 0, nil, err
	}
	length, err := readVarint(r)
	if err != nil {
		return 0, nil, err
	}
	if length > 1<<20 {
		return 0, nil, errors.New("frame too large")
	}
	payload := make([]byte, length)
	_, err = io.ReadFull(r, payload)
	return kind, payload, err
}

func appendFrame(b []byte, kind uint64, payload []byte) []byte {
	b = appendVarint(b, kind)
	b = appendVarint(b, uint64(len(payload)))
	return append(b, payload...)
}

type server struct {
	recorder    *recorder
	connections int
	mu          sync.Mutex
	seen        map[string]int
	output      sync.Mutex
}

func (s *server) handle(conn *quic.Conn) {
	defer conn.CloseWithError(h3NoError, "")
	ctx := conn.Context()
	settings := make(chan [][2]uint64, 1)
	go s.acceptUni(conn, settings)
	control, err := conn.OpenUniStream()
	if err != nil {
		return
	}
	_, _ = control.Write(appendFrame([]byte{streamControl}, frameSettings, nil))

	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return
	}
	headers, err := readHeaders(bufio.NewReader(stream))
	if err != nil {
		return
	}
	var received [][2]uint64
	select {
	case received = <-settings:
	case <-time.After(2 * time.Second):
	}
	path := "/"
	for _, header := range headers {
		if header[0] == ":path" {
			path = header[1]
		}
	}
	remaining := s.count(path)
	hello := s.recorder.take(conn.RemoteAddr().String())
	if hello != nil && hello.hello != nil {
		s.emit(record{
			Path: path, ClientHello: hex.EncodeToString(hello.hello),
			DCIDLength: hello.dcidLength, SCIDLength: hello.scidLength, PacketNumber: hello.packetNumber,
			Settings: received, Headers: headers,
		})
	}
	respond(stream, page(remaining))
	_, _ = control.Write(appendFrame(nil, frameGoaway, appendVarint(nil, uint64(stream.StreamID())+4)))
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}
}

// count records a connection for *path* and returns how many more are needed.
func (s *server) count(path string) int {
	key := path
	if parsed, err := url.Parse(path); err == nil {
		key = parsed.Path
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen[key]++
	return s.connections - s.seen[key]
}

func (s *server) emit(r record) {
	line, err := json.Marshal(r)
	if err != nil {
		return
	}
	s.output.Lock()
	defer s.output.Unlock()
	os.Stdout.Write(append(line, '\n'))
}

func (s *server) acceptUni(conn *quic.Conn, settings chan<- [][2]uint64) {
	for {
		stream, err := conn.AcceptUniStream(conn.Context())
		if err != nil {
			return
		}
		go readUni(bufio.NewReader(stream), settings)
	}
}

func readUni(r *bufio.Reader, settings chan<- [][2]uint64) {
	kind, err := readVarint(r)
	if err != nil {
		return
	}
	if kind == streamControl {
		if frame, payload, err := readFrame(r); err == nil && frame == frameSettings {
			var pairs [][2]uint64
			for len(payload) > 0 {
				values := make([]uint64, 2)
				if payload = varints(payload, values); payload == nil {
					break
				}
				pairs = append(pairs, [2]uint64{values[0], values[1]})
			}
			settings <- pairs
		}
	}
	_, _ = io.Copy(io.Discard, r)
}

func readHeaders(r *bufio.Reader) ([][2]string, error) {
	for {
		kind, payload, err := readFrame(r)
		if err != nil {
			return nil, err
		}
		if kind != frameHeaders {
			continue
		}
		decode := qpack.NewDecoder().Decode(payload)
		var headers [][2]string
		for {
			field, err := decode()
			if errors.Is(err, io.EOF) {
				return headers, nil
			}
			if err != nil {
				return nil, err
			}
			headers = append(headers, [2]string{field.Name, field.Value})
		}
	}
}

func respond(stream *quic.Stream, body string) {
	var block []byte
	encoder := qpack.NewEncoder(writerFunc(func(p []byte) (int, error) {
		block = append(block, p...)
		return len(p), nil
	}))
	for _, field := range []qpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "text/html; charset=utf-8"},
		{Name: "content-length", Value: fmt.Sprint(len(body))},
		{Name: "cache-control", Value: "no-store"},
		{Name: "alt-svc", Value: "clear"},
	} {
		_ = encoder.WriteField(field)
	}
	out := appendFrame(nil, frameHeaders, block)
	out = appendFrame(out, frameData, []byte(body))
	_, _ = stream.Write(out)
	_ = stream.Close()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func page(remaining int) string {
	if remaining > 0 {
		return `<!doctype html><title>Capturing</title><p>Capturing HTTP/3...</p>` +
			`<script>setTimeout(() => location.replace(location.pathname + "?again=" + Date.now()), 1000)</script>`
	}
	return `<!doctype html><title>Captured</title><p>Captured. You can close this window.</p>`
}
