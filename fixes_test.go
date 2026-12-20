package teltonika

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Example packets from the Teltonika Codec documentation.
func TestDocumentationCommandExamples(t *testing.T) {
	cases := []struct {
		name  string
		hex   string
		codec CodecId
		typ   MessageType
		imei  string
		ts    uint32
		text  string
	}{
		{"codec12 getinfo", "000000000000000F0C010500000007676574696E666F0100004312", Codec12, TypeCommand, "", 0, "getinfo"},
		{"codec13", "000000000000001D0D01060000001564E8328168656C6C6F206C65747320746573740D0A0100003548", Codec13, TypeResponse, "", 0x64E83281, "hello lets test\r\n"},
		{"codec14 getver", "00000000000000160E01050000000E0352093081452251676574766572010000D2C1", Codec14, TypeCommand, "352093081452251", 0, "getver"},
		// The wiki prints CRC 32AC for this nACK example; the bytes give 635E (a typo on the wiki).
		{"codec14 nack", "00000000000000100E0111000000080352093081452468010000635E", Codec14, TypeNotExecuted, "352093081452468", 0, ""},
		{"codec15", "000000000000001b0f010b00000013654b65a4012345678912345648656c6c6f210a01000093d6", Codec15, 0x0B, "123456789123456", 0x654B65A4, "Hello!\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := mustHex(t, c.hex)
			n, dec, err := DecodeTCPFromSlice(raw)
			if err != nil {
				t.Fatal(err)
			}
			if n != len(raw) {
				t.Fatalf("read %d of %d bytes", n, len(raw))
			}
			m := dec.Packet.Messages[0]
			if dec.Packet.CodecID != c.codec || m.Type != c.typ || m.Imei != c.imei || m.Timestamp != c.ts || m.Text != c.text {
				t.Fatalf("unexpected decode %+v", m)
			}
			out, err := EncodePacketTCP(dec.Packet)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, raw) {
				t.Fatalf("re-encode differs:\n got %X\nwant %X", out, raw)
			}
		})
	}
}

func TestCodec17DocumentationExample(t *testing.T) {
	raw := mustHex(t, "00000000000000211101060000001969089DBD0F0E5423209AB7B300000004000000746573740D0A0100002A56")
	_, dec, err := DecodeTCPFromSlice(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Packet.CodecID != Codec17 || len(dec.Packet.Messages) != 1 {
		t.Fatalf("unexpected packet %+v", dec.Packet)
	}
	m := dec.Packet.Messages[0]
	if m.Type != TypeResponse || m.Timestamp != 0x69089DBD || m.Text != "test\r\n" || m.GNSS == nil {
		t.Fatalf("unexpected message %+v", m)
	}
	if m.GNSS.Lng != 25.2597283 || m.GNSS.Lat != 54.7010483 || m.GNSS.Angle != 4 {
		t.Fatalf("unexpected GNSS %+v", *m.GNSS)
	}
	if dec.Response != nil {
		t.Fatal("command codecs must not produce an AVL acknowledgement")
	}
	out, err := EncodePacketTCP(dec.Packet)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, raw) {
		t.Fatalf("re-encode differs:\n got %X\nwant %X", out, raw)
	}
}

func TestUDPShortLengthDoesNotPanic(t *testing.T) {
	for size := 0; size < 9; size++ {
		buf := make([]byte, 40)
		binary.BigEndian.PutUint16(buf, uint16(size))
		_, _, err := DecodeUDPFromSlice(buf)
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("size %d: expected ErrMalformedPacket, got %v", size, err)
		}
		_, _, err = DecodeUDPFromReader(bytes.NewReader(buf))
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("size %d reader: expected ErrMalformedPacket, got %v", size, err)
		}
	}
}

func TestCodec14ShortIMEI(t *testing.T) {
	out, err := EncodePacketTCP(&Packet{CodecID: Codec14, Messages: []Message{{Type: TypeCommand, Imei: "1234", Text: "getver"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, dec, err := DecodeTCPFromSlice(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := dec.Packet.Messages[0].Imei; got != "000000000001234" {
		t.Fatalf("unexpected IMEI %q", got)
	}
	for _, bad := range []string{"", "12345678901234567", "12a4"} {
		_, err = EncodePacketTCP(&Packet{CodecID: Codec14, Messages: []Message{{Type: TypeCommand, Imei: bad, Text: "x"}}})
		if !errors.Is(err, ErrInvalidIMEI) {
			t.Fatalf("IMEI %q: expected ErrInvalidIMEI, got %v", bad, err)
		}
	}
}

func TestCodec14IMEIStartingWithZero(t *testing.T) {
	// 16 hex digits with a real leading digit pair "00" must keep the IMEI's own zero.
	out, err := EncodePacketTCP(&Packet{CodecID: Codec14, Messages: []Message{{Type: TypeCommand, Imei: "012345678912345", Text: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, dec, err := DecodeTCPFromSlice(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := dec.Packet.Messages[0].Imei; got != "012345678912345" {
		t.Fatalf("unexpected IMEI %q", got)
	}
}

func TestCommandSizeUnderflow(t *testing.T) {
	// Codec 15 message whose size (2) is smaller than its timestamp + IMEI (12).
	body := []byte{byte(Codec15), 1, 0x0B, 0, 0, 0, 2, 'h', 'i', 1}
	raw := make([]byte, 8, 8+len(body)+4)
	binary.BigEndian.PutUint32(raw[4:], uint32(len(body)))
	raw = append(raw, body...)
	crc := make([]byte, 4)
	binary.BigEndian.PutUint32(crc, uint32(Crc16IBM(body)))
	raw = append(raw, crc...)
	_, _, err := DecodeTCPFromSlice(raw)
	if !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket, got %v", err)
	}
}

func TestNegativeCoordinatesRoundTrip(t *testing.T) {
	coords := [][2]float64{{-33.8688197, 151.2092955}, {51.5072178, -0.1275862}, {-90, -180}, {90, 180}, {-0.00000005, 0.00000015}}
	for _, c := range coords {
		p := &Packet{CodecID: Codec8E, Data: []Data{{TimestampMs: 1, Lat: c[0], Lng: c[1]}}}
		out, err := EncodePacketTCP(p)
		if err != nil {
			t.Fatal(err)
		}
		lng := int32(binary.BigEndian.Uint32(out[8+2+9:]))
		lat := int32(binary.BigEndian.Uint32(out[8+2+13:]))
		wantLng := int32(roundHalfAway(c[1] * 1e7))
		wantLat := int32(roundHalfAway(c[0] * 1e7))
		if lng != wantLng || lat != wantLat {
			t.Fatalf("%v: wire lat/lng %d/%d, want %d/%d", c, lat, lng, wantLat, wantLng)
		}
	}
	_, err := EncodePacketTCP(&Packet{CodecID: Codec8, Data: []Data{{Lat: 91}}})
	if !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected out-of-range latitude to fail, got %v", err)
	}
}

func roundHalfAway(x float64) float64 {
	if x < 0 {
		return -float64(int64(-x + 0.5))
	}
	return float64(int64(x + 0.5))
}

func TestZeroLengthNXElement(t *testing.T) {
	p := &Packet{CodecID: Codec8E, Data: []Data{{
		TimestampMs: 1700000000000,
		Elements: []IOElement{
			{Id: 1, Value: IOElementValue{1}},
			{Id: 385, Value: IOElementValue{}},
		},
	}}}
	out, err := EncodePacketTCP(p)
	if err != nil {
		t.Fatal(err)
	}
	_, dec, err := DecodeTCPFromSlice(out)
	if err != nil {
		t.Fatalf("zero-length NX element must decode: %v", err)
	}
	els := dec.Packet.Data[0].Elements
	if len(els) != 2 || els[1].Id != 385 || len(els[1].Value) != 0 {
		t.Fatalf("unexpected elements %+v", els)
	}
}

func largeCodec8EPacket(t *testing.T, valueSize int) []byte {
	t.Helper()
	p := &Packet{CodecID: Codec8E, Data: []Data{{TimestampMs: 1, Elements: []IOElement{{Id: 385, Value: make(IOElementValue, valueSize)}}}}}
	out, err := EncodePacketTCP(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFTMQTTPacketSize(t *testing.T) {
	// Data Field Length = 3 packet fields + 24 record header + 14 element header + 4 NX header + value.
	raw := largeCodec8EPacket(t, 2900)
	if l := binary.BigEndian.Uint32(raw[4:]); l <= MaxAVLPacketSize || l > MaxFTMQTTPacketSize {
		t.Fatalf("test packet length %d is not in the FT MQTT range", l)
	}
	if _, _, err := DecodeTCPFromSlice(raw); err != nil {
		t.Fatalf("FT MQTT-sized packet must decode by default: %v", err)
	}
	if _, _, err := DecodeTCPFromReader(bytes.NewReader(raw)); err != nil {
		t.Fatalf("FT MQTT-sized packet must decode from a reader: %v", err)
	}
	_, _, err := DecodeTCPFromSlice(raw, &DecodeConfig{MaxPacketSize: MaxAVLPacketSize})
	if !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("expected ErrPacketTooLarge with a 1280 limit, got %v", err)
	}
	_, _, err = DecodeTCPFromSlice(largeCodec8EPacket(t, 3000))
	if !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("expected ErrPacketTooLarge above 3000, got %v", err)
	}
	_, _, err = DecodeTCPFromReaderBuf(bytes.NewReader(raw), make([]byte, 8+MaxAVLPacketSize+4))
	if !errors.Is(err, ErrBufferTooSmall) {
		t.Fatalf("expected ErrBufferTooSmall for a 1280 buffer, got %v", err)
	}
}

func TestLengthMismatchAndCRC(t *testing.T) {
	raw := mustHex(t, "000000000000000F0C010500000007676574696E666F0100004312")
	// Extra byte inside the declared length: contents end before the stated length.
	longer := append([]byte{}, raw[:len(raw)-4]...)
	longer = append(longer, 0xAA)
	binary.BigEndian.PutUint32(longer[4:], binary.BigEndian.Uint32(raw[4:])+1)
	longer = append(longer, raw[len(raw)-4:]...)
	_, _, err := DecodeTCPFromSlice(longer)
	if !errors.Is(err, ErrLengthMismatch) {
		t.Fatalf("expected ErrLengthMismatch, got %v", err)
	}

	bad := append([]byte{}, raw...)
	bad[len(bad)-1] ^= 0xFF
	_, _, err = DecodeTCPFromSlice(bad)
	if !errors.Is(err, ErrCRCMismatch) || !strings.Contains(err.Error(), "CRC-16") {
		t.Fatalf("expected ErrCRCMismatch, got %v", err)
	}

	unsupported := append([]byte{}, raw...)
	unsupported[8] = 0x07
	_, _, err = DecodeTCPFromSlice(unsupported)
	if !errors.Is(err, ErrUnsupportedCodec) {
		t.Fatalf("expected ErrUnsupportedCodec, got %v", err)
	}
}

type chunkReader struct {
	data  []byte
	chunk int
	eof   bool // return io.EOF together with the last bytes
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := r.chunk
	if n > len(p) {
		n = len(p)
	}
	if n > len(r.data) {
		n = len(r.data)
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	if r.eof && len(r.data) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func TestReaderEOFHandling(t *testing.T) {
	raw := mustHex(t, "000000000000000F0C010500000007676574696E666F0100004312")
	// Last bytes arriving together with io.EOF are a complete packet.
	if _, _, err := DecodeTCPFromReader(&chunkReader{data: raw, chunk: 5, eof: true}); err != nil {
		t.Fatalf("bytes returned with io.EOF must be used: %v", err)
	}
	// A cut-off packet reports a short read with the real byte count.
	_, _, err := DecodeTCPFromReader(&chunkReader{data: raw[:20], chunk: 3, eof: true})
	if !errors.Is(err, ErrShortRead) || !strings.Contains(err.Error(), "unable to read packet. received 12 of") {
		t.Fatalf("expected short read with 12 body bytes, got %v", err)
	}
	// Closed before anything arrived: text kept for callers that match on it.
	_, _, err = DecodeTCPFromReader(&chunkReader{})
	if !errors.Is(err, ErrShortRead) || err.Error() != "unable to read packet. received 0 of 8 bytes" {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	_, dec, err := DecodeTCPFromSlice(largeCodec8EPacket(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	dec.Response = PacketResponse{0, 0, 0, 1}
	b, err := json.Marshal(dec)
	if err != nil {
		t.Fatal(err)
	}
	var back DecodedTCP
	if err = json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Response, dec.Response) || !bytes.Equal(back.Packet.Data[0].Elements[0].Value, dec.Packet.Data[0].Elements[0].Value) {
		t.Fatalf("JSON round trip lost data: %s", b)
	}
	if back.Packet.Data[0].GenerationType != Unknown {
		t.Fatalf("generation type %v", back.Packet.Data[0].GenerationType)
	}
}

func TestGenerationTypeJSON(t *testing.T) {
	for _, g := range []GenerationType{OnExit, Periodical, 8, 200, Unknown} {
		b, err := json.Marshal(g)
		if err != nil {
			t.Fatalf("%d: %v", g, err)
		}
		var back GenerationType
		if err = json.Unmarshal(b, &back); err != nil || back != g {
			t.Fatalf("%d: round trip gave %d (%s), err %v", g, back, b, err)
		}
	}
	var g GenerationType
	if err := json.Unmarshal([]byte(`"Hysteresis"`), &g); err != nil || g != Hysteresis {
		t.Fatalf("name: %v %v", g, err)
	}
	if err := json.Unmarshal([]byte(`7`), &g); err != nil || g != Periodical {
		t.Fatalf("number: %v %v", g, err)
	}
	if err := json.Unmarshal([]byte(`"Bogus"`), &g); err == nil {
		t.Fatal("expected error for unknown name")
	}
}

func TestIMEIHandshake(t *testing.T) {
	pkt, err := EncodeIMEI("356307042441013")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(pkt) != "000f333536333037303432343431303133" {
		t.Fatalf("unexpected login packet %x", pkt)
	}
	imei, err := ReadIMEI(bytes.NewReader(pkt))
	if err != nil || imei != "356307042441013" {
		t.Fatalf("ReadIMEI: %q %v", imei, err)
	}
	n, imei, err := DecodeIMEIFromSlice(append(pkt, 0, 0))
	if err != nil || n != len(pkt) || imei != "356307042441013" {
		t.Fatalf("DecodeIMEIFromSlice: %d %q %v", n, imei, err)
	}
	for _, bad := range [][]byte{{0, 0}, {0xFF, 0xFF}, {0, 3, '1', 'x', '3'}} {
		if _, err = ReadIMEI(bytes.NewReader(bad)); !errors.Is(err, ErrInvalidIMEI) {
			t.Fatalf("%x: expected ErrInvalidIMEI, got %v", bad, err)
		}
	}
	if _, err = ReadIMEI(bytes.NewReader([]byte{0, 15, '3'})); !errors.Is(err, ErrShortRead) {
		t.Fatalf("expected ErrShortRead, got %v", err)
	}
}
