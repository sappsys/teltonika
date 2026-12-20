// Copyright 2022 Alim Zanibekov
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package teltonika

import (
	"encoding/binary"
	"io"
)

// MaxIMEILength is the longest IMEI the login helpers accept. Real IMEIs have 15 digits.
const MaxIMEILength = 20

// Replies to the device's IMEI login packet.
var (
	IMEIAccepted = []byte{0x01} // the server accepts the device and expects AVL data next
	IMEIRejected = []byte{0x00} // the server refuses the device
)

// ReadIMEI reads the first packet a device sends after connecting over TCP:
// a 2-byte big-endian length followed by the IMEI as ASCII digits.
// The server must then reply with IMEIAccepted or IMEIRejected.
func ReadIMEI(input io.Reader) (string, error) {
	header := make([]byte, 2)
	if err := readFromReader(input, header); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(header))
	if n == 0 || n > MaxIMEILength {
		return "", errorf(ErrInvalidIMEI, "IMEI length %d is out of range (1-%d)", n, MaxIMEILength)
	}
	imei := make([]byte, n)
	if err := readFromReader(input, imei); err != nil {
		return "", err
	}
	if err := validateIMEI(string(imei)); err != nil {
		return "", err
	}
	return string(imei), nil
}

// DecodeIMEIFromSlice decodes an IMEI login packet held in a slice.
// It returns the number of bytes used and the IMEI.
func DecodeIMEIFromSlice(input []byte) (int, string, error) {
	if len(input) < 2 {
		return 0, "", errorf(ErrShortRead, "unable to read packet. received %v of %v bytes", len(input), 2)
	}
	n := int(binary.BigEndian.Uint16(input))
	if n == 0 || n > MaxIMEILength {
		return 0, "", errorf(ErrInvalidIMEI, "IMEI length %d is out of range (1-%d)", n, MaxIMEILength)
	}
	if len(input) < 2+n {
		return 0, "", errorf(ErrShortRead, "unable to read packet. received %v of %v bytes", len(input), 2+n)
	}
	imei := string(input[2 : 2+n])
	if err := validateIMEI(imei); err != nil {
		return 0, "", err
	}
	return 2 + n, imei, nil
}

// EncodeIMEI builds the IMEI login packet a device sends (useful for clients and tests).
func EncodeIMEI(imei string) ([]byte, error) {
	if err := validateIMEI(imei); err != nil {
		return nil, err
	}
	buf := make([]byte, 2+len(imei))
	binary.BigEndian.PutUint16(buf, uint16(len(imei)))
	copy(buf[2:], imei)
	return buf, nil
}

func validateIMEI(imei string) error {
	if imei == "" || len(imei) > MaxIMEILength {
		return errorf(ErrInvalidIMEI, "IMEI length %d is out of range (1-%d)", len(imei), MaxIMEILength)
	}
	for i := 0; i < len(imei); i++ {
		if imei[i] < '0' || imei[i] > '9' {
			return errorf(ErrInvalidIMEI, "IMEI %q contains a character that is not a digit", imei)
		}
	}
	return nil
}
