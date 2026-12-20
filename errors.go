// Copyright 2022 Alim Zanibekov
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package teltonika

import (
	"errors"
	"fmt"
)

// Error kinds returned by the decoders and encoders. Test for them with errors.Is:
//
//	if errors.Is(err, teltonika.ErrShortRead) { ... }
//
// The text of each error is unchanged from earlier versions, so code that still
// matches on error text keeps working, but new code should use errors.Is.
var (
	// ErrShortRead means the input ended before a whole packet was read
	// (for example the connection was closed). Text: "unable to read packet. ...".
	ErrShortRead = errors.New("teltonika: short read")
	// ErrPacketTooLarge means the packet's length field is above the allowed maximum.
	ErrPacketTooLarge = errors.New("teltonika: packet too large")
	// ErrBufferTooSmall means the buffer given to a *Buf or *Slice function cannot hold the packet.
	ErrBufferTooSmall = errors.New("teltonika: buffer too small")
	// ErrCRCMismatch means the CRC-16 at the end of a TCP packet does not match its contents.
	ErrCRCMismatch = errors.New("teltonika: CRC mismatch")
	// ErrLengthMismatch means the packet's contents do not fill exactly the length its header states.
	ErrLengthMismatch = errors.New("teltonika: length mismatch")
	// ErrUnsupportedCodec means the codec ID is not one this package handles.
	ErrUnsupportedCodec = errors.New("teltonika: unsupported codec")
	// ErrMalformedPacket means the packet's fields are invalid or inconsistent.
	ErrMalformedPacket = errors.New("teltonika: malformed packet")
	// ErrInvalidIMEI means an IMEI is empty, too long or contains characters other than digits.
	ErrInvalidIMEI = errors.New("teltonika: invalid IMEI")
)

// Error is the type of every error the decoders and encoders create themselves.
// Kind is one of the Err* values above; Error() returns the detailed message.
type Error struct {
	Kind error
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// Unwrap lets errors.Is match the error's Kind.
func (e *Error) Unwrap() error { return e.Kind }

func errorf(kind error, format string, args ...interface{}) error {
	return &Error{Kind: kind, Msg: fmt.Sprintf(format, args...)}
}

// asMalformed gives an untyped error (such as io.EOF from a field that runs past
// the end of the packet) the ErrMalformedPacket kind. Typed errors are kept.
func asMalformed(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	return &Error{Kind: ErrMalformedPacket, Msg: err.Error()}
}
