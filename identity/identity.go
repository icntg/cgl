// Package identity provides base32x encoding and the 12-byte ObjectId generator.
//
// It is the Go counterpart of the C++ header ccl/cpp/utility/identity.hpp (namespace cpl::identity)
// and of the Python module cpl/identity/identity.py: the three give the same bytes for the same
// input, and the ids that they generate on one machine carry the same host fingerprint.
//
// # base32x
//
// The alphabet is 0-9 and A-Z without the four easily confused characters I, L, O and V
// (exactly 32 symbols). The four removed characters act as padding markers: they are not in the
// alphabet, so decoding is unambiguous.
//
//	I = pad 1 bit, L = pad 2 bit, O = pad 3 bit, V = pad 4 bit
//
// Base32xEncode encodes from left to right (high bits aligned). A tail shorter than 5 bits ends
// with a padding marker, and Base32xDecode restores the input completely.
//
// Base32xEncodeForID encodes from right to left (low bits aligned). The gap falls on the padding
// at the left. This gives a stable encoding for fixed-length ids: a 12-byte ObjectId becomes 20
// characters. Base32xDecode does not read this output, because it recognizes padding on the
// right only.
//
// # ObjectId
//
// NewObjectID generates 12 bytes:
//
//		| TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |
//
//	  - TIMESTAMP: Unix seconds, big endian.
//	  - MACHINE: the first 3 bytes of the SHA256 of the sorted MAC list (comma-joined). Without a
//	    MAC it is the same of the host name, and it is random when there is no host name either.
//	  - PID: big endian. The value 1 (the init process of a container) is replaced by a random value.
//	  - COUNTER: a process-wide counter that starts from system randomness, big endian.
package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Base32xAlphabet holds the 32 symbols of the encoding: 0-9 and A-Z without I, L, O and V.
	Base32xAlphabet = "0123456789ABCDEFGHJKMNPQRSTUWXYZ"

	// Base32xPadding holds the padding markers. Index + 1 is the number of padding bits that a
	// marker stands for: I = 1, L = 2, O = 3, V = 4.
	Base32xPadding = "ILOV"

	// ObjectIDSize is the length of an ObjectId in bytes.
	ObjectIDSize = 12
)

// Errors of the base32x functions.
var (
	// ErrEmptyInput: the input is empty.
	ErrEmptyInput = errors.New("identity: empty input")

	// ErrInvalidCharacter: Base32xDecode met a character that is neither in the alphabet nor a
	// padding marker at the end.
	ErrInvalidCharacter = errors.New("identity: invalid base32x character")

	// ErrPaddingMismatch: the input holds padding only, or the bits that are left after the
	// padding do not make whole bytes.
	ErrPaddingMismatch = errors.New("identity: base32x padding mismatch")
)

// decodeTable maps a byte to its value in the alphabet, or to -1.
var decodeTable = func() (table [128]int8) {
	for i := range table {
		table[i] = -1
	}
	for i := 0; i < len(Base32xAlphabet); i++ {
		table[Base32xAlphabet[i]] = int8(i)
	}
	return table
}()

// Base32xEncode encodes in from left to right (high bits aligned).
//
// When the bit length of in is not a multiple of 5, the output ends with one padding marker that
// tells how many bits of the last character are padding. Base32xDecode reads the output completely.
func Base32xEncode(in []byte, withPadding bool) (string, error) {
	if len(in) == 0 {
		return "", ErrEmptyInput
	}
	out := make([]byte, 0, (len(in)*8+4)/5+1)
	var acc uint32 // the bits that are not encoded yet; the lowest bit is the newest
	var nbits uint // the number of those bits
	for _, b := range in {
		acc = acc<<8 | uint32(b)
		nbits += 8
		for nbits >= 5 {
			nbits -= 5
			out = append(out, Base32xAlphabet[(acc>>nbits)&0x1f])
			acc &= 1<<nbits - 1
		}
	}
	if nbits != 0 {
		// A tail shorter than 5 bits: zero bits fill the rest of the character.
		out = append(out, Base32xAlphabet[(acc<<(5-nbits))&0x1f])
		if withPadding {
			out = append(out, Base32xPadding[4-nbits])
		}
	}
	return string(out), nil
}

// Base32xEncodeForID encodes in from right to left (low bits aligned), for ids of a fixed length.
//
// The low-bit alignment makes the output of a fixed-length id equally long, and it puts the low
// bytes at the end of the encoding: when zero bytes are added at the high end of the id, the
// output keeps its common suffix.
//
// When the bit length of in is not a multiple of 5 and withPadding is true, one padding marker
// stands at the head of the output. A 12-byte ObjectId (96 bits) needs no marker.
// Base32xDecode does not read this output, because it recognizes padding on the right only.
func Base32xEncodeForID(in []byte, withPadding bool) (string, error) {
	if len(in) == 0 {
		return "", ErrEmptyInput
	}
	total := (len(in)*8 + 4) / 5 // the number of data characters
	out := make([]byte, total+1) // one slot for the padding marker
	pad := 0
	if withPadding && len(in)*8%5 != 0 {
		out[0] = Base32xPadding[total*5-len(in)*8-1]
		pad = 1
	}
	count := total // the index where the next character goes, from the right
	var acc uint32
	var nbits uint
	for i := len(in) - 1; i >= 0; i-- {
		acc |= uint32(in[i]) << nbits
		nbits += 8
		for nbits >= 5 {
			nbits -= 5
			count--
			out[pad+count] = Base32xAlphabet[acc&0x1f]
			acc >>= 5
		}
	}
	if nbits != 0 {
		// A head shorter than 5 bits: zero bits fill the rest of the character, on the left.
		count--
		out[pad+count] = Base32xAlphabet[acc&0x1f]
	}
	return string(out[:pad+total]), nil
}

// Base32xDecode decodes the output of Base32xEncode, with or without its padding marker.
//
// A padding marker is not needed when the data bits are whole bytes. The check of the length
// comes before the check of the characters.
func Base32xDecode(in string) ([]byte, error) {
	if len(in) == 0 {
		return nil, ErrEmptyInput
	}
	// The last character is a padding marker when it is one of I L O V: they are not in the
	// alphabet, so this is unambiguous.
	paddingBits := 0
	data := in
	if last := in[len(in)-1]; strings.IndexByte(Base32xPadding, last) >= 0 {
		paddingBits = strings.IndexByte(Base32xPadding, last) + 1
		data = in[:len(in)-1]
		if len(data) == 0 {
			return nil, ErrPaddingMismatch
		}
	}
	if (len(data)*5-paddingBits)%8 != 0 {
		return nil, ErrPaddingMismatch
	}
	out := make([]byte, 0, len(data)*5/8)
	var acc uint32
	var nbits uint
	for i := 0; i < len(data); i++ {
		c := data[i]
		var d int8 = -1
		if c < 128 {
			d = decodeTable[c]
		}
		if d < 0 {
			return nil, ErrInvalidCharacter
		}
		acc = acc<<5 | uint32(d)
		nbits += 5
		if nbits >= 8 {
			nbits -= 8
			out = append(out, byte(acc>>nbits))
			acc &= 1<<nbits - 1
		}
	}
	// The bits that are left are the padding bits. They are not checked, as in the C++ layer.
	return out, nil
}

// objectIDState is the process-wide state of the generator: the host fingerprint, the process id
// and the counter. It is initialized on the first call of NewObjectID.
type objectIDState struct {
	once    sync.Once
	mu      sync.Mutex
	machine [3]byte
	pid     uint16
	counter uint32
}

var state objectIDState

func (s *objectIDState) init() {
	// crypto/rand.Read fills the buffer completely: on this version of Go it crashes the program
	// when the system randomness fails, so there is no error to handle.
	// The counter starts from 4 bytes of system randomness, big endian.
	var seed [4]byte
	rand.Read(seed[:])
	s.counter = binary.BigEndian.Uint32(seed[:])
	s.machine = machineFingerprint()
	s.pid = objectIDPID()
}

// objectIDPID returns the 2 bytes of the process id, or a random value for process 1.
//
// Process 1 is the init process of a container. A random value keeps the ids of the containers of
// one host apart.
func objectIDPID() uint16 {
	if pid := os.Getpid(); pid > 1 {
		return uint16(pid & 0xffff)
	}
	var seed [2]byte
	rand.Read(seed[:])
	return binary.BigEndian.Uint16(seed[:])
}

// machineFingerprint returns the 3 bytes that tell one machine from another:
//
//  1. the first 3 bytes of the SHA256 of the sorted MAC list (comma-joined);
//  2. the same of the host name, when no MAC can be read;
//  3. random bytes, when there is no host name either.
//
// The C++ layer and the Python module derive the fingerprint in the same way.
func machineFingerprint() (out [3]byte) {
	if macs := collectMACs(); len(macs) > 0 {
		sort.Strings(macs)
		return hash3([]byte(strings.Join(macs, ",")))
	}
	if host, err := os.Hostname(); err == nil && len(host) > 0 {
		return hash3([]byte(host))
	}
	rand.Read(out[:])
	return out
}

// hash3 returns the first 3 bytes of the SHA256 of in.
func hash3(in []byte) (out [3]byte) {
	sum := sha256.Sum256(in)
	copy(out[:], sum[:3])
	return out
}

// NewObjectID generates a 12-byte ObjectId. It is safe for concurrent use.
//
// Layout: | TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |, as the package comment
// describes. The ids that the C++ layer and the Python module generate on the same machine carry
// the same MACHINE bytes.
func NewObjectID() []byte {
	state.once.Do(state.init)
	state.mu.Lock()
	state.counter = (state.counter + 1) & 0xffffff
	counter := state.counter
	state.mu.Unlock()

	var id [ObjectIDSize]byte
	binary.BigEndian.PutUint32(id[0:4], uint32(time.Now().Unix()))
	copy(id[4:7], state.machine[:])
	binary.BigEndian.PutUint16(id[7:9], state.pid)
	id[9] = byte(counter >> 16)
	id[10] = byte(counter >> 8)
	id[11] = byte(counter)
	return id[:]
}

// NewEncodedObjectID generates an ObjectId and returns it as 20 base32x characters, without padding.
func NewEncodedObjectID() string {
	// The id is never empty, so the encoding cannot fail.
	out, _ := Base32xEncodeForID(NewObjectID(), false)
	return out
}
