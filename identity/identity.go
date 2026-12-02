// Package identity provides base32x encoding and the 12-byte ObjectId generator.
//
// It is the Go counterpart of the C++ header ccl/cpp/utility/identity.hpp (namespace cpl::identity)
// and of the Python module cpl/identity/identity.py: base32x gives the same bytes in the three
// languages, and the ObjectId has the same layout.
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
//	  - MACHINE: the first 3 bytes of the SHA256 of the host name (os.Hostname). The MAC addresses
//	    of the adapters are not read: it is not available on every system. Without a host name
//	    the bytes are random.
//	  - PID: big endian. In docker these are the first 2 bytes of the id of the container. The
//	    process is pid 1 in many containers, so the pid does not tell the containers of one host
//	    apart. Outside docker they are the process id, also when it is 1.
//	  - COUNTER: a process-wide counter that starts from system randomness, big endian.
package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strconv"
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

// objectIDState is the process-wide state of the generator: the host fingerprint, the id of the
// docker container, the 2 bytes of the pid field and the counter. It is initialized on the first
// call of NewObjectID.
type objectIDState struct {
	once     sync.Once
	mu       sync.Mutex
	machine  [3]byte
	dockerID string
	pid      uint16
	counter  uint32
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
	s.dockerID = DockerID()
	s.pid = s.pidValue()
}

// dockerEnvFile: docker creates it in every container that it starts.
const dockerEnvFile = "/.dockerenv"

var (
	// dockerIDInMounts: the bind mounts of docker end with "<id>/hostname", "<id>/hosts" or
	// "<id>/resolv.conf".
	dockerIDInMounts = regexp.MustCompile(`([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)`)
	// dockerIDInCgroup: the cgroup of the container is "/docker/<id>" (cgroup v1), or
	// "docker-<id>.scope" (cgroup v2 with the driver of systemd).
	dockerIDInCgroup = regexp.MustCompile(`docker[-/]([0-9a-f]{64})`)
	// shortID: docker names a container after the first 12 digits of its id.
	shortID = regexp.MustCompile(`^[0-9a-f]{12}$`)
)

// readText returns the bytes of a file, or nil when it cannot be read.
func readText(path string) []byte {
	out, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return out
}

// DockerID returns the id of the docker container that the process runs in, or "".
//
// Docker gives a container an id of 64 hex digits. The id is in one of three places:
//
//  1. /proc/self/mountinfo: the bind mounts of docker end with "<id>/hostname", "<id>/hosts" or
//     "<id>/resolv.conf". This works in every docker container.
//  2. /proc/self/cgroup: "/docker/<id>" (cgroup v1), or "docker-<id>.scope" (cgroup v2 with the
//     driver of systemd). A container on cgroup v2 reads "0::/" here.
//  3. The host name, when it is 12 hex digits and /.dockerenv exists. Docker names a container
//     after the first 12 digits of its id, when the container gets no host name.
func DockerID() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	host, _ := os.Hostname()
	_, statErr := os.Stat(dockerEnvFile)
	return dockerIDFrom(readText("/proc/self/mountinfo"), readText("/proc/self/cgroup"), host, statErr == nil)
}

// dockerIDFrom takes what the system says (the texts of the two files, the host name, and
// whether /.dockerenv exists) and returns the id from the first source that has it.
func dockerIDFrom(mounts, cgroup []byte, hostname string, dockerEnv bool) string {
	if m := dockerIDInMounts.FindSubmatch(mounts); m != nil {
		return string(m[1])
	}
	if m := dockerIDInCgroup.FindSubmatch(cgroup); m != nil {
		return string(m[1])
	}
	if dockerEnv && shortID.MatchString(hostname) {
		return hostname
	}
	return ""
}

// pidValue returns the 2 bytes of the ObjectId that tell processes and containers apart.
//
// In docker they are the first 2 bytes of the id of the container. The process is pid 1 in many
// containers, so the pid does not tell the containers of one host apart. Outside docker they are
// the process id, also when it is 1.
func (s *objectIDState) pidValue() uint16 {
	if len(s.dockerID) >= 12 {
		// The id is made of hex digits, so the conversion cannot fail.
		value, _ := strconv.ParseUint(s.dockerID[:4], 16, 16)
		return uint16(value)
	}
	return uint16(os.Getpid() & 0xffff)
}

// machineFingerprint returns the 3 bytes that tell one machine from another: the first 3 bytes
// of the SHA256 of the host name. The MAC addresses of the adapters are not read: it is not
// available on every system. When there is no host name, the bytes are random.
func machineFingerprint() (out [3]byte) {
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
// describes.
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
