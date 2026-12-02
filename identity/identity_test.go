package identity

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// sampleA is deterministic input A: byte[i] = (i*31+11) & 0xff, the input of the fixed vectors.
func sampleA(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*31 + 11) & 0xff)
	}
	return out
}

// sampleB is deterministic input B: byte[i] = (i*7+3) & 0xff.
func sampleB(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*7 + 3) & 0xff)
	}
	return out
}

// sampleC is deterministic input C: byte[i] = (i*131+7) & 0xff.
func sampleC(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*131 + 7) & 0xff)
	}
	return out
}

// vector: the input as hex, encode (with padding), encode (without padding), encode_for_id,
// encode_for_id (with padding). The vectors are the ones of ccl/cpp/test/test_identity.cpp.
type vector struct {
	hexIn, enc, encNoPad, forID, forIDPad string
}

var vectors = []vector{
	{"0b", "1CL", "1C", "0B", "L0B"},
	{"0b2a", "1CN0V", "1CN0", "02SA", "V02SA"},
	{"0b2a49", "1CN4JI", "1CN4J", "0PAJ9", "I0PAJ9"},
	{"0b2a4968", "1CN4JT0O", "1CN4JT0", "05JMJB8", "O05JMJB8"},
	{"0b2a496887", "1CN4JT47", "1CN4JT47", "1CN4JT47", "1CN4JT47"}, // 40-bit aligned
	{"0b2a496887a6", "1CN4JT47MRL", "1CN4JT47MR", "0B594PH1X6", "L0B594PH1X6"},
	{"0b2a496887a6c5", "1CN4JT47MU2GV", "1CN4JT47MU2G", "02SA95M8F9P5", "V02SA95M8F9P5"},
	{"0b2a496887a6c5e4032241", "1CN4JT47MU2Y80S284L", "1CN4JT47MU2Y80S284", "0B594PH1X6RQJ068J1", "L0B594PH1X6RQJ068J1"},
	{"0b2a496887a6c5e403224160", "1CN4JT47MU2Y80S285G0V", "1CN4JT47MU2Y80S285G0", "02SA95M8F9P5WG1J4GB0", "V02SA95M8F9P5WG1J4GB0"},
}

// idVectors: ObjectId shaped inputs (12 bytes = 96 bits, a multiple of 5): no padding marker.
var idVectors = []struct{ hexIn, forID string }{
	{"5bbab4cf01d18529383f71b1", "0PXTPK7G3MC554W3YWDH"},
	{"5bbab4cf01d18529383f71b2", "0PXTPK7G3MC554W3YWDJ"},
	{"5bbab4cf01d18529383f71c1", "0PXTPK7G3MC554W3YWE1"},
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return out
}

func mustEncode(t *testing.T, in []byte, withPadding bool) string {
	t.Helper()
	out, err := Base32xEncode(in, withPadding)
	if err != nil {
		t.Fatalf("Base32xEncode(% x, %v): %v", in, withPadding, err)
	}
	return out
}

func mustEncodeForID(t *testing.T, in []byte, withPadding bool) string {
	t.Helper()
	out, err := Base32xEncodeForID(in, withPadding)
	if err != nil {
		t.Fatalf("Base32xEncodeForID(% x, %v): %v", in, withPadding, err)
	}
	return out
}

func mustDecode(t *testing.T, in string) []byte {
	t.Helper()
	out, err := Base32xDecode(in)
	if err != nil {
		t.Fatalf("Base32xDecode(%q): %v", in, err)
	}
	return out
}

func bigEndian(b []byte) uint32 {
	var v uint32
	for _, x := range b {
		v = v<<8 | uint32(x)
	}
	return v
}

func TestKnownVectors(t *testing.T) {
	for _, v := range vectors {
		in := unhex(t, v.hexIn)
		if got := mustEncode(t, in, true); got != v.enc {
			t.Errorf("%s: Encode = %q, want %q", v.hexIn, got, v.enc)
		}
		if got := mustEncode(t, in, false); got != v.encNoPad {
			t.Errorf("%s: Encode without padding = %q, want %q", v.hexIn, got, v.encNoPad)
		}
		if got := mustEncodeForID(t, in, false); got != v.forID {
			t.Errorf("%s: EncodeForID = %q, want %q", v.hexIn, got, v.forID)
		}
		if got := mustEncodeForID(t, in, true); got != v.forIDPad {
			t.Errorf("%s: EncodeForID with padding = %q, want %q", v.hexIn, got, v.forIDPad)
		}
		// The output of Encode is restored completely.
		if got := mustDecode(t, v.enc); !bytes.Equal(got, in) {
			t.Errorf("%s: Decode(%q) = % x, want % x", v.hexIn, v.enc, got, in)
		}
	}
}

func TestObjectIDShapedVectors(t *testing.T) {
	for _, v := range idVectors {
		if got := mustEncodeForID(t, unhex(t, v.hexIn), false); got != v.forID {
			t.Errorf("%s: EncodeForID = %q, want %q", v.hexIn, got, v.forID)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	for name, fn := range map[string]func() error{
		"Encode":           func() error { _, err := Base32xEncode(nil, true); return err },
		"Encode empty":     func() error { _, err := Base32xEncode([]byte{}, true); return err },
		"EncodeForID":      func() error { _, err := Base32xEncodeForID(nil, false); return err },
		"EncodeForID zero": func() error { _, err := Base32xEncodeForID([]byte{}, false); return err },
		"Decode":           func() error { _, err := Base32xDecode(""); return err },
	} {
		if err := fn(); !errors.Is(err, ErrEmptyInput) {
			t.Errorf("%s: error = %v, want ErrEmptyInput", name, err)
		}
	}
}

func TestRoundTripAcrossLengths(t *testing.T) {
	samples := map[string]func(int) []byte{"A": sampleA, "B": sampleB, "C": sampleC}
	for name, sample := range samples {
		for n := 1; n <= 64; n++ {
			in := sample(n)
			enc := mustEncode(t, in, true)
			// Data characters ceil(n * 8 / 5), and one padding marker when not aligned to 5 bits.
			expect := (n*8 + 4) / 5
			if n*8%5 != 0 {
				expect++
			}
			if len(enc) != expect {
				t.Errorf("sample %s, length %d: len(Encode) = %d, want %d", name, n, len(enc), expect)
			}
			if got := mustDecode(t, enc); !bytes.Equal(got, in) {
				t.Errorf("sample %s, length %d: Decode does not restore the input", name, n)
			}
			// EncodeForID has the same number of data characters. Its padding marker, when there
			// is one, stands at the head.
			forID := mustEncodeForID(t, in, false)
			if len(forID) != (n*8+4)/5 {
				t.Errorf("sample %s, length %d: len(EncodeForID) = %d, want %d", name, n, len(forID), (n*8+4)/5)
			}
			padded := mustEncodeForID(t, in, true)
			if len(padded) != expect {
				t.Errorf("sample %s, length %d: len(EncodeForID with padding) = %d, want %d", name, n, len(padded), expect)
			}
			want := padded
			if n*8%5 != 0 {
				want = padded[1:]
			}
			if want != forID {
				t.Errorf("sample %s, length %d: EncodeForID with padding = %q, its data = %q, want %q", name, n, padded, want, forID)
			}
		}
	}
}

func TestAlignedInput(t *testing.T) {
	// When the bit length is a multiple of 5, both directions give the same output without padding.
	for _, n := range []int{5, 10, 15, 20, 25} {
		in := sampleB(n)
		enc := mustEncode(t, in, false)
		forID := mustEncodeForID(t, in, false)
		if enc != forID {
			t.Errorf("length %d: Encode = %q, EncodeForID = %q", n, enc, forID)
		}
		// Aligned input needs no marker, also not at the head of the output of EncodeForID.
		if padded := mustEncodeForID(t, in, true); padded != forID {
			t.Errorf("length %d: EncodeForID with padding = %q, want %q", n, padded, forID)
		}
		if got := mustDecode(t, enc); !bytes.Equal(got, in) {
			t.Errorf("length %d: Decode does not restore the input", n)
		}
	}
}

func TestEncodeForIDKeepsCommonSuffix(t *testing.T) {
	id := unhex(t, "5bbab4cf01d18529383f71b1")
	base := mustEncodeForID(t, id, false)
	// Zero bytes at the high end (the low nibble of the first byte is 0) keep the common suffix.
	for _, prefix := range []byte{0xa0, 0x00, 0x10} {
		in := append([]byte{prefix}, id...)
		enc := mustEncodeForID(t, in, false)
		if len(enc) != len(base)+1 || enc[1:] != base {
			t.Errorf("prefix %02x: EncodeForID = %q, want one character before %q", prefix, enc, base)
		}
	}
}

func TestPaddingMarkerTellsTheBits(t *testing.T) {
	// 1 byte = 8 bits: 2 characters hold 10 bits, so 2 bits are padding: L.
	// 2 bytes = 16 bits: 4 characters hold 20 bits, so 4 bits are padding: V.
	// 3 bytes = 24 bits: 5 characters hold 25 bits, so 1 bit is padding: I.
	// 4 bytes = 32 bits: 7 characters hold 35 bits, so 3 bits are padding: O.
	for _, c := range []struct {
		n      int
		marker byte
	}{{1, 'L'}, {2, 'V'}, {3, 'I'}, {4, 'O'}} {
		in := make([]byte, c.n)
		if got := mustEncode(t, in, true); got[len(got)-1] != c.marker {
			t.Errorf("length %d: Encode = %q, want the marker %c at the end", c.n, got, c.marker)
		}
		if got := mustEncodeForID(t, in, true); got[0] != c.marker {
			t.Errorf("length %d: EncodeForID = %q, want the marker %c at the head", c.n, got, c.marker)
		}
	}
	// The marker of Encode stands at the end, the one of EncodeForID at the head.
	if got := mustEncode(t, []byte{0}, true); got != "00L" {
		t.Errorf("Encode(00) = %q, want 00L", got)
	}
	if got := mustEncodeForID(t, []byte{0}, true); got != "L00" {
		t.Errorf("EncodeForID(00) = %q, want L00", got)
	}
}

func TestAlphabetExcludesILOV(t *testing.T) {
	for _, sample := range []func(int) []byte{sampleA, sampleC} {
		for n := 1; n <= 16; n++ {
			in := sample(n)
			for _, text := range []string{mustEncode(t, in, false), mustEncodeForID(t, in, false)} {
				if strings.ContainsAny(text, "ILOV") {
					t.Errorf("length %d: %q holds a padding character", n, text)
				}
			}
		}
	}
}

func TestDecodeRejectsInvalidInput(t *testing.T) {
	// Padding only / a length that is not whole bytes.
	for _, in := range []string{"I", "1C", "1CL1CL", "02SA", "L0B"} {
		if _, err := Base32xDecode(in); !errors.Is(err, ErrPaddingMismatch) {
			t.Errorf("Decode(%q): error = %v, want ErrPaddingMismatch", in, err)
		}
	}
	// Invalid character in the middle (I is not in the alphabet) / lower case / a byte above
	// 127. Each input holds 8 bytes (40 bits), so its data bits are whole bytes and the characters
	// are checked.
	for _, in := range []string{"I0ZW0ZW0", "z0ZW0ZW0", "1CN0\xffT1C", "\xff0ZW0ZW0"} {
		if _, err := Base32xDecode(in); !errors.Is(err, ErrInvalidCharacter) {
			t.Errorf("Decode(%q): error = %v, want ErrInvalidCharacter", in, err)
		}
	}
	// The length is checked before the characters: these inputs are not whole bytes. The last one
	// holds a character of 2 bytes, so it has 9 bytes.
	for _, in := range []string{"0I0", "I0ZW", "zw", "\xff", "\u00e90ZW0ZW0"} {
		if _, err := Base32xDecode(in); !errors.Is(err, ErrPaddingMismatch) {
			t.Errorf("Decode(%q): error = %v, want ErrPaddingMismatch", in, err)
		}
	}
}

func TestDecodeReadsOutputWithoutMarker(t *testing.T) {
	// A padding marker is not needed when the data bits are whole bytes, as in the C++ layer.
	// Without the marker only 8 characters (40 bits) make whole bytes.
	if got := mustDecode(t, "1CN4JT47"); !bytes.Equal(got, unhex(t, "0b2a496887")) {
		t.Errorf("Decode(1CN4JT47) = % x, want 0b 2a 49 68 87", got)
	}
	if got := mustDecode(t, "1CN4JT47MRL"); !bytes.Equal(got, unhex(t, "0b2a496887a6")) {
		t.Errorf("Decode(1CN4JT47MRL) = % x, want 0b 2a 49 68 87 a6", got)
	}
}

func TestObjectIDLayout(t *testing.T) {
	now := uint32(time.Now().Unix())
	id0 := NewObjectID()
	id1 := NewObjectID()
	if len(id0) != ObjectIDSize || len(id1) != ObjectIDSize {
		t.Fatalf("len = %d and %d, want %d", len(id0), len(id1), ObjectIDSize)
	}
	// | TIMESTAMP (4) | MACHINE (3) | PID (2) | COUNTER (3) |
	if ts := bigEndian(id0[0:4]); ts < now-300 || ts > now+300 {
		t.Errorf("timestamp = %d, want close to %d", ts, now)
	}
	// The same machine and the same process: the machine and the pid fields agree.
	if !bytes.Equal(id0[4:9], id1[4:9]) {
		t.Errorf("machine and pid differ: % x and % x", id0[4:9], id1[4:9])
	}
	// In docker the field holds the first 2 bytes of the id of the container, else the pid.
	var want uint16
	if len(state.dockerID) >= 12 {
		want = hexToUint16(state.dockerID[:4])
	} else {
		want = uint16(os.Getpid() & 0xffff)
	}
	if got := binary.BigEndian.Uint16(id0[7:9]); got != want {
		t.Errorf("pid field = %d, want %d", got, want)
	}
	// The counter increases by 1.
	if c0, c1 := bigEndian(id0[9:12]), bigEndian(id1[9:12]); c1 != (c0+1)&0xffffff {
		t.Errorf("counter = %d then %d", c0, c1)
	}
}

func TestObjectIDUniqueness(t *testing.T) {
	ids := make(map[string]struct{}, 10000)
	for i := 0; i < 10000; i++ {
		ids[string(NewObjectID())] = struct{}{}
	}
	if len(ids) != 10000 {
		t.Errorf("%d different ids out of 10000", len(ids))
	}
}

func TestObjectIDThreadSafety(t *testing.T) {
	const workers, perWorker = 4, 2500
	var mu sync.Mutex
	ids := make(map[string]struct{}, workers*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]string, 0, perWorker)
			for i := 0; i < perWorker; i++ {
				local = append(local, string(NewObjectID()))
			}
			mu.Lock()
			for _, id := range local {
				ids[id] = struct{}{}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(ids) != workers*perWorker {
		t.Errorf("%d different ids out of %d", len(ids), workers*perWorker)
	}
}

func TestEncodedObjectID(t *testing.T) {
	s0 := NewEncodedObjectID()
	s1 := NewEncodedObjectID()
	// A 12-byte id (96 bits) is 20 characters; it needs no padding marker.
	if len(s0) != 20 || len(s1) != 20 {
		t.Fatalf("len = %d and %d, want 20", len(s0), len(s1))
	}
	if s0 == s1 {
		t.Error("two calls gave the same id")
	}
	for i := 0; i < len(s0); i++ {
		if !strings.ContainsRune(Base32xAlphabet, rune(s0[i])) {
			t.Errorf("character %q is not in the alphabet", s0[i])
		}
	}
	// 20 characters hold 100 bits without a marker: Decode rejects them, as in the C++ layer.
	if _, err := Base32xDecode(s0); !errors.Is(err, ErrPaddingMismatch) {
		t.Errorf("Decode of an encoded id: error = %v, want ErrPaddingMismatch", err)
	}
}

func TestMachineFingerprint(t *testing.T) {
	// The fingerprint is the first 3 bytes of the SHA256 of the host name.
	host, err := os.Hostname()
	if err != nil || len(host) == 0 {
		t.Skip("there is no host name: the fingerprint is random")
	}
	expect := hash3([]byte(host))
	if first := machineFingerprint(); first != expect {
		t.Errorf("fingerprint = % x, want % x (SHA256 of the host name %q)", first, expect, host)
	}
	if machineFingerprint() != expect {
		t.Error("the fingerprint is not stable")
	}
	// The generator uses the same fingerprint.
	if id := NewObjectID(); !bytes.Equal(id[4:7], expect[:]) {
		t.Errorf("the id carries % x, want the fingerprint % x", id[4:7], expect)
	}
}

func hexToUint16(digits string) uint16 {
	value, err := strconv.ParseUint(digits, 16, 16)
	if err != nil {
		panic(err)
	}
	return uint16(value)
}

const (
	containerID = "dffef50fb02c9a55e8d5fcc1294ab230fc8f22c7ea56d7dc8e333307049b03b5"
	otherID     = "769089573cc9193d8a5865a184908129a72652b630441ad0f774f56540ad8960"
)

// mountInfo is the mount table of a container. docker keeps its data in /var/lib/docker here; the
// line of resolv.conf is the same on a host that keeps them on a disk of their own.
var mountInfo = strings.Join([]string{
	"32 30 0:28 / / rw,relatime shared:1 - overlay overlay rw,relatime,lowerdir=/var/lib/docker/overlay2/l/merged,upperdir=/var/lib/docker/overlay2/4c1d0f/diff",
	"213 32 8:1 /var/lib/docker/containers/" + containerID + "/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw",
	"214 32 8:1 /var/lib/docker/containers/" + containerID + "/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw",
	"215 32 8:1 /docker/containers/" + containerID + "/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sdb1 rw",
	"216 32 0:29 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw",
}, "\n") + "\n"

func TestDockerIDInMounts(t *testing.T) {
	if m := dockerIDInMounts.FindStringSubmatch(mountInfo); m == nil || m[1] != containerID {
		t.Errorf("the mount table gives %q, want %s", m, containerID)
	}
	// Only "/hosts" is there: the other files are not mounted.
	text := "1 0 8:1 /var/lib/docker/containers/" + otherID + "/hosts /etc/hosts rw - ext4 /dev/sda1 rw\n"
	if m := dockerIDInMounts.FindStringSubmatch(text); m == nil || m[1] != otherID {
		t.Errorf("the mount table gives %q, want %s", m, otherID)
	}
	// A short id does not count, and a run of more than 64 digits gives its last 64.
	if m := dockerIDInMounts.FindStringSubmatch("aa/hosts"); m != nil {
		t.Errorf("a short id gives %q", m)
	}
	longRun := strings.Repeat("0123456789abcdef", 5) // 80 digits; the last 64 are the id
	if m := dockerIDInMounts.FindStringSubmatch(longRun + "/hostname"); m == nil || m[1] != longRun[16:] {
		t.Errorf("80 digits give %q, want the last 64", m)
	}
	if m := dockerIDInMounts.FindStringSubmatch(""); m != nil {
		t.Errorf("an empty mount table gives %q", m)
	}
}

func TestDockerIDInCgroup(t *testing.T) {
	// cgroup v1: every controller has a line.
	v1 := "12:pids:/docker/" + containerID + "\n11:memory:/docker/" + containerID + "\n10:cpu,cpuacct:/cpu,cpuacct/\n"
	if m := dockerIDInCgroup.FindStringSubmatch(v1); m == nil || m[1] != containerID {
		t.Errorf("cgroup v1 gives %q, want %s", m, containerID)
	}
	// cgroup v2 with the driver of systemd.
	v2 := "0::/system.slice/docker-" + otherID + ".scope\n"
	if m := dockerIDInCgroup.FindStringSubmatch(v2); m == nil || m[1] != otherID {
		t.Errorf("cgroup v2 gives %q, want %s", m, otherID)
	}
	// cgroup v2 in a container with its own cgroup namespace, which is the default: no id.
	if m := dockerIDInCgroup.FindStringSubmatch("0::/\n"); m != nil {
		t.Errorf("a private cgroup namespace gives %q", m)
	}
	// Another runtime is not docker.
	text := "0::/system.slice/cri-containerd-" + otherID + ".scope\n"
	if m := dockerIDInCgroup.FindStringSubmatch(text); m != nil {
		t.Errorf("containerd gives %q", m)
	}
}

func TestDockerIDFromTheSources(t *testing.T) {
	// 1. The mount table, 2. the cgroup, 3. the host name.
	if got := dockerIDFrom([]byte(mountInfo), []byte("0::/\n"), "my-container", true); got != containerID {
		t.Errorf("the mount table gives %q, want %s", got, containerID)
	}
	cgroupV2 := "0::/system.slice/docker-" + otherID + ".scope\n"
	if got := dockerIDFrom(nil, []byte(cgroupV2), "my-container", true); got != otherID {
		t.Errorf("the cgroup gives %q, want %s", got, otherID)
	}
	// The mount table comes first.
	if got := dockerIDFrom([]byte(mountInfo), []byte(cgroupV2), containerID[:12], true); got != containerID {
		t.Errorf("the mount table gives %q, want %s", got, containerID)
	}
	// The host name: only in docker, and only when it is the short id.
	if got := dockerIDFrom(nil, []byte("0::/\n"), containerID[:12], true); got != containerID[:12] {
		t.Errorf("the host name gives %q, want the short id", got)
	}
	if got := dockerIDFrom(nil, []byte("0::/\n"), containerID[:12], false); got != "" {
		t.Errorf("without /.dockerenv the host name gives %q", got)
	}
	if got := dockerIDFrom(nil, []byte("0::/\n"), "my-container", true); got != "" {
		t.Errorf("a host name of its own gives %q", got)
	}
	if got := dockerIDFrom(nil, nil, "", false); got != "" {
		t.Errorf("nothing gives %q", got)
	}
}

func TestDockerIDOnThisMachine(t *testing.T) {
	// The test can run on a host or in a docker container.
	id := DockerID()
	if state.dockerID != id {
		t.Errorf("the state holds %q, DockerID gives %q", state.dockerID, id)
	}
	// The id has 64 digits, or 12 when it comes from the host name. It is empty on a host.
	if !regexp.MustCompile(`^(?:[0-9a-f]{64}|[0-9a-f]{12})?$`).MatchString(id) {
		t.Errorf("DockerID gives %q", id)
	}
	// A docker container always gives its id.
	if _, err := os.Stat(dockerEnvFile); err == nil && runtime.GOOS == "linux" && id == "" {
		t.Error("/.dockerenv exists, but DockerID gives no id")
	}
}

func TestPidValueFollowsTheRules(t *testing.T) {
	// In docker: the first 2 bytes of the id of the container.
	state := &objectIDState{dockerID: containerID}
	if got := state.pidValue(); got != hexToUint16(containerID[:4]) {
		t.Errorf("in docker the field is %d, want %d", got, hexToUint16(containerID[:4]))
	}
	// The full id and its short form give the same 2 bytes.
	state.dockerID = containerID[:12]
	if got := state.pidValue(); got != hexToUint16(containerID[:4]) {
		t.Errorf("the short id gives the field %d, want %d", got, hexToUint16(containerID[:4]))
	}
	// Outside docker: the process id, also when it is 1.
	state.dockerID = ""
	if got := state.pidValue(); got != uint16(os.Getpid()&0xffff) {
		t.Errorf("outside docker the field is %d, want the pid %d", got, os.Getpid()&0xffff)
	}
}

func TestConstants(t *testing.T) {
	if len(Base32xAlphabet) != 32 || strings.IndexFunc(Base32xAlphabet, func(r rune) bool {
		return strings.Count(Base32xAlphabet, string(r)) != 1
	}) >= 0 {
		t.Errorf("alphabet %q is not 32 different symbols", Base32xAlphabet)
	}
	if Base32xPadding != "ILOV" || ObjectIDSize != 12 {
		t.Errorf("padding %q, size %d", Base32xPadding, ObjectIDSize)
	}
	if strings.ContainsAny(Base32xAlphabet, Base32xPadding) {
		t.Error("a padding marker is in the alphabet")
	}
}
