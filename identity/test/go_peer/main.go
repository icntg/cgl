// go_peer is the Go side of the cross-language test of identity (cpl/identity/test/cross_test.py).
//
// It prints the lines that the test compares with its own results and with the lines of the C++
// peer (ccl/cpp/test/identity_peer.cpp). cross_test.py describes the format.
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"identity"
)

// testInputs returns the inputs of the "b32" lines: A (32 inputs), B (16), zeros (8) and 0xff (8).
func testInputs() [][]byte {
	var inputs [][]byte
	add := func(count, factor, add int) {
		for n := 1; n <= count; n++ {
			in := make([]byte, n)
			for i := range in {
				in[i] = byte((i*factor + add) & 0xff)
			}
			inputs = append(inputs, in)
		}
	}
	add(32, 31, 11)
	add(16, 131, 7)
	add(8, 0, 0)
	add(8, 0, 0xff)
	return inputs
}

// badInputs are the inputs of the "bad" lines: the result of decoding each of them. The inputs
// are bytes, the same in the three implementations; cross_test.py holds the list with comments.
var badInputs = []string{
	"", "I", "0I0", "I0ZW0ZW0", "zw", "1C", "\xff", "1CL1CL", "02SA", "L0B", "1cl", "1CN0\xffT1C",
	"I0", "z0ZW0ZW0", "\xff0ZW0ZW0", "\u00e90ZW0ZW0", "1CN4JT47", "1CN4JT47MRL",
}

// kind names the result of a decode.
func kind(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, identity.ErrEmptyInput):
		return "nodata"
	case errors.Is(err, identity.ErrInvalidCharacter):
		return "character"
	case errors.Is(err, identity.ErrPaddingMismatch):
		return "padding"
	}
	return "other"
}

func main() {
	id := identity.NewObjectID()
	encoded, err := identity.Base32xEncodeForID(id, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "EncodeForID of a generated id failed:", err)
		os.Exit(1)
	}
	docker := identity.DockerID()
	if docker == "" {
		docker = "-"
	}
	fmt.Println("docker " + docker)
	fmt.Println("machine " + hex.EncodeToString(id[4:7]))
	fmt.Printf("pid %d\n", os.Getpid())
	fmt.Println("gen " + hex.EncodeToString(id))
	fmt.Println("genenc " + encoded)
	for index, in := range testInputs() {
		enc, _ := identity.Base32xEncode(in, true)
		encNoPad, _ := identity.Base32xEncode(in, false)
		forID, _ := identity.Base32xEncodeForID(in, false)
		forIDPad, _ := identity.Base32xEncodeForID(in, true)
		fmt.Printf("b32 %d %s %s %s %s\n", index, enc, encNoPad, forID, forIDPad)
	}
	for index, in := range badInputs {
		out, err := identity.Base32xDecode(in)
		line := fmt.Sprintf("bad %d %s", index, kind(err))
		if err == nil {
			line += " " + hex.EncodeToString(out)
		}
		fmt.Println(line)
	}
}
