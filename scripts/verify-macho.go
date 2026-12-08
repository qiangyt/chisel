// verify-macho statically verifies the Mach-O signature contract of the two
// darwin release artifacts on a Linux build host, without any macOS tooling:
//
//	darwin/arm64: the Go linker appends an ad hoc signature (cmd/internal/codesign
//	  layout). The file must contain exactly one LC_CODE_SIGNATURE load command
//	  whose blob sits at the very end of the file; the blob must be a SuperBlob
//	  (magic 0xfade0cc0) holding a CodeDirectory (magic 0xfade0c02) with the
//	  ad hoc | linker-signed flags (0x20002) set, a codeLimit that covers
//	  exactly the bytes before the signature, and SHA-256 page hashes that
//	  match the file bytes (at least one page is verified).
//	darwin/amd64: must contain no LC_CODE_SIGNATURE at all (macOS does not
//	  require a signature for amd64, and this fork does not sign it).
//
// The CPU type is also pinned to the expected architecture so a mislabeled or
// swapped artifact cannot pass.
//
// Usage:
//
//	go run scripts/verify-macho.go <file> require-signature|require-unsigned
//
// Exit status is 0 only when every check passes.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os"
)

// Codesign constants (layout per cmd/internal/codesign in the Go toolchain;
// all blob fields are big-endian).
const (
	// LC_CODE_SIGNATURE load command id (linkedit_data_command).
	lcCodeSignature = 0x1d
	// CSMAGIC_EMBEDDED_SIGNATURE: the SuperBlob that wraps all slots.
	magicSuperBlob = 0xfade0cc0
	// CSMAGIC_CODEDIRECTORY: the slot describing code page hashes.
	magicCodeDirectory = 0xfade0c02
	// CSSLOT_CODEDIRECTORY: SuperBlob index type of the CodeDirectory slot.
	slotCodeDirectory = 0
	// CS_ADHOC | CS_LINKER_SIGNED: flags the Go linker always sets on its ad
	// hoc signature (0x20002). Requiring both pins the signature to the Go
	// linker's automatic ad hoc form.
	flagAdhoc        = 0x2
	flagLinkerSigned = 0x20000
	// CS_HASHTYPE_SHA256: CodeDirectory hashType used by the Go linker.
	hashTypeSHA256 = 2
	// CodeDirectory page size is stored as log2; the Go linker uses 2^12 = 4096.
	pageSizeLog2 = 12
	pageSize     = 1 << pageSizeLog2
	// SHA-256 digest size; must equal the CodeDirectory hashSize.
	hashSize = sha256.Size
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: go run scripts/verify-macho.go <file> require-signature|require-unsigned\n")
		os.Exit(2)
	}
	path, mode := os.Args[1], os.Args[2]
	if mode != "require-signature" && mode != "require-unsigned" {
		fmt.Fprintf(os.Stderr, "usage: go run scripts/verify-macho.go <file> require-signature|require-unsigned\n")
		os.Exit(2)
	}

	if _, err := verifyMacho(path, mode); err != nil {
		fmt.Fprintf(os.Stderr, "verify-macho: %v\n", err)
		os.Exit(1)
	}
}

// verifyMacho runs every check for the given mode; a nil error means the file
// satisfies the release signature contract. The returned page count is the
// number of code pages actually hash-verified (only meaningful for
// require-signature).
func verifyMacho(path, mode string) (verifiedPages uint64, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}

	wantCPU := macho.CpuAmd64
	cpuName := "amd64"
	if mode == "require-signature" {
		wantCPU = macho.CpuArm64
		cpuName = "arm64"
	}

	mf, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return 0, fmt.Errorf("%s: not a valid Mach-O: %w", path, err)
	}
	defer mf.Close()

	if mf.Cpu != wantCPU {
		return 0, fmt.Errorf("%s: CPU type %v, want %s", path, mf.Cpu, cpuName)
	}

	// Collect LC_CODE_SIGNATURE load commands (0x1d) and their blob offsets.
	// Load command fields follow the Mach-O byte order (little-endian on both
	// darwin/amd64 and darwin/arm64); only the codesign blob contents below
	// are big-endian.
	type codeSig struct {
		dataOff  uint32
		dataSize uint32
	}
	var sigs []codeSig
	for _, load := range mf.Loads {
		raw := load.Raw()
		if len(raw) < 8 {
			continue
		}
		le := binary.LittleEndian
		cmd := le.Uint32(raw[0:4])
		if cmd != lcCodeSignature {
			continue
		}
		if len(raw) < 16 {
			return 0, fmt.Errorf("%s: LC_CODE_SIGNATURE load command truncated", path)
		}
		sigs = append(sigs, codeSig{
			dataOff:  le.Uint32(raw[8:12]),
			dataSize: le.Uint32(raw[12:16]),
		})
	}

	if mode == "require-unsigned" {
		if len(sigs) != 0 {
			return 0, fmt.Errorf("%s: found %d LC_CODE_SIGNATURE load command(s), want none", path, len(sigs))
		}
		fmt.Printf("OK %s: %s Mach-O, no code signature\n", path, cpuName)
		return 0, nil
	}

	if len(sigs) != 1 {
		return 0, fmt.Errorf("%s: found %d LC_CODE_SIGNATURE load command(s), want exactly 1", path, len(sigs))
	}
	sig := sigs[0]
	if sig.dataSize == 0 {
		return 0, fmt.Errorf("%s: LC_CODE_SIGNATURE has zero size", path)
	}
	if uint64(sig.dataOff)+uint64(sig.dataSize) != uint64(len(data)) {
		return 0, fmt.Errorf("%s: signature blob [%d,+%d) is not at end of file (size %d)",
			path, sig.dataOff, sig.dataSize, len(data))
	}
	pages, err := verifySuperBlob(path, data[sig.dataOff:sig.dataOff+sig.dataSize], data[:sig.dataOff])
	if err != nil {
		return 0, err
	}
	fmt.Printf("OK %s: %s Mach-O, ad hoc signature verified (SuperBlob + SHA-256 page hashes, %d pages)\n",
		path, cpuName, pages)
	return pages, nil
}

// verifySuperBlob parses the embedded signature SuperBlob and re-verifies the
// SHA-256 page hashes in its CodeDirectory against the code bytes (everything
// before the signature blob). Returns the number of code pages verified.
func verifySuperBlob(path string, blob, code []byte) (uint64, error) {
	be := binary.BigEndian
	if len(blob) < 12 {
		return 0, fmt.Errorf("%s: signature blob truncated (no SuperBlob header)", path)
	}
	if magic := be.Uint32(blob[0:4]); magic != magicSuperBlob {
		return 0, fmt.Errorf("%s: SuperBlob magic 0x%08x, want 0x%08x", path, magic, magicSuperBlob)
	}
	totalLen := be.Uint32(blob[4:8])
	count := be.Uint32(blob[8:12])
	if int(totalLen) != len(blob) {
		return 0, fmt.Errorf("%s: SuperBlob length %d, want %d", path, totalLen, len(blob))
	}
	indexEnd := 12 + 8*int(count)
	if indexEnd <= 0 || indexEnd > len(blob) {
		return 0, fmt.Errorf("%s: SuperBlob index of %d entries overflows blob", path, count)
	}

	var cdStart uint32
	found := false
	for i := 0; i < int(count); i++ {
		entry := blob[12+8*i : 12+8*i+8]
		typ := be.Uint32(entry[0:4])
		off := be.Uint32(entry[4:8])
		if int(off) < indexEnd || int(off) > len(blob) {
			return 0, fmt.Errorf("%s: SuperBlob slot type %d offset %d out of range", path, typ, off)
		}
		if typ == slotCodeDirectory {
			cdStart = off
			found = true
		}
	}
	if !found {
		return 0, fmt.Errorf("%s: SuperBlob has no CodeDirectory slot", path)
	}
	return verifyCodeDirectory(path, blob[cdStart:], code)
}

// verifyCodeDirectory checks the CodeDirectory header and recomputes every
// SHA-256 page hash over the code bytes. Returns the number of code pages
// verified.
func verifyCodeDirectory(path string, cd, code []byte) (uint64, error) {
	be := binary.BigEndian
	// Fixed part through execSegFlags: 88 bytes, exactly the Go linker's
	// codeDirectorySize (13*4 + 4 + 4*8, cmd/internal/codesign).
	if len(cd) < 88 { // fixed part through execSegFlags (version 0x20400)
		return 0, fmt.Errorf("%s: CodeDirectory truncated (%d bytes, want >= 88)", path, len(cd))
	}
	if magic := be.Uint32(cd[0:4]); magic != magicCodeDirectory {
		return 0, fmt.Errorf("%s: CodeDirectory magic 0x%08x, want 0x%08x", path, magic, magicCodeDirectory)
	}
	length := be.Uint32(cd[4:8])
	if int(length) != len(cd) {
		return 0, fmt.Errorf("%s: CodeDirectory length %d, want %d", path, length, len(cd))
	}
	flags := be.Uint32(cd[12:16])
	if flags&(flagAdhoc|flagLinkerSigned) != flagAdhoc|flagLinkerSigned {
		return 0, fmt.Errorf("%s: CodeDirectory flags 0x%x lack adhoc|linkerSigned (0x%x)",
			path, flags, flagAdhoc|flagLinkerSigned)
	}
	hashOffset := be.Uint32(cd[16:20])
	identOffset := be.Uint32(cd[20:24])
	nSpecialSlots := be.Uint32(cd[24:28])
	nCodeSlots := be.Uint32(cd[28:32])
	codeLimit := be.Uint32(cd[32:36])
	cdHashSize := cd[36]
	hashType := cd[37]
	cdPageSizeLog2 := cd[39]

	if hashType != hashTypeSHA256 {
		return 0, fmt.Errorf("%s: CodeDirectory hashType %d, want SHA-256 (%d)", path, hashType, hashTypeSHA256)
	}
	if cdHashSize != hashSize {
		return 0, fmt.Errorf("%s: CodeDirectory hashSize %d, want %d", path, cdHashSize, hashSize)
	}
	if cdPageSizeLog2 != pageSizeLog2 {
		return 0, fmt.Errorf("%s: CodeDirectory page size 2^%d, want 2^%d", path, cdPageSizeLog2, pageSizeLog2)
	}
	if int(identOffset) >= len(cd) || identOffset == 0 || cd[identOffset] == 0 {
		return 0, fmt.Errorf("%s: CodeDirectory identifier missing", path)
	}
	if int(hashOffset)+int(nCodeSlots)*int(hashSize) > len(cd) {
		return 0, fmt.Errorf("%s: CodeDirectory hash table overflows blob", path)
	}
	if nSpecialSlots != 0 {
		// The Go linker writes no special slots; their absence keeps the
		// hash table bounded by nCodeSlots, which we verify above.
		return 0, fmt.Errorf("%s: CodeDirectory declares %d special slots, want 0 (Go linker layout)", path, nSpecialSlots)
	}

	// The Go linker sets codeLimit to the exact number of bytes preceding the
	// signature. Anything else means the page hashes cover a different byte
	// range than the code that actually ships, so reject both directions.
	if uint64(codeLimit) != uint64(len(code)) {
		return 0, fmt.Errorf("%s: CodeDirectory codeLimit %d != %d bytes before the signature (Go linker layout)", path, codeLimit, len(code))
	}
	// A non-empty Mach-O always has code to hash; zero slots would mean this
	// loop verifies nothing while still reporting success.
	if nCodeSlots == 0 {
		return 0, fmt.Errorf("%s: CodeDirectory has zero code slots", path)
	}
	if got, want := pagesFor(uint64(codeLimit)), uint64(nCodeSlots); got != want {
		return 0, fmt.Errorf("%s: CodeDirectory has %d code slots, want %d for codeLimit %d", path, want, got, codeLimit)
	}
	for i := uint64(0); i < uint64(nCodeSlots); i++ {
		start := i * pageSize
		end := start + pageSize
		if end > uint64(codeLimit) {
			end = uint64(codeLimit)
		}
		sum := sha256.Sum256(code[start:end])
		off := int(hashOffset) + int(i)*int(hashSize)
		stored := cd[off : off+int(hashSize)]
		if !bytes.Equal(sum[:], stored) {
			return 0, fmt.Errorf("%s: page %d SHA-256 mismatch (bytes [%d,%d)): stored %x, computed %x",
				path, i, start, end, stored, sum[:])
		}
	}
	return uint64(nCodeSlots), nil
}

// pagesFor returns ceil(n / pageSize): the number of CodeDirectory slots the
// Go linker allocates for n bytes of code.
func pagesFor(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	return (n + pageSize - 1) / pageSize
}
