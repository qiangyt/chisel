package main

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic Mach-O fixtures built in-memory: a minimal arm64 MH_EXECUTE with
// one LC_CODE_SIGNATURE whose SuperBlob/CodeDirectory is assembled per the Go
// linker layout (cmd/internal/codesign). The "code prefix" (header + load
// command + 0xa5 filler) is the byte range the CodeDirectory must cover;
// the default length testCodeLimit exercises one full page plus one partial
// page.
const (
	testMhMagic64LE    = 0xfeedfacf
	testMhCpuArm64     = 0x0100000c
	testMhCpuAmd64     = 0x01000007
	testMhFiletypeExec = 2
	testMhHeaderSize   = 32
	testLcCmdSize      = 16
	testCdVersion      = 0x20400
	testCdFixedSize    = 88 // 13*4 + 4 + 4*8, cmd/internal/codesign codeDirectorySize
	testIdent          = "chisel\x00"
	testCodeLimit      = uint32(pageSize + 100) // 2 pages: one full, one partial
)

// testNCodes is computed at init: pagesFor is an ordinary function, not a
// constant expression.
var testNCodes = uint32(pagesFor(uint64(testCodeLimit)))

// blobSizeFor returns the SuperBlob size the load command must advertise for
// a CodeDirectory holding nCodeSlots page hashes.
func blobSizeFor(nCodeSlots int) uint32 {
	cdLen := testCdFixedSize + len(testIdent) + nCodeSlots*hashSize
	return uint32(12 + 8 + cdLen)
}

// codePrefix returns the bytes that precede the signature blob: Mach-O
// header, the LC_CODE_SIGNATURE load command (dataoff=codePrefixLen,
// datasize=blobSize), then 0xa5 filler up to codePrefixLen.
func codePrefix(t *testing.T, cpu uint32, codePrefixLen, blobSize uint32) []byte {
	t.Helper()
	h := make([]byte, testMhHeaderSize)
	le := binary.LittleEndian
	le.PutUint32(h[0:4], testMhMagic64LE)
	le.PutUint32(h[4:8], cpu)
	le.PutUint32(h[8:12], 0) // cpusubtype
	le.PutUint32(h[12:16], testMhFiletypeExec)
	le.PutUint32(h[16:20], 1)             // ncmds
	le.PutUint32(h[20:24], testLcCmdSize) // sizeofcmds
	le.PutUint32(h[24:28], 0)             // flags
	lc := make([]byte, testLcCmdSize)
	le.PutUint32(lc[0:4], lcCodeSignature)
	le.PutUint32(lc[4:8], testLcCmdSize)
	le.PutUint32(lc[8:12], codePrefixLen) // dataoff
	le.PutUint32(lc[12:16], blobSize)     // datasize
	prefix := append(h, lc...)
	for uint32(len(prefix)) < codePrefixLen {
		prefix = append(prefix, 0xa5)
	}
	if uint32(len(prefix)) != codePrefixLen {
		t.Fatalf("code prefix is %d bytes, want %d", len(prefix), codePrefixLen)
	}
	return prefix
}

// pageHashesFor recomputes SHA-256 page hashes over exactly the code bytes.
func pageHashesFor(code []byte) [][]byte {
	hashes := make([][]byte, pagesFor(uint64(len(code))))
	for i := range hashes {
		start := uint64(i) * pageSize
		end := start + pageSize
		if end > uint64(len(code)) {
			end = uint64(len(code))
		}
		sum := sha256.Sum256(code[start:end])
		hashes[i] = sum[:]
	}
	return hashes
}

// buildMacho assembles a Mach-O image: code prefix of codePrefixLen bytes,
// then the signature SuperBlob. The CodeDirectory records cdCodeLimit and
// nCodeSlots; pageHashes must carry exactly nCodeSlots hashes (or both be
// empty).
func buildMacho(t *testing.T, cpu uint32, flags uint32, codePrefixLen, cdCodeLimit, nCodeSlots uint32, pageHashes [][]byte) []byte {
	t.Helper()

	ident := []byte(testIdent)
	cdLen := testCdFixedSize + len(ident) + len(pageHashes)*hashSize
	blobSize := uint32(12 + 8 + cdLen)

	cd := make([]byte, cdLen)
	be := binary.BigEndian
	be.PutUint32(cd[0:4], magicCodeDirectory)
	be.PutUint32(cd[4:8], uint32(cdLen))
	be.PutUint32(cd[8:12], testCdVersion)
	be.PutUint32(cd[12:16], flags)
	be.PutUint32(cd[16:20], uint32(testCdFixedSize+len(ident))) // hashOffset
	be.PutUint32(cd[20:24], testCdFixedSize)                    // identOffset
	be.PutUint32(cd[24:28], 0)                                  // nSpecialSlots
	be.PutUint32(cd[28:32], nCodeSlots)
	be.PutUint32(cd[32:36], cdCodeLimit)
	cd[36] = hashSize
	cd[37] = hashTypeSHA256
	cd[38] = 0  // platform
	cd[39] = 12 // pageSize log2 = 12
	copy(cd[testCdFixedSize:], ident)
	for i, h := range pageHashes {
		copy(cd[testCdFixedSize+len(ident)+i*hashSize:], h)
	}

	blobHdr := make([]byte, 12)
	be.PutUint32(blobHdr[0:4], magicSuperBlob)
	be.PutUint32(blobHdr[4:8], blobSize)
	be.PutUint32(blobHdr[8:12], 1) // one slot
	entry := make([]byte, 8)
	be.PutUint32(entry[0:4], slotCodeDirectory)
	be.PutUint32(entry[4:8], 12+8) // CodeDirectory right after the index

	prefix := codePrefix(t, cpu, codePrefixLen, blobSize)
	file := make([]byte, 0, len(prefix)+int(blobSize))
	file = append(file, prefix...)
	file = append(file, blobHdr...)
	file = append(file, entry...)
	file = append(file, cd...)
	return file
}

// validArm64 builds a fixture that must pass require-signature: the
// CodeDirectory covers exactly the code prefix with matching page hashes.
func validArm64(t *testing.T) []byte {
	t.Helper()
	prefix := codePrefix(t, testMhCpuArm64, testCodeLimit, blobSizeFor(int(testNCodes)))
	hashes := pageHashesFor(prefix)
	return buildMacho(t, testMhCpuArm64, flagAdhoc|flagLinkerSigned, testCodeLimit, testCodeLimit, testNCodes, hashes)
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.macho")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVerifyMachoValidAdhocPasses(t *testing.T) {
	path := writeTemp(t, validArm64(t))
	pages, err := verifyMacho(path, "require-signature")
	if err != nil {
		t.Fatalf("valid ad hoc fixture must pass, got: %v", err)
	}
	if pages != uint64(testNCodes) {
		t.Fatalf("verified pages = %d, want %d", pages, testNCodes)
	}
}

func TestVerifyMachoZeroPagesRejected(t *testing.T) {
	// Regression: nCodeSlots=0/codeLimit=0 used to pass the old verifier
	// while it claimed the full page count had been verified. The file still
	// has 48 bytes of code before the signature, which the zeroed codeLimit
	// fails to cover.
	file := buildMacho(t, testMhCpuArm64, flagAdhoc|flagLinkerSigned, testMhHeaderSize+testLcCmdSize, 0, 0, nil)
	path := writeTemp(t, file)
	if _, err := verifyMacho(path, "require-signature"); err == nil {
		t.Fatal("zero-page CodeDirectory must be rejected")
	}
}

func TestVerifyMachoCodeLimitShortRejected(t *testing.T) {
	// codeLimit < bytes before the signature: the hashes would not cover the
	// tail of the code section.
	shortLimit := testCodeLimit - 1
	hashes := pageHashesFor(codePrefix(t, testMhCpuArm64, testCodeLimit, blobSizeFor(int(pagesFor(uint64(shortLimit)))))[ :shortLimit])
	file := buildMacho(t, testMhCpuArm64, flagAdhoc|flagLinkerSigned, testCodeLimit, shortLimit, uint32(len(hashes)), hashes)
	path := writeTemp(t, file)
	if _, err := verifyMacho(path, "require-signature"); err == nil {
		t.Fatal("codeLimit shorter than the code section must be rejected")
	}
}

func TestVerifyMachoCodeLimitLongRejected(t *testing.T) {
	// codeLimit > bytes before the signature: hashes would reach into the
	// signature blob itself. Slot count matches pagesFor(codeLimit) so only
	// the limit-vs-length check can (and must) reject.
	longLimit := testCodeLimit + 1
	hashes := make([][]byte, pagesFor(uint64(longLimit)))
	for i := range hashes {
		sum := sha256.Sum256([]byte{byte(i)})
		hashes[i] = sum[:]
	}
	file := buildMacho(t, testMhCpuArm64, flagAdhoc|flagLinkerSigned, testCodeLimit, longLimit, uint32(len(hashes)), hashes)
	path := writeTemp(t, file)
	if _, err := verifyMacho(path, "require-signature"); err == nil {
		t.Fatal("codeLimit longer than the code section must be rejected")
	}
}

func TestVerifyMachoCorruptedPageHashRejected(t *testing.T) {
	file := validArm64(t)
	// Corrupt the first stored page hash (first byte of the hash table).
	hashTableStart := testCdFixedSize + len(testIdent)
	file[hashTableStart] ^= 0xff
	path := writeTemp(t, file)
	_, err := verifyMacho(path, "require-signature")
	if err == nil {
		t.Fatal("corrupted page hash must be rejected")
	}
	if !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("want page-hash mismatch error, got: %v", err)
	}
}

func TestVerifyMachoMissingLinkerSignedFlagRejected(t *testing.T) {
	// ad hoc only (0x2) without CS_LINKER_SIGNED (0x20000) is not the Go
	// linker's automatic signature form.
	prefix := codePrefix(t, testMhCpuArm64, testCodeLimit, blobSizeFor(int(testNCodes)))
	hashes := pageHashesFor(prefix)
	file := buildMacho(t, testMhCpuArm64, flagAdhoc, testCodeLimit, testCodeLimit, testNCodes, hashes)
	path := writeTemp(t, file)
	_, err := verifyMacho(path, "require-signature")
	if err == nil {
		t.Fatal("flags without linkerSigned must be rejected")
	}
	if !strings.Contains(err.Error(), "adhoc|linkerSigned") {
		t.Fatalf("want flags error, got: %v", err)
	}
}

func TestVerifyMachoRequireUnsignedRejectsSigned(t *testing.T) {
	path := writeTemp(t, validArm64(t))
	if _, err := verifyMacho(path, "require-unsigned"); err == nil {
		t.Fatal("signed fixture must fail require-unsigned")
	}
}

func TestVerifyMachoAmd64UnsignedPasses(t *testing.T) {
	// Minimal amd64 image with no LC_CODE_SIGNATURE: 0 load commands.
	h := make([]byte, testMhHeaderSize)
	le := binary.LittleEndian
	le.PutUint32(h[0:4], testMhMagic64LE)
	le.PutUint32(h[4:8], testMhCpuAmd64)
	le.PutUint32(h[16:20], 0) // ncmds
	path := writeTemp(t, h)
	if _, err := verifyMacho(path, "require-unsigned"); err != nil {
		t.Fatalf("unsigned amd64 fixture must pass, got: %v", err)
	}
}

func TestVerifyMachoWrongArchRejected(t *testing.T) {
	// require-signature pins arm64; a fixture stamped amd64 must be rejected.
	prefix := codePrefix(t, testMhCpuAmd64, testCodeLimit, blobSizeFor(int(testNCodes)))
	hashes := pageHashesFor(prefix)
	file := buildMacho(t, testMhCpuAmd64, flagAdhoc|flagLinkerSigned, testCodeLimit, testCodeLimit, testNCodes, hashes)
	path := writeTemp(t, file)
	if _, err := verifyMacho(path, "require-signature"); err == nil {
		t.Fatal("amd64 CPU in require-signature mode must be rejected")
	}
}

func TestVerifyMachoBlobNotAtEndRejected(t *testing.T) {
	file := validArm64(t)
	// Append a byte after the blob: the load command still points at the
	// original dataoff/size, which no longer reaches EOF.
	file = append(file, 0x00)
	path := writeTemp(t, file)
	_, err := verifyMacho(path, "require-signature")
	if err == nil {
		t.Fatal("signature blob not at end of file must be rejected")
	}
	if !strings.Contains(err.Error(), "end of file") {
		t.Fatalf("want end-of-file error, got: %v", err)
	}
}
