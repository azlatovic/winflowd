// mksyso turns an application manifest into a COFF object (.syso) that the Go
// linker embeds as an RT_MANIFEST resource. It replaces the external "rsrc"
// tool so the build needs nothing but Go.
//
//	go run ./tools/mksyso -manifest app.manifest -o rsrc_windows_amd64.syso
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"strings"
)

const (
	machineAMD64     = 0x8664
	rtManifest       = 24
	relAMD64Addr32NB = 3
	sectionChars     = 0x40000040 // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
	langEnUS         = 0x0409
)

func main() {
	in := flag.String("manifest", "", "manifest file")
	out := flag.String("o", "rsrc_windows_amd64.syso", "output .syso")
	ver := flag.String("version", "", "replace version=\"0.0.0.0\" in the manifest with this version (e.g. 1.0.0)")
	flag.Parse()
	manifest, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *ver != "" {
		v := strings.SplitN(strings.TrimPrefix(*ver, "v"), "-", 2)[0]
		for strings.Count(v, ".") < 3 {
			v += ".0"
		}
		manifest = bytes.Replace(manifest, []byte(`version="0.0.0.0"`), []byte(`version="`+v+`"`), 1)
	}
	if err := os.WriteFile(*out, build(manifest), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// resource directory header (16 bytes) followed by one ID entry (8 bytes)
func dir(b *bytes.Buffer, id uint32, target uint32) {
	le := binary.LittleEndian
	var h [16]byte
	le.PutUint16(h[14:], 1) // NumberOfIdEntries
	b.Write(h[:])
	var e [8]byte
	le.PutUint32(e[0:], id)
	le.PutUint32(e[4:], target)
	b.Write(e[:])
}

func build(manifest []byte) []byte {
	le := binary.LittleEndian
	// Layout of the .rsrc section:
	//   0: type dir   (RT_MANIFEST -> name dir)
	//  24: name dir   (ID 1        -> lang dir)
	//  48: lang dir   (0x0409      -> data entry)
	//  72: data entry (16 bytes, OffsetToData relocated)
	//  88: manifest bytes
	const dataEntry, dataOff = 72, 88
	var sec bytes.Buffer
	dir(&sec, rtManifest, 24|0x80000000)
	dir(&sec, 1, 48|0x80000000)
	dir(&sec, langEnUS, dataEntry)
	var de [16]byte
	le.PutUint32(de[0:], dataOff) // addend; ADDR32NB relocation adds the section RVA
	le.PutUint32(de[4:], uint32(len(manifest)))
	sec.Write(de[:])
	sec.Write(manifest)
	for sec.Len()%8 != 0 {
		sec.WriteByte(0)
	}

	const fileHdr, secHdr = 20, 40
	rawPtr := uint32(fileHdr + secHdr)
	relocPtr := rawPtr + uint32(sec.Len())
	symPtr := relocPtr + 10

	var f bytes.Buffer
	var h [fileHdr]byte
	le.PutUint16(h[0:], machineAMD64)
	le.PutUint16(h[2:], 1) // sections
	le.PutUint32(h[8:], symPtr)
	le.PutUint32(h[12:], 1) // symbols
	f.Write(h[:])

	var s [secHdr]byte
	copy(s[0:8], ".rsrc")
	le.PutUint32(s[16:], uint32(sec.Len())) // SizeOfRawData
	le.PutUint32(s[20:], rawPtr)
	le.PutUint32(s[24:], relocPtr)
	le.PutUint16(s[32:], 1) // NumberOfRelocations
	le.PutUint32(s[36:], sectionChars)
	f.Write(s[:])

	f.Write(sec.Bytes())

	var r [10]byte
	le.PutUint32(r[0:], dataEntry) // VirtualAddress of the field to relocate
	le.PutUint32(r[4:], 0)         // symbol index (.rsrc section symbol)
	le.PutUint16(r[8:], relAMD64Addr32NB)
	f.Write(r[:])

	var sym [18]byte
	copy(sym[0:8], ".rsrc")
	le.PutUint16(sym[12:], 1) // SectionNumber
	sym[16] = 3               // IMAGE_SYM_CLASS_STATIC
	f.Write(sym[:])

	f.Write([]byte{4, 0, 0, 0}) // empty string table
	return f.Bytes()
}
