// mksyso writes a COFF object (.syso) with Windows resources that the Go
// linker embeds into the .exe: an application manifest (RT_MANIFEST) and/or
// version information (RT_VERSION, shown in Properties -> Details). It
// replaces external tools such as "rsrc" or "goversioninfo", so the build
// needs nothing but Go.
//
//	go run ./tools/mksyso -version 1.0.0 -product winflowd \
//	    -description "winflowd setup" -filename winflowd-setup.exe \
//	    -manifest app.manifest -o rsrc_windows_amd64.syso
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	machineAMD64     = 0x8664
	rtVersion        = 16
	rtManifest       = 24
	relAMD64Addr32NB = 3
	sectionChars     = 0x40000040 // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
	langEnUS         = 0x0409
)

type resource struct {
	typ, id, lang uint32
	data          []byte
}

func main() {
	manifestPath := flag.String("manifest", "", "application manifest file (optional)")
	out := flag.String("o", "rsrc_windows_amd64.syso", "output .syso")
	ver := flag.String("version", "", "version (e.g. 1.0.0); also replaces version=\"0.0.0.0\" in the manifest")
	product := flag.String("product", "", "ProductName for the version resource (enables RT_VERSION)")
	desc := flag.String("description", "", "FileDescription")
	file := flag.String("filename", "", "OriginalFilename")
	company := flag.String("company", "", "CompanyName")
	copyright := flag.String("copyright", "", "LegalCopyright")
	flag.Parse()

	var res []resource
	if *product != "" {
		res = append(res, resource{rtVersion, 1, langEnUS, versionInfo(*ver, map[string]string{
			"CompanyName":      *company,
			"FileDescription":  *desc,
			"FileVersion":      cleanVersion(*ver),
			"InternalName":     strings.TrimSuffix(*file, ".exe"),
			"LegalCopyright":   *copyright,
			"OriginalFilename": *file,
			"ProductName":      *product,
			"ProductVersion":   cleanVersion(*ver),
		})})
	}
	if *manifestPath != "" {
		m, err := os.ReadFile(*manifestPath)
		if err != nil {
			fail(err)
		}
		if *ver != "" {
			m = bytes.Replace(m, []byte(`version="0.0.0.0"`), []byte(`version="`+fourPart(*ver)+`"`), 1)
		}
		res = append(res, resource{rtManifest, 1, langEnUS, m})
	}
	if len(res) == 0 {
		fail(fmt.Errorf("nothing to do: give -manifest and/or -product"))
	}
	if err := os.WriteFile(*out, build(res), 0o644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "mksyso:", err)
	os.Exit(1)
}

func cleanVersion(v string) string { return strings.SplitN(strings.TrimPrefix(v, "v"), "-", 2)[0] }

func fourPart(v string) string {
	v = cleanVersion(v)
	if v == "" {
		v = "0"
	}
	for strings.Count(v, ".") < 3 {
		v += ".0"
	}
	return v
}

func versionNumbers(v string) (ms, ls uint32) {
	var n [4]uint32
	for i, p := range strings.Split(fourPart(v), ".") {
		if i < 4 {
			x, _ := strconv.ParseUint(p, 10, 16)
			n[i] = uint32(x)
		}
	}
	return n[0]<<16 | n[1], n[2]<<16 | n[3]
}

// ---- VS_VERSIONINFO ----

func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(u)+2)
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return append(b, 0, 0)
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// block encodes one version-resource node: wLength, wValueLength, wType,
// szKey, padding, Value, padding, Children.
func block(key string, value []byte, valueLen uint16, text bool, children ...[]byte) []byte {
	b := make([]byte, 6)
	b = append(b, utf16z(key)...)
	b = pad4(b)
	b = append(b, value...)
	for _, c := range children {
		b = pad4(b)
		b = append(b, c...)
	}
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], valueLen)
	if text {
		binary.LittleEndian.PutUint16(b[4:], 1)
	}
	return b
}

func versionInfo(ver string, strs map[string]string) []byte {
	ms, ls := versionNumbers(ver)
	fixed := make([]byte, 52)
	le := binary.LittleEndian
	le.PutUint32(fixed[0:], 0xFEEF04BD) // signature
	le.PutUint32(fixed[4:], 0x00010000) // structure version
	le.PutUint32(fixed[8:], ms)         // file version
	le.PutUint32(fixed[12:], ls)
	le.PutUint32(fixed[16:], ms) // product version
	le.PutUint32(fixed[20:], ls)
	le.PutUint32(fixed[24:], 0x3F)    // file flags mask
	le.PutUint32(fixed[32:], 0x40004) // VOS_NT_WINDOWS32
	le.PutUint32(fixed[36:], 1)       // VFT_APP

	keys := make([]string, 0, len(strs))
	for k, v := range strs {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var strings_ [][]byte
	for _, k := range keys {
		v := utf16z(strs[k])
		strings_ = append(strings_, block(k, v, uint16(len(v)/2), true))
	}
	table := block("040904B0", nil, 0, true, strings_...)
	sfi := block("StringFileInfo", nil, 0, true, table)
	trans := make([]byte, 4)
	le.PutUint16(trans[0:], langEnUS)
	le.PutUint16(trans[2:], 1200) // Unicode code page
	vfi := block("VarFileInfo", nil, 0, true, block("Translation", trans, 4, false))
	return block("VS_VERSION_INFO", fixed, 52, false, sfi, vfi)
}

// ---- COFF object with a .rsrc section ----

func build(res []resource) []byte {
	le := binary.LittleEndian
	sort.Slice(res, func(i, j int) bool { return res[i].typ < res[j].typ })
	n := len(res)

	// Layout: root dir (16 + 8n), then per resource: name dir (24) and
	// language dir (24), then n data entries (16 each), then the data.
	rootLen := 16 + 8*n
	nameOff := func(i int) int { return rootLen + 48*i }
	langOff := func(i int) int { return nameOff(i) + 24 }
	entryOff := func(i int) int { return rootLen + 48*n + 16*i }
	dataStart := rootLen + 48*n + 16*n

	var sec bytes.Buffer
	dirHdr := func(entries int) {
		var h [16]byte
		le.PutUint16(h[14:], uint16(entries)) // NumberOfIdEntries
		sec.Write(h[:])
	}
	entry := func(id uint32, target uint32) {
		var e [8]byte
		le.PutUint32(e[0:], id)
		le.PutUint32(e[4:], target)
		sec.Write(e[:])
	}
	dirHdr(n)
	for i, r := range res {
		entry(r.typ, uint32(nameOff(i))|0x80000000)
	}
	for i, r := range res {
		dirHdr(1)
		entry(r.id, uint32(langOff(i))|0x80000000)
		dirHdr(1)
		entry(r.lang, uint32(entryOff(i)))
	}
	dataOff := make([]int, n)
	off := dataStart
	for i, r := range res {
		dataOff[i] = off
		off += (len(r.data) + 7) &^ 7
	}
	for i, r := range res {
		var de [16]byte
		le.PutUint32(de[0:], uint32(dataOff[i])) // addend; ADDR32NB adds the section RVA
		le.PutUint32(de[4:], uint32(len(r.data)))
		sec.Write(de[:])
	}
	for _, r := range res {
		sec.Write(r.data)
		for sec.Len()%8 != 0 {
			sec.WriteByte(0)
		}
	}

	const fileHdr, secHdr = 20, 40
	rawPtr := uint32(fileHdr + secHdr)
	relocPtr := rawPtr + uint32(sec.Len())
	symPtr := relocPtr + uint32(10*n)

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
	le.PutUint16(s[32:], uint16(n)) // NumberOfRelocations
	le.PutUint32(s[36:], sectionChars)
	f.Write(s[:])
	f.Write(sec.Bytes())

	for i := range res {
		var r [10]byte
		le.PutUint32(r[0:], uint32(entryOff(i))) // field to relocate: OffsetToData
		le.PutUint32(r[4:], 0)                   // symbol index (.rsrc section symbol)
		le.PutUint16(r[8:], relAMD64Addr32NB)
		f.Write(r[:])
	}

	var sym [18]byte
	copy(sym[0:8], ".rsrc")
	le.PutUint16(sym[12:], 1) // SectionNumber
	sym[16] = 3               // IMAGE_SYM_CLASS_STATIC
	f.Write(sym[:])
	f.Write([]byte{4, 0, 0, 0}) // empty string table
	return f.Bytes()
}
