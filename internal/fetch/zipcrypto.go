package fetch

import (
	"archive/zip"
	"compress/flate"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
)

// SamplePassword is the malware-dataset convention for encrypted zips (guide §12 rule 5).
var SamplePassword = []byte("infected")

// ErrPassword means an encrypted entry's check byte didn't match: wrong password.
var ErrPassword = errors.New("zip: wrong password")

// zipCrypto is PKWARE's traditional zip encryption (APPNOTE §6.1): three 32-bit keys updated per
// plaintext byte with CRC-32 steps. Weak, and only here because the sample datasets use it; Go's
// archive/zip reads the raw bytes but doesn't decrypt.
type zipCrypto struct{ k0, k1, k2 uint32 }

func crcStep(crc uint32, b byte) uint32 { return crc32.IEEETable[byte(crc)^b] ^ (crc >> 8) }

func newZipCrypto(password []byte) *zipCrypto {
	z := &zipCrypto{0x12345678, 0x23456789, 0x34567890}
	for _, b := range password {
		z.update(b)
	}
	return z
}

func (z *zipCrypto) update(p byte) {
	z.k0 = crcStep(z.k0, p)
	z.k1 = (z.k1+z.k0&0xff)*134775813 + 1
	z.k2 = crcStep(z.k2, byte(z.k1>>24))
}

func (z *zipCrypto) decrypt(buf []byte) {
	for i, c := range buf {
		t := uint16(z.k2 | 2)
		p := c ^ byte((t*(t^1))>>8)
		z.update(p)
		buf[i] = p
	}
}

type decryptReader struct {
	r io.Reader
	z *zipCrypto
}

func (d *decryptReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.z.decrypt(p[:n])
	return n, err
}

// crcReader fails at EOF if the data's CRC-32 isn't the header's: a corrupt or tampered entry,
// or (1 in 256 times) a wrong password that slipped past the one-byte check.
type crcReader struct {
	r    io.Reader
	h    hash.Hash32
	want uint32
}

func (c *crcReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.h.Write(p[:n])
	if err == io.EOF && c.h.Sum32() != c.want {
		return n, fmt.Errorf("zip: checksum mismatch")
	}
	return n, err
}

// openEncrypted opens a ZipCrypto-encrypted entry. AES entries (method 99, WinZip) are refused.
func openEncrypted(zf *zip.File, password []byte) (io.ReadCloser, error) {
	if zf.Method == 99 {
		return nil, fmt.Errorf("%s: AES-encrypted zip entries are not supported", zf.Name)
	}
	raw, err := zf.OpenRaw()
	if err != nil {
		return nil, err
	}
	z := newZipCrypto(password)
	hdr := make([]byte, 12)
	if _, err := io.ReadFull(raw, hdr); err != nil {
		return nil, fmt.Errorf("%s: encryption header: %w", zf.Name, err)
	}
	z.decrypt(hdr)
	// the last header byte repeats the CRC's high byte, or the DOS time's when a data descriptor
	// follows the entry (flag bit 3: the CRC wasn't known when the header was written)
	check := byte(zf.CRC32 >> 24)
	if zf.Flags&0x8 != 0 {
		// the raw DOS field, not Modified (which may come from an extended-timestamp extra field)
		check = byte(zf.ModifiedTime >> 8)
	}
	if hdr[11] != check {
		return nil, fmt.Errorf("%s: %w", zf.Name, ErrPassword)
	}
	var r io.Reader = &decryptReader{raw, z}
	switch zf.Method {
	case zip.Store:
	case zip.Deflate:
		r = flate.NewReader(r)
	default:
		return nil, fmt.Errorf("%s: compression method %d not supported", zf.Name, zf.Method)
	}
	return io.NopCloser(&crcReader{r: r, h: crc32.NewIEEE(), want: zf.CRC32}), nil
}
