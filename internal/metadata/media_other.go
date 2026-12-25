package metadata

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"regexp"
	"strings"
	"unicode/utf16"
)

// extractMP3 parses ID3v2.3 / ID3v2.4 frames (Title, Artist, Album, Year, Genre).
func extractMP3(r io.ReadSeeker, size int64, info *Info) {
	info.AudioCodec = "MP3"
	var hdr [10]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil || string(hdr[:3]) != "ID3" {
		return
	}
	ver := hdr[3]
	if ver != 3 && ver != 4 {
		return
	}
	tagSize := int(hdr[6]&0x7F)<<21 | int(hdr[7]&0x7F)<<14 | int(hdr[8]&0x7F)<<7 | int(hdr[9]&0x7F)
	if tagSize <= 0 || tagSize > 512*1024 {
		tagSize = 64 * 1024
	}
	buf := make([]byte, tagSize)
	n, _ := io.ReadFull(r, buf)
	buf = buf[:n]

	pos := 0
	for pos+10 <= len(buf) {
		frameID := string(buf[pos : pos+4])
		if frameID[0] == 0 {
			break
		}
		var fSize int
		if ver == 4 {
			fSize = int(buf[pos+4]&0x7F)<<21 | int(buf[pos+5]&0x7F)<<14 | int(buf[pos+6]&0x7F)<<7 | int(buf[pos+7]&0x7F)
		} else {
			fSize = int(binary.BigEndian.Uint32(buf[pos+4 : pos+8]))
		}
		pos += 10
		if fSize <= 0 || pos+fSize > len(buf) {
			break
		}
		payload := buf[pos : pos+fSize]
		pos += fSize

		text := decodeID3Text(payload)
		if text == "" {
			continue
		}
		switch frameID {
		case "TIT2":
			info.Title = text
		case "TPE1":
			info.Artist = text
		case "TALB":
			info.Album = text
		case "TDRC", "TYER":
			if info.TakenAt == "" {
				info.TakenAt = text
			}
		case "TCON":
			info.setExtra("Genre", text)
		}
	}
}

func decodeID3Text(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	enc := b[0]
	raw := b[1:]
	switch enc {
	case 0, 3: // ISO-8859-1 or UTF-8
		return strings.TrimSpace(string(bytes.TrimRight(raw, "\x00")))
	case 1, 2: // UTF-16
		var bo binary.ByteOrder = binary.BigEndian
		if enc == 1 && len(raw) >= 2 {
			if raw[0] == 0xFF && raw[1] == 0xFE {
				bo = binary.LittleEndian
				raw = raw[2:]
			} else if raw[0] == 0xFE && raw[1] == 0xFF {
				raw = raw[2:]
			}
		}
		u16 := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			v := bo.Uint16(raw[i : i+2])
			if v == 0 {
				break
			}
			u16 = append(u16, v)
		}
		return strings.TrimSpace(string(utf16.Decode(u16)))
	default:
		return ""
	}
}

// extractFLAC parses STREAMINFO audio geometry and VORBIS_COMMENT tags.
func extractFLAC(r io.ReadSeeker, size int64, info *Info) {
	info.AudioCodec = "FLAC"
	if _, err := r.Seek(4, io.SeekStart); err != nil {
		return
	}
	var hdr [4]byte
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		isLast := (hdr[0] & 0x80) != 0
		blockType := hdr[0] & 0x7F
		length := int64(hdr[1])<<16 | int64(hdr[2])<<8 | int64(hdr[3])

		if blockType == 0 && length >= 34 && length <= 64 {
			buf := make([]byte, length)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			sr := int(buf[10])<<12 | int(buf[11])<<4 | int(buf[12]>>4)
			ch := int((buf[12]>>1)&0x07) + 1
			totalSamples := uint64(buf[13]&0x0F)<<32 | uint64(binary.BigEndian.Uint32(buf[14:18]))
			info.SampleRateHz = sr
			info.Channels = ch
			if sr > 0 && totalSamples > 0 {
				info.DurationSec = math.Round((float64(totalSamples)/float64(sr))*100) / 100
			}
		} else if blockType == 4 && length > 8 && length <= 256*1024 {
			buf := make([]byte, length)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			parseVorbisComments(buf, info)
		} else {
			if _, err := r.Seek(length, io.SeekCurrent); err != nil {
				return
			}
		}
		if isLast {
			return
		}
	}
}

func parseVorbisComments(buf []byte, info *Info) {
	if len(buf) < 8 {
		return
	}
	vendorLen := int(binary.LittleEndian.Uint32(buf[0:4]))
	pos := 4 + vendorLen
	if pos+4 > len(buf) {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[pos : pos+4]))
	pos += 4
	for i := 0; i < count && pos+4 <= len(buf); i++ {
		cLen := int(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if cLen < 0 || pos+cLen > len(buf) {
			break
		}
		kv := string(buf[pos : pos+cLen])
		pos += cLen
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			k := strings.ToUpper(kv[:eq])
			v := strings.TrimSpace(kv[eq+1:])
			switch k {
			case "TITLE":
				info.Title = v
			case "ARTIST":
				info.Artist = v
			case "ALBUM":
				info.Album = v
			case "DATE":
				info.TakenAt = v
			case "GENRE":
				info.setExtra("Genre", v)
			}
		}
	}
}

// extractWAV parses RIFF/WAVE fmt and data chunks for sample rate, channels, and duration.
func extractWAV(r io.ReadSeeker, size int64, info *Info) {
	info.AudioCodec = "PCM"
	if _, err := r.Seek(12, io.SeekStart); err != nil {
		return
	}
	var byteRate uint32
	var hdr [8]byte
	for i := 0; i < 64; i++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		id := string(hdr[:4])
		sz := int64(binary.LittleEndian.Uint32(hdr[4:8]))
		padded := sz + (sz & 1)
		if id == "fmt " && sz >= 16 && sz <= 128 {
			buf := make([]byte, padded)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			info.Channels = int(binary.LittleEndian.Uint16(buf[2:4]))
			info.SampleRateHz = int(binary.LittleEndian.Uint32(buf[4:8]))
			byteRate = binary.LittleEndian.Uint32(buf[8:12])
		} else if id == "data" && byteRate > 0 && sz > 0 {
			info.DurationSec = math.Round((float64(sz)/float64(byteRate))*100) / 100
			return
		} else {
			if _, err := r.Seek(padded, io.SeekCurrent); err != nil {
				return
			}
		}
	}
}

var pdfFieldRe = regexp.MustCompile(`/(Title|Author|Subject|Creator|Producer|CreationDate)\s*\(([^()]{1,256})\)`)

// extractPDF reads the PDF header and trailer window to pull /Info document properties.
func extractPDF(r io.ReadSeeker, size int64, info *Info) {
	head := readSliceAt(r, 0, minInt64(size, 32*1024))
	if len(head) >= 8 && bytes.HasPrefix(head, []byte("%PDF-")) {
		endLine := bytes.IndexAny(head[:min(len(head), 16)], "\r\n")
		if endLine > 5 {
			info.Format = "PDF " + string(head[5:endLine])
		}
	}

	var combined []byte
	combined = append(combined, head...)
	if size > 32*1024 {
		tailOff := size - 64*1024
		if tailOff < 32*1024 {
			tailOff = 32 * 1024
		}
		combined = append(combined, readSliceAt(r, tailOff, size-tailOff)...)
	}

	matches := pdfFieldRe.FindAllSubmatch(combined, 32)
	for _, m := range matches {
		key := string(m[1])
		val := strings.TrimSpace(string(m[2]))
		if val == "" {
			continue
		}
		switch key {
		case "Title":
			if info.Title == "" {
				info.Title = val
			}
		case "Author":
			if info.Author == "" {
				info.Author = val
			}
		case "Creator":
			if info.Software == "" {
				info.Software = val
			}
		case "Producer":
			info.setExtra("Producer", val)
		case "Subject":
			info.setExtra("Subject", val)
		case "CreationDate":
			if info.TakenAt == "" {
				info.TakenAt = formatPDFDate(val)
			}
		}
	}
}

func formatPDFDate(raw string) string {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "D:")
	if len(s) >= 14 {
		return s[0:4] + "-" + s[4:6] + "-" + s[6:8] + " " + s[8:10] + ":" + s[10:12] + ":" + s[12:14]
	}
	return raw
}
