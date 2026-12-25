package metadata

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const macEpochOffsetSec = 2082844800 // Seconds between 1904-01-01 and 1970-01-01.

var iso6709Re = regexp.MustCompile(`^([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?`)

// extractISOBMFF walks top-level MP4/MOV/M4A/HEIC boxes via io.ReadSeeker, skipping mdat payloads.
func extractISOBMFF(r io.ReadSeeker, size int64, ext string, info *Info) {
	if size <= 0 {
		if end, err := r.Seek(0, io.SeekEnd); err == nil {
			size = end
		}
	}
	if size < 8 {
		return
	}

	var majorBrand string
	var heicExifItemID uint32
	var heicExifFound bool
	var heicExifOff, heicExifLen int64

	walkBoxes(r, 0, size, 0, func(bType string, dataStart, boxEnd int64) {
		boxSize := boxEnd - dataStart
		switch bType {
		case "ftyp":
			if boxSize >= 4 {
				buf := readSliceAt(r, dataStart, minInt64(boxSize, 64))
				if len(buf) >= 4 {
					majorBrand = strings.TrimSpace(string(buf[:4]))
					applyBrandFormat(majorBrand, ext, info)
				}
			}

		case "moov":
			parseMoov(r, dataStart, boxEnd, info)

		case "meta":
			// Top-level meta box (standard in HEIC/HEIF photos).
			metaStart := metaChildrenStart(r, dataStart, boxEnd)
			walkBoxes(r, metaStart, boxEnd, 1, func(ct string, cStart, cEnd int64) {
				switch ct {
				case "iprp":
					parseHEICIPRP(r, cStart, cEnd, info)
				case "iinf":
					if id, ok := findHEICExifItemID(r, cStart, cEnd); ok {
						heicExifItemID = id
						heicExifFound = true
					}
				case "iloc":
					if heicExifFound {
						if off, ln, ok := findHEICItemExtent(r, cStart, cEnd, heicExifItemID); ok {
							heicExifOff = off
							heicExifLen = ln
						}
					}
				}
			})
		}
	})

	if heicExifFound && heicExifLen > 12 && heicExifLen <= 256*1024 && heicExifOff+heicExifLen <= size {
		raw := readSliceAt(r, heicExifOff, heicExifLen)
		if len(raw) > 12 {
			// Per ISO/IEC 23008-12, HEIC Exif items start with a 4-byte offset to the TIFF header.
			tiffOff := int(binary.BigEndian.Uint32(raw[:4]))
			start := 4 + tiffOff
			if start >= 4 && start+8 <= len(raw) {
				parseTIFFEXIF(raw[start:], info)
			}
		}
	}

	if info.Format == "" {
		applyBrandFormat(majorBrand, ext, info)
	}
}

func applyBrandFormat(brand, ext string, info *Info) {
	b := strings.ToLower(strings.TrimSpace(brand))
	switch {
	case b == "heic" || b == "heix" || b == "mif1" || b == "hevc" || ext == "heic" || ext == "heif":
		info.Category = "image"
		info.Format = "HEIC"
	case b == "avif" || ext == "avif":
		info.Category = "image"
		info.Format = "AVIF"
	case b == "qt" || ext == "mov":
		info.Category = "video"
		info.Format = "QuickTime MOV"
	case b == "m4a" || ext == "m4a":
		info.Category = "audio"
		info.Format = "M4A Audio"
	default:
		if info.Category == "other" || info.Category == "" {
			info.Category = "video"
		}
		info.Format = "MP4"
	}
}

func parseMoov(r io.ReadSeeker, start, end int64, info *Info) {
	walkBoxes(r, start, end, 1, func(bType string, dataStart, boxEnd int64) {
		switch bType {
		case "mvhd":
			parseMVHD(r, dataStart, boxEnd-dataStart, info)
		case "trak":
			parseTrak(r, dataStart, boxEnd, info)
		case "udta":
			parseUDTA(r, dataStart, boxEnd, info)
		case "meta":
			parseMetaTags(r, dataStart, boxEnd, info)
		}
	})
}

func parseMVHD(r io.ReadSeeker, start, size int64, info *Info) {
	buf := readSliceAt(r, start, minInt64(size, 64))
	if len(buf) < 20 {
		return
	}
	ver := buf[0]
	var creationSec, duration uint64
	var timescale uint32
	if ver == 1 && len(buf) >= 32 {
		creationSec = binary.BigEndian.Uint64(buf[4:12])
		timescale = binary.BigEndian.Uint32(buf[20:24])
		duration = binary.BigEndian.Uint64(buf[24:32])
	} else {
		creationSec = uint64(binary.BigEndian.Uint32(buf[4:8]))
		timescale = binary.BigEndian.Uint32(buf[12:16])
		duration = uint64(binary.BigEndian.Uint32(buf[16:20]))
	}
	if timescale > 0 && duration > 0 {
		info.DurationSec = math.Round((float64(duration)/float64(timescale))*100) / 100
	}
	if creationSec > macEpochOffsetSec && info.TakenAt == "" {
		ts := time.Unix(int64(creationSec-macEpochOffsetSec), 0).UTC()
		if ts.Year() >= 1980 && ts.Year() <= 2100 {
			info.TakenAt = ts.Format("2006-01-02 15:04:05 UTC")
		}
	}
}

func parseTrak(r io.ReadSeeker, start, end int64, info *Info) {
	var tkWidth, tkHeight int
	var handlerType, codec4CC string

	walkBoxes(r, start, end, 2, func(bType string, dataStart, boxEnd int64) {
		switch bType {
		case "tkhd":
			buf := readSliceAt(r, dataStart, minInt64(boxEnd-dataStart, 100))
			if len(buf) < 84 {
				return
			}
			wOff := 76
			if buf[0] == 1 {
				wOff = 88
			}
			if len(buf) >= wOff+8 {
				tkWidth = int(binary.BigEndian.Uint32(buf[wOff:wOff+4]) >> 16)
				tkHeight = int(binary.BigEndian.Uint32(buf[wOff+4:wOff+8]) >> 16)
			}
		case "mdia":
			walkBoxes(r, dataStart, boxEnd, 3, func(mt string, mStart, mEnd int64) {
				switch mt {
				case "hdlr":
					buf := readSliceAt(r, mStart, minInt64(mEnd-mStart, 24))
					if len(buf) >= 12 {
						handlerType = string(buf[8:12])
					}
				case "minf":
					walkBoxes(r, mStart, mEnd, 4, func(nt string, nStart, nEnd int64) {
						if nt != "stbl" {
							return
						}
						walkBoxes(r, nStart, nEnd, 5, func(st string, sStart, sEnd int64) {
							if st != "stsd" {
								return
							}
							buf := readSliceAt(r, sStart, minInt64(sEnd-sStart, 64))
							if len(buf) >= 16 {
								codec4CC = strings.TrimSpace(string(buf[12:16]))
								if tkWidth == 0 && len(buf) >= 44 && handlerType == "vide" {
									tkWidth = int(binary.BigEndian.Uint16(buf[40:42]))
									tkHeight = int(binary.BigEndian.Uint16(buf[42:44]))
								}
							}
						})
					})
				}
			})
		}
	})

	if handlerType == "vide" {
		info.Category = "video"
		if tkWidth > 0 && tkHeight > 0 && info.Width == 0 {
			info.Width = tkWidth
			info.Height = tkHeight
		}
		if codec4CC != "" && info.VideoCodec == "" {
			info.VideoCodec = friendlyCodecName(codec4CC)
		}
	} else if handlerType == "soun" {
		if codec4CC != "" && info.AudioCodec == "" {
			info.AudioCodec = friendlyCodecName(codec4CC)
		}
	}
}

func parseUDTA(r io.ReadSeeker, start, end int64, info *Info) {
	walkBoxes(r, start, end, 2, func(bType string, dataStart, boxEnd int64) {
		size := boxEnd - dataStart
		switch bType {
		case "meta":
			parseMetaTags(r, dataStart, boxEnd, info)
		case "\xa9xyz":
			raw := readSliceAt(r, dataStart, minInt64(size, 256))
			if loc := parseISO6709String(extractQuickTimeText(raw)); loc != nil {
				info.GPS = loc
			}
		case "\xa9mak":
			if info.CameraMake == "" {
				info.CameraMake = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 128)))
			}
		case "\xa9mod":
			if info.CameraModel == "" {
				info.CameraModel = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 128)))
			}
		case "\xa9swr", "\xa9too":
			if info.Software == "" {
				info.Software = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 128)))
			}
		case "\xa9nam":
			if info.Title == "" {
				info.Title = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 256)))
			}
		case "\xa9ART":
			if info.Artist == "" {
				info.Artist = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 256)))
			}
		case "\xa9alb":
			if info.Album == "" {
				info.Album = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 256)))
			}
		case "\xa9day":
			if info.TakenAt == "" {
				info.TakenAt = extractQuickTimeText(readSliceAt(r, dataStart, minInt64(size, 64)))
			}
		}
	})
}

func parseMetaTags(r io.ReadSeeker, start, end int64, info *Info) {
	metaStart := metaChildrenStart(r, start, end)
	keys := make(map[uint32]string)

	walkBoxes(r, metaStart, end, 3, func(bType string, dataStart, boxEnd int64) {
		switch bType {
		case "keys":
			buf := readSliceAt(r, dataStart, minInt64(boxEnd-dataStart, 64*1024))
			if len(buf) < 8 {
				return
			}
			entryCount := binary.BigEndian.Uint32(buf[4:8])
			off := 8
			for idx := uint32(1); idx <= entryCount && off+8 <= len(buf); idx++ {
				kSize := int(binary.BigEndian.Uint32(buf[off : off+4]))
				if kSize < 8 || off+kSize > len(buf) {
					break
				}
				keys[idx] = strings.TrimSpace(string(buf[off+8 : off+kSize]))
				off += kSize
			}

		case "ilst":
			walkBoxes(r, dataStart, boxEnd, 4, func(itemType string, iStart, iEnd int64) {
				// Resolve either Apple 1-based key index or standard iTunes 4CC atom.
				keyName := itemType
				if len(itemType) == 4 {
					idx := binary.BigEndian.Uint32([]byte(itemType))
					if mapped, ok := keys[idx]; ok {
						keyName = mapped
					}
				}
				var val string
				walkBoxes(r, iStart, iEnd, 5, func(dt string, dStart, dEnd int64) {
					if dt != "data" || val != "" {
						return
					}
					buf := readSliceAt(r, dStart, minInt64(dEnd-dStart, 512))
					if len(buf) > 8 {
						val = strings.TrimSpace(string(bytes.TrimRight(buf[8:], "\x00")))
					}
				})
				if val == "" {
					return
				}

				switch keyName {
				case "com.apple.quicktime.location.ISO6709", "\xa9xyz":
					if loc := parseISO6709String(val); loc != nil {
						info.GPS = loc
					}
				case "com.apple.quicktime.make", "\xa9mak":
					info.CameraMake = val
				case "com.apple.quicktime.model", "\xa9mod":
					info.CameraModel = val
				case "com.apple.quicktime.software", "\xa9too":
					info.Software = val
				case "com.apple.quicktime.creationdate", "\xa9day":
					info.TakenAt = val
				case "\xa9nam", "com.apple.quicktime.title":
					info.Title = val
				case "\xa9ART", "com.apple.quicktime.artist":
					info.Artist = val
				case "\xa9alb", "com.apple.quicktime.album":
					info.Album = val
				}
			})
		}
	})
}

// metaChildrenStart detects whether a meta box includes the 4-byte FullBox version/flags prefix.
func metaChildrenStart(r io.ReadSeeker, start, end int64) int64 {
	peek := readSliceAt(r, start, minInt64(end-start, 16))
	if len(peek) >= 12 {
		afterFullBox := string(peek[8:12])
		if isKnownMetaChild(afterFullBox) {
			return start + 4
		}
	}
	return start
}

func isKnownMetaChild(t string) bool {
	switch t {
	case "hdlr", "keys", "ilst", "pitm", "iinf", "iloc", "iprp", "dinf", "idat":
		return true
	default:
		return false
	}
}

func parseHEICIPRP(r io.ReadSeeker, start, end int64, info *Info) {
	walkBoxes(r, start, end, 2, func(bType string, dataStart, boxEnd int64) {
		if bType != "ipco" {
			return
		}
		walkBoxes(r, dataStart, boxEnd, 3, func(pt string, pStart, pEnd int64) {
			if pt == "ispe" && info.Width == 0 {
				buf := readSliceAt(r, pStart, minInt64(pEnd-pStart, 16))
				if len(buf) >= 12 {
					info.Width = int(binary.BigEndian.Uint32(buf[4:8]))
					info.Height = int(binary.BigEndian.Uint32(buf[8:12]))
				}
			}
		})
	})
}

func findHEICExifItemID(r io.ReadSeeker, start, end int64) (uint32, bool) {
	buf := readSliceAt(r, start, minInt64(end-start, 32*1024))
	if len(buf) < 8 {
		return 0, false
	}
	off := 6
	if buf[0] > 0 {
		off = 8
	}
	var foundID uint32
	var found bool
	walkBoxes(bytes.NewReader(buf[off:]), 0, int64(len(buf)-off), 2, func(bType string, dStart, bEnd int64) {
		if bType != "infe" || found {
			return
		}
		eb := buf[off+int(dStart) : off+int(bEnd)]
		if len(eb) < 12 {
			return
		}
		ver := eb[0]
		if ver == 2 && len(eb) >= 12 && string(eb[8:12]) == "Exif" {
			foundID = uint32(binary.BigEndian.Uint16(eb[4:6]))
			found = true
		} else if ver == 3 && len(eb) >= 14 && string(eb[10:14]) == "Exif" {
			foundID = binary.BigEndian.Uint32(eb[4:8])
			found = true
		}
	})
	return foundID, found
}

func findHEICItemExtent(r io.ReadSeeker, start, end int64, targetID uint32) (int64, int64, bool) {
	buf := readSliceAt(r, start, minInt64(end-start, 64*1024))
	if len(buf) < 8 {
		return 0, 0, false
	}
	ver := buf[0]
	offSize := int(buf[4] >> 4)
	lenSize := int(buf[4] & 0x0F)
	baseOffSize := int(buf[5] >> 4)
	idxSize := 0
	if ver == 1 || ver == 2 {
		idxSize = int(buf[5] & 0x0F)
	}
	pos := 6
	var itemCount uint32
	if ver < 2 {
		if pos+2 > len(buf) {
			return 0, 0, false
		}
		itemCount = uint32(binary.BigEndian.Uint16(buf[pos : pos+2]))
		pos += 2
	} else {
		if pos+4 > len(buf) {
			return 0, 0, false
		}
		itemCount = binary.BigEndian.Uint32(buf[pos : pos+4])
		pos += 4
	}

	for i := uint32(0); i < itemCount && pos < len(buf); i++ {
		var itemID uint32
		if ver < 2 {
			if pos+2 > len(buf) {
				break
			}
			itemID = uint32(binary.BigEndian.Uint16(buf[pos : pos+2]))
			pos += 2
		} else {
			if pos+4 > len(buf) {
				break
			}
			itemID = binary.BigEndian.Uint32(buf[pos : pos+4])
			pos += 4
		}
		if ver == 1 || ver == 2 {
			pos += 2 // construction_method
		}
		pos += 2 // data_reference_index
		baseOff, ok := readNBytesBE(buf, pos, baseOffSize)
		if !ok {
			break
		}
		pos += baseOffSize
		if pos+2 > len(buf) {
			break
		}
		extCount := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
		pos += 2

		for e := 0; e < extCount; e++ {
			if idxSize > 0 {
				pos += idxSize
			}
			eOff, ok1 := readNBytesBE(buf, pos, offSize)
			pos += offSize
			eLen, ok2 := readNBytesBE(buf, pos, lenSize)
			pos += lenSize
			if !ok1 || !ok2 {
				return 0, 0, false
			}
			if itemID == targetID && eLen > 0 {
				return int64(baseOff + eOff), int64(eLen), true
			}
		}
	}
	return 0, 0, false
}

func readNBytesBE(buf []byte, off, n int) (uint64, bool) {
	if n == 0 {
		return 0, true
	}
	if n < 0 || n > 8 || off+n > len(buf) {
		return 0, false
	}
	var v uint64
	for i := 0; i < n; i++ {
		v = (v << 8) | uint64(buf[off+i])
	}
	return v, true
}

func walkBoxes(r io.ReadSeeker, start, end int64, depth int, fn func(bType string, dataStart, boxEnd int64)) {
	if depth > 8 || start >= end {
		return
	}
	pos := start
	var hdr [8]byte
	for count := 0; count < 512 && pos+8 <= end; count++ {
		if _, err := r.Seek(pos, io.SeekStart); err != nil {
			return
		}
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		sz := int64(binary.BigEndian.Uint32(hdr[:4]))
		bType := string(hdr[4:8])
		dataStart := pos + 8

		if sz == 1 {
			var extSz [8]byte
			if _, err := io.ReadFull(r, extSz[:]); err != nil {
				return
			}
			sz = int64(binary.BigEndian.Uint64(extSz[:]))
			dataStart = pos + 16
		} else if sz == 0 {
			sz = end - pos
		}

		boxEnd := pos + sz
		if sz < 8 || boxEnd < dataStart || boxEnd > end {
			return
		}

		// Never read gigabytes of raw media data.
		if bType != "mdat" && bType != "free" && bType != "skip" && bType != "wide" {
			fn(bType, dataStart, boxEnd)
		}
		pos = boxEnd
	}
}

func readSliceAt(r io.ReadSeeker, off, n int64) []byte {
	if n <= 0 {
		return nil
	}
	if _, err := r.Seek(off, io.SeekStart); err != nil {
		return nil
	}
	buf := make([]byte, n)
	got, _ := io.ReadFull(r, buf)
	return buf[:got]
}

func extractQuickTimeText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	// QuickTime udta strings often start with 2B text length + 2B language code.
	if len(raw) >= 4 {
		declared := int(binary.BigEndian.Uint16(raw[:2]))
		if declared > 0 && declared <= len(raw)-4 {
			return strings.TrimSpace(string(bytes.TrimRight(raw[4:4+declared], "\x00")))
		}
	}
	return strings.TrimSpace(string(bytes.TrimRight(raw, "\x00")))
}

// parseISO6709String parses standard mobile video GPS coordinates like "+30.2672-097.7431+149.000/".
func parseISO6709String(s string) *GPSLocation {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// Strip any leading non-sign characters if present.
	if idx := strings.IndexAny(s, "+-"); idx > 0 {
		s = s[idx:]
	}
	m := iso6709Re.FindStringSubmatch(s)
	if len(m) < 3 {
		return nil
	}
	lat, err1 := strconv.ParseFloat(m[1], 64)
	lon, err2 := strconv.ParseFloat(m[2], 64)
	if err1 != nil || err2 != nil || lat < -90 || lat > 90 || lon < -180 || lon > 180 || (lat == 0 && lon == 0) {
		return nil
	}
	gps := &GPSLocation{
		Latitude:  math.Round(lat*1e6) / 1e6,
		Longitude: math.Round(lon*1e6) / 1e6,
	}
	if len(m) >= 4 && m[3] != "" {
		if alt, err := strconv.ParseFloat(m[3], 64); err == nil {
			rounded := math.Round(alt*10) / 10
			gps.AltitudeM = &rounded
		}
	}
	gps.Formatted = formatGPS(gps.Latitude, gps.Longitude)
	return gps
}

func friendlyCodecName(fourCC string) string {
	switch strings.ToLower(strings.TrimSpace(fourCC)) {
	case "avc1", "avc3":
		return "H.264 / AVC"
	case "hvc1", "hev1":
		return "H.265 / HEVC"
	case "av01":
		return "AV1"
	case "vp09":
		return "VP9"
	case "mp4v":
		return "MPEG-4"
	case "mp4a":
		return "AAC"
	case "opus":
		return "Opus"
	case "alac":
		return "Apple Lossless (ALAC)"
	case "ac-3":
		return "Dolby AC-3"
	case "ec-3":
		return "Dolby E-AC-3"
	case "flac":
		return "FLAC"
	default:
		return strings.ToUpper(fourCC)
	}
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
