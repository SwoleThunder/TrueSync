package metadata

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

// parseTIFFEXIF decodes TIFF-structured EXIF blocks (IFD0, ExifIFD, and GPSInfo IFD).
func parseTIFFEXIF(data []byte, info *Info) {
	if len(data) < 8 {
		return
	}

	var bo binary.ByteOrder
	switch string(data[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return
	}

	if bo.Uint16(data[2:4]) != 42 {
		return
	}
	ifd0Offset := int(bo.Uint32(data[4:8]))
	if ifd0Offset < 8 || ifd0Offset+2 > len(data) {
		return
	}

	var exifOffset, gpsOffset int
	var fallbackDate string

	walkIFD(data, bo, ifd0Offset, func(tag, typ uint16, count uint32, valOff int) {
		switch tag {
		case 0x0100: // ImageWidth
			if info.Width == 0 {
				if v, ok := readUintVal(data, bo, typ, valOff); ok {
					info.Width = int(v)
				}
			}
		case 0x0101: // ImageLength
			if info.Height == 0 {
				if v, ok := readUintVal(data, bo, typ, valOff); ok {
					info.Height = int(v)
				}
			}
		case 0x010F: // Make
			if s := readASCIIVal(data, typ, count, valOff); s != "" {
				info.CameraMake = s
			}
		case 0x0110: // Model
			if s := readASCIIVal(data, typ, count, valOff); s != "" {
				info.CameraModel = s
			}
		case 0x0112: // Orientation
			if v, ok := readUintVal(data, bo, typ, valOff); ok {
				info.Orientation = orientationLabel(int(v))
			}
		case 0x0131: // Software
			if s := readASCIIVal(data, typ, count, valOff); s != "" {
				info.Software = s
			}
		case 0x0132: // DateTime
			if s := readASCIIVal(data, typ, count, valOff); s != "" {
				fallbackDate = normalizeExifDate(s)
			}
		case 0x013B: // Artist
			if s := readASCIIVal(data, typ, count, valOff); s != "" {
				info.Artist = s
			}
		case 0x8769: // ExifIFDPointer
			if v, ok := readUintVal(data, bo, typ, valOff); ok {
				exifOffset = int(v)
			}
		case 0x8825: // GPSInfoIFDPointer
			if v, ok := readUintVal(data, bo, typ, valOff); ok {
				gpsOffset = int(v)
			}
		}
	})

	if exifOffset >= 8 && exifOffset+2 <= len(data) {
		var lensMake, lensModel, tzOffset string
		walkIFD(data, bo, exifOffset, func(tag, typ uint16, count uint32, valOff int) {
			switch tag {
			case 0x829A: // ExposureTime
				if num, den, ok := readRationalParts(data, bo, typ, valOff); ok && den != 0 {
					info.ExposureTime = formatExposure(num, den)
				}
			case 0x829D: // FNumber
				if v, ok := readRationalFloat(data, bo, typ, valOff); ok && v > 0 {
					info.Aperture = fmt.Sprintf("f/%s", trimFloat(v))
				}
			case 0x8827: // ISOSpeedRatings
				if v, ok := readUintVal(data, bo, typ, valOff); ok && v > 0 {
					info.ISO = int(v)
				}
			case 0x9003: // DateTimeOriginal
				if s := readASCIIVal(data, typ, count, valOff); s != "" {
					info.TakenAt = normalizeExifDate(s)
				}
			case 0x9004: // DateTimeDigitized
				if info.TakenAt == "" {
					if s := readASCIIVal(data, typ, count, valOff); s != "" {
						info.TakenAt = normalizeExifDate(s)
					}
				}
			case 0x9010, 0x9011: // OffsetTime / OffsetTimeOriginal
				if tzOffset == "" {
					if s := readASCIIVal(data, typ, count, valOff); s != "" {
						tzOffset = s
					}
				}
			case 0x920A: // FocalLength
				if v, ok := readRationalFloat(data, bo, typ, valOff); ok && v > 0 {
					info.FocalLength = fmt.Sprintf("%s mm", trimFloat(v))
				}
			case 0xA405: // FocalLengthIn35mmFilm
				if v, ok := readUintVal(data, bo, typ, valOff); ok && v > 0 {
					if info.FocalLength != "" {
						info.FocalLength = fmt.Sprintf("%s (%d mm eq.)", info.FocalLength, v)
					} else {
						info.FocalLength = fmt.Sprintf("%d mm (35mm eq.)", v)
					}
				}
			case 0xA002: // PixelXDimension
				if info.Width == 0 {
					if v, ok := readUintVal(data, bo, typ, valOff); ok {
						info.Width = int(v)
					}
				}
			case 0xA003: // PixelYDimension
				if info.Height == 0 {
					if v, ok := readUintVal(data, bo, typ, valOff); ok {
						info.Height = int(v)
					}
				}
			case 0xA433: // LensMake
				lensMake = readASCIIVal(data, typ, count, valOff)
			case 0xA434: // LensModel
				lensModel = readASCIIVal(data, typ, count, valOff)
			}
		})

		if lensModel != "" {
			if lensMake != "" && !strings.Contains(strings.ToLower(lensModel), strings.ToLower(lensMake)) {
				info.LensModel = lensMake + " " + lensModel
			} else {
				info.LensModel = lensModel
			}
		}
		if info.TakenAt == "" && fallbackDate != "" {
			info.TakenAt = fallbackDate
		}
		if info.TakenAt != "" && tzOffset != "" && !strings.Contains(info.TakenAt, tzOffset) {
			info.TakenAt = info.TakenAt + " " + tzOffset
		}
	} else if info.TakenAt == "" && fallbackDate != "" {
		info.TakenAt = fallbackDate
	}

	if gpsOffset >= 8 && gpsOffset+2 <= len(data) {
		parseGPSIFD(data, bo, gpsOffset, info)
	}
}

func parseGPSIFD(data []byte, bo binary.ByteOrder, offset int, info *Info) {
	var latRef, lonRef string
	var latDMS, lonDMS [3]float64
	var hasLat, hasLon bool
	var altRef int
	var altVal float64
	var hasAlt bool

	walkIFD(data, bo, offset, func(tag, typ uint16, count uint32, valOff int) {
		switch tag {
		case 0x0001: // GPSLatitudeRef
			latRef = strings.ToUpper(readASCIIVal(data, typ, count, valOff))
		case 0x0002: // GPSLatitude (3 RATIONALs)
			if count >= 3 && valOff+24 <= len(data) {
				d, ok1 := readRationalFloat(data, bo, typ, valOff)
				m, ok2 := readRationalFloat(data, bo, typ, valOff+8)
				s, ok3 := readRationalFloat(data, bo, typ, valOff+16)
				if ok1 && ok2 && ok3 {
					latDMS = [3]float64{d, m, s}
					hasLat = true
				}
			}
		case 0x0003: // GPSLongitudeRef
			lonRef = strings.ToUpper(readASCIIVal(data, typ, count, valOff))
		case 0x0004: // GPSLongitude (3 RATIONALs)
			if count >= 3 && valOff+24 <= len(data) {
				d, ok1 := readRationalFloat(data, bo, typ, valOff)
				m, ok2 := readRationalFloat(data, bo, typ, valOff+8)
				s, ok3 := readRationalFloat(data, bo, typ, valOff+16)
				if ok1 && ok2 && ok3 {
					lonDMS = [3]float64{d, m, s}
					hasLon = true
				}
			}
		case 0x0005: // GPSAltitudeRef
			if v, ok := readUintVal(data, bo, typ, valOff); ok {
				altRef = int(v)
			}
		case 0x0006: // GPSAltitude
			if v, ok := readRationalFloat(data, bo, typ, valOff); ok {
				altVal = v
				hasAlt = true
			}
		}
	})

	if !hasLat || !hasLon {
		return
	}

	lat := latDMS[0] + latDMS[1]/60.0 + latDMS[2]/3600.0
	lon := lonDMS[0] + lonDMS[1]/60.0 + lonDMS[2]/3600.0
	if strings.HasPrefix(latRef, "S") {
		lat = -lat
	}
	if strings.HasPrefix(lonRef, "W") {
		lon = -lon
	}

	if math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return
	}
	if lat == 0 && lon == 0 {
		return
	}

	gps := &GPSLocation{
		Latitude:  math.Round(lat*1e6) / 1e6,
		Longitude: math.Round(lon*1e6) / 1e6,
	}
	if hasAlt && !math.IsNaN(altVal) {
		if altRef == 1 {
			altVal = -altVal
		}
		rounded := math.Round(altVal*10) / 10
		gps.AltitudeM = &rounded
	}
	gps.Formatted = formatGPS(gps.Latitude, gps.Longitude)
	info.GPS = gps
}

func walkIFD(data []byte, bo binary.ByteOrder, offset int, fn func(tag, typ uint16, count uint32, valOff int)) {
	if offset < 0 || offset+2 > len(data) {
		return
	}
	numEntries := int(bo.Uint16(data[offset : offset+2]))
	if numEntries <= 0 || numEntries > 256 {
		return
	}
	base := offset + 2
	for i := 0; i < numEntries; i++ {
		ent := base + i*12
		if ent+12 > len(data) {
			return
		}
		tag := bo.Uint16(data[ent : ent+2])
		typ := bo.Uint16(data[ent+2 : ent+4])
		count := bo.Uint32(data[ent+4 : ent+8])

		totalSize := tiffTypeSize(typ) * int(count)
		if totalSize <= 0 {
			continue
		}
		valOff := ent + 8
		if totalSize > 4 {
			valOff = int(bo.Uint32(data[ent+8 : ent+12]))
		}
		if valOff < 0 || valOff+totalSize > len(data) {
			continue
		}
		fn(tag, typ, count, valOff)
	}
}

func tiffTypeSize(typ uint16) int {
	switch typ {
	case 1, 2, 6, 7: // BYTE, ASCII, SBYTE, UNDEFINED
		return 1
	case 3, 8: // SHORT, SSHORT
		return 2
	case 4, 9, 11: // LONG, SLONG, FLOAT
		return 4
	case 5, 10, 12: // RATIONAL, SRATIONAL, DOUBLE
		return 8
	default:
		return 0
	}
}

func readASCIIVal(data []byte, typ uint16, count uint32, off int) string {
	if typ != 2 && typ != 7 {
		return ""
	}
	n := int(count)
	if n <= 0 || off+n > len(data) {
		return ""
	}
	raw := bytes.TrimRight(data[off:off+n], "\x00")
	return strings.TrimSpace(string(raw))
}

func readUintVal(data []byte, bo binary.ByteOrder, typ uint16, off int) (uint32, bool) {
	switch typ {
	case 1: // BYTE
		if off+1 <= len(data) {
			return uint32(data[off]), true
		}
	case 3: // SHORT
		if off+2 <= len(data) {
			return uint32(bo.Uint16(data[off : off+2])), true
		}
	case 4: // LONG
		if off+4 <= len(data) {
			return bo.Uint32(data[off : off+4]), true
		}
	}
	return 0, false
}

func readRationalParts(data []byte, bo binary.ByteOrder, typ uint16, off int) (int64, int64, bool) {
	if off+8 > len(data) {
		return 0, 0, false
	}
	switch typ {
	case 5: // RATIONAL (unsigned)
		return int64(bo.Uint32(data[off : off+4])), int64(bo.Uint32(data[off+4 : off+8])), true
	case 10: // SRATIONAL (signed)
		return int64(int32(bo.Uint32(data[off : off+4]))), int64(int32(bo.Uint32(data[off+4 : off+8]))), true
	default:
		return 0, 0, false
	}
}

func readRationalFloat(data []byte, bo binary.ByteOrder, typ uint16, off int) (float64, bool) {
	num, den, ok := readRationalParts(data, bo, typ, off)
	if !ok || den == 0 {
		return 0, false
	}
	return float64(num) / float64(den), true
}

func formatExposure(num, den int64) string {
	if num <= 0 || den <= 0 {
		return ""
	}
	if num < den {
		inv := int(math.Round(float64(den) / float64(num)))
		if inv > 1 {
			return fmt.Sprintf("1/%d s", inv)
		}
	}
	return fmt.Sprintf("%s s", trimFloat(float64(num)/float64(den)))
}

func trimFloat(v float64) string {
	s := fmt.Sprintf("%.1f", v)
	return strings.TrimSuffix(s, ".0")
}

func normalizeExifDate(raw string) string {
	// Convert EXIF "YYYY:MM:DD HH:MM:SS" to "YYYY-MM-DD HH:MM:SS".
	raw = strings.TrimSpace(raw)
	if len(raw) >= 10 && raw[4] == ':' && raw[7] == ':' {
		return raw[:4] + "-" + raw[5:7] + "-" + raw[8:]
	}
	return raw
}

func orientationLabel(o int) string {
	switch o {
	case 1:
		return "Normal"
	case 2:
		return "Flip Horizontal"
	case 3:
		return "Rotate 180°"
	case 4:
		return "Flip Vertical"
	case 6:
		return "Rotate 90° CW"
	case 8:
		return "Rotate 90° CCW"
	default:
		return ""
	}
}
