package metadata

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"path/filepath"
	"strings"
)

// GPSLocation holds decimal WGS84 coordinates extracted from EXIF or ISO 6709 video atoms.
type GPSLocation struct {
	Latitude    float64  `json:"latitude"`
	Longitude   float64  `json:"longitude"`
	AltitudeM   *float64 `json:"altitudeM,omitempty"`
	Formatted   string   `json:"formatted"`
}

// Info is the normalized, JSON-serializable metadata extracted from a vault file.
type Info struct {
	Category     string            `json:"category"` // image, video, audio, document, other
	Format       string            `json:"format,omitempty"`
	Width        int               `json:"width,omitempty"`
	Height       int               `json:"height,omitempty"`
	Orientation  string            `json:"orientation,omitempty"`
	DurationSec  float64           `json:"durationSec,omitempty"`
	DurationText string            `json:"durationText,omitempty"`
	VideoCodec   string            `json:"videoCodec,omitempty"`
	AudioCodec   string            `json:"audioCodec,omitempty"`
	BitrateKbps  int               `json:"bitrateKbps,omitempty"`
	SampleRateHz int               `json:"sampleRateHz,omitempty"`
	Channels     int               `json:"channels,omitempty"`
	CameraMake   string            `json:"cameraMake,omitempty"`
	CameraModel  string            `json:"cameraModel,omitempty"`
	LensModel    string            `json:"lensModel,omitempty"`
	ExposureTime string            `json:"exposureTime,omitempty"`
	Aperture     string            `json:"aperture,omitempty"`
	ISO          int               `json:"iso,omitempty"`
	FocalLength  string            `json:"focalLength,omitempty"`
	TakenAt      string            `json:"takenAt,omitempty"`
	Software     string            `json:"software,omitempty"`
	Title        string            `json:"title,omitempty"`
	Artist       string            `json:"artist,omitempty"`
	Album        string            `json:"album,omitempty"`
	Author       string            `json:"author,omitempty"`
	GPS          *GPSLocation      `json:"gps,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

// Extract inspects headers and metadata boxes from a seekable decrypted stream without buffering full files.
func Extract(r io.ReadSeeker, filename string, size int64) (*Info, error) {
	if r == nil {
		return nil, fmt.Errorf("nil reader")
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(filename), "."))
	info := &Info{Category: classifyExtension(ext)}

	// Peek magic bytes to identify actual container format regardless of extension.
	var magic [32]byte
	n, _ := io.ReadFull(r, magic[:])
	head := magic[:n]
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return info, nil
	}

	switch {
	case len(head) >= 2 && head[0] == 0xFF && head[1] == 0xD8:
		info.Category = "image"
		info.Format = "JPEG"
		extractJPEG(r, info)

	case len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}):
		info.Category = "image"
		info.Format = "PNG"
		extractPNG(r, info)

	case len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == "WEBP":
		info.Category = "image"
		info.Format = "WebP"
		extractWebP(r, info)

	case len(head) >= 4 && ((head[0] == 'I' && head[1] == 'I' && head[2] == 0x2A && head[3] == 0x00) ||
		(head[0] == 'M' && head[1] == 'M' && head[2] == 0x00 && head[3] == 0x2A)):
		info.Category = "image"
		info.Format = "TIFF"
		extractTIFF(r, info)

	case len(head) >= 6 && (string(head[:6]) == "GIF87a" || string(head[:6]) == "GIF89a"):
		info.Category = "image"
		info.Format = "GIF"
		if cfg, _, err := image.DecodeConfig(r); err == nil {
			info.Width = cfg.Width
			info.Height = cfg.Height
		}

	case isISOBMFF(head):
		extractISOBMFF(r, size, ext, info)

	case len(head) >= 4 && string(head[:4]) == "fLaC":
		info.Category = "audio"
		info.Format = "FLAC"
		extractFLAC(r, size, info)

	case len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == "WAVE":
		info.Category = "audio"
		info.Format = "WAV"
		extractWAV(r, size, info)

	case (len(head) >= 3 && string(head[:3]) == "ID3") || ext == "mp3":
		info.Category = "audio"
		info.Format = "MP3"
		extractMP3(r, size, info)

	case len(head) >= 5 && string(head[:5]) == "%PDF-":
		info.Category = "document"
		info.Format = "PDF"
		extractPDF(r, size, info)
	}

	if info.DurationSec > 0 && info.DurationText == "" {
		info.DurationText = formatDuration(info.DurationSec)
	}
	if info.DurationSec > 0 && size > 0 && info.BitrateKbps == 0 {
		info.BitrateKbps = int((float64(size) * 8.0) / (info.DurationSec * 1000.0))
	}
	if info.GPS != nil && info.GPS.Formatted == "" {
		info.GPS.Formatted = formatGPS(info.GPS.Latitude, info.GPS.Longitude)
	}

	return info, nil
}

func classifyExtension(ext string) string {
	switch ext {
	case "jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "tif", "tiff", "heic", "heif", "avif", "dng", "cr2", "nef", "arw":
		return "image"
	case "mp4", "mov", "m4v", "webm", "mkv", "avi", "3gp":
		return "video"
	case "mp3", "m4a", "flac", "wav", "ogg", "opus", "aac":
		return "audio"
	case "pdf", "doc", "docx", "txt", "md", "rtf":
		return "document"
	default:
		return "other"
	}
}

func isISOBMFF(head []byte) bool {
	if len(head) < 12 {
		return false
	}
	boxType := string(head[4:8])
	return boxType == "ftyp" || boxType == "moov" || boxType == "wide" || boxType == "mdat"
}

func (i *Info) setExtra(key, val string) {
	val = strings.TrimSpace(val)
	if key == "" || val == "" {
		return
	}
	if i.Extra == nil {
		i.Extra = make(map[string]string)
	}
	i.Extra[key] = val
}

func formatDuration(sec float64) string {
	total := int(sec + 0.5)
	if total < 0 {
		total = 0
	}
	h := total / 3600
	m := (total % 3600) / 60
	s := total % 60
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%d:%02d", m, s)
}

func formatGPS(lat, lon float64) string {
	latHem := "N"
	if lat < 0 {
		latHem = "S"
		lat = -lat
	}
	lonHem := "E"
	if lon < 0 {
		lonHem = "W"
		lon = -lon
	}
	return fmt.Sprintf("%.5f° %s, %.5f° %s", lat, latHem, lon, lonHem)
}

// extractJPEG walks JPEG markers to pull SOF dimensions and APP1 EXIF/GPS without decoding pixels.
func extractJPEG(r io.ReadSeeker, info *Info) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil || hdr[0] != 0xFF || hdr[1] != 0xD8 {
		return
	}

	const maxMarkers = 512
	for i := 0; i < maxMarkers; i++ {
		// Find next 0xFF marker prefix.
		var b [1]byte
		for {
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return
			}
			if b[0] == 0xFF {
				break
			}
		}
		var marker byte
		for {
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return
			}
			if b[0] != 0xFF {
				marker = b[0]
				break
			}
		}

		// Start of Scan or End of Image terminates metadata headers.
		if marker == 0xDA || marker == 0xD9 || marker == 0x00 {
			return
		}
		// Standalone restart markers have no length payload.
		if marker >= 0xD0 && marker <= 0xD7 || marker == 0x01 {
			continue
		}

		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return
		}
		segLen := int(binary.BigEndian.Uint16(lenBuf[:])) - 2
		if segLen < 0 {
			return
		}

		// APP1: EXIF segment.
		if marker == 0xE1 && segLen > 6 && segLen <= 256*1024 {
			payload := make([]byte, segLen)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			if bytes.HasPrefix(payload, []byte("Exif\x00\x00")) {
				parseTIFFEXIF(payload[6:], info)
			}
			continue
		}

		// SOF0/SOF1/SOF2: Image dimensions.
		if (marker == 0xC0 || marker == 0xC1 || marker == 0xC2) && segLen >= 5 && segLen <= 4096 {
			payload := make([]byte, segLen)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			if info.Width == 0 && info.Height == 0 {
				info.Height = int(binary.BigEndian.Uint16(payload[1:3]))
				info.Width = int(binary.BigEndian.Uint16(payload[3:5]))
			}
			continue
		}

		// Skip any other marker payloads without reading into RAM.
		if _, err := r.Seek(int64(segLen), io.SeekCurrent); err != nil {
			return
		}
	}
}

// extractPNG reads IHDR dimensions, eXIf chunk, and tEXt annotations while seeking past IDAT data.
func extractPNG(r io.ReadSeeker, info *Info) {
	if _, err := r.Seek(8, io.SeekStart); err != nil {
		return
	}

	const maxChunks = 2048
	var chunkHdr [8]byte
	for i := 0; i < maxChunks; i++ {
		if _, err := io.ReadFull(r, chunkHdr[:]); err != nil {
			return
		}
		length := int64(binary.BigEndian.Uint32(chunkHdr[:4]))
		ctype := string(chunkHdr[4:8])
		if length < 0 {
			return
		}

		switch ctype {
		case "IHDR":
			if length >= 13 && length <= 64 {
				buf := make([]byte, length)
				if _, err := io.ReadFull(r, buf); err != nil {
					return
				}
				info.Width = int(binary.BigEndian.Uint32(buf[0:4]))
				info.Height = int(binary.BigEndian.Uint32(buf[4:8]))
				if _, err := r.Seek(4, io.SeekCurrent); err != nil {
					return
				}
				continue
			}
		case "eXIf":
			if length > 8 && length <= 256*1024 {
				buf := make([]byte, length)
				if _, err := io.ReadFull(r, buf); err != nil {
					return
				}
				parseTIFFEXIF(buf, info)
				if _, err := r.Seek(4, io.SeekCurrent); err != nil {
					return
				}
				continue
			}
		case "tEXt":
			if length > 0 && length <= 8192 {
				buf := make([]byte, length)
				if _, err := io.ReadFull(r, buf); err != nil {
					return
				}
				if idx := bytes.IndexByte(buf, 0); idx > 0 && idx+1 < len(buf) {
					k := strings.TrimSpace(string(buf[:idx]))
					v := strings.TrimSpace(string(buf[idx+1:]))
					switch strings.ToLower(k) {
					case "software":
						if info.Software == "" {
							info.Software = v
						}
					case "author":
						if info.Author == "" {
							info.Author = v
						}
					case "title":
						if info.Title == "" {
							info.Title = v
						}
					case "creation time":
						if info.TakenAt == "" {
							info.TakenAt = v
						}
					case "comment", "description":
						info.setExtra(k, v)
					}
				}
				if _, err := r.Seek(4, io.SeekCurrent); err != nil {
					return
				}
				continue
			}
		case "IEND":
			return
		}

		// Skip chunk payload + 4-byte CRC.
		if _, err := r.Seek(length+4, io.SeekCurrent); err != nil {
			return
		}
	}
}

// extractWebP walks RIFF/WEBP subchunks for dimensions and embedded EXIF blocks.
func extractWebP(r io.ReadSeeker, info *Info) {
	if _, err := r.Seek(12, io.SeekStart); err != nil {
		return
	}

	var hdr [8]byte
	for i := 0; i < 128; i++ {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		fourCC := string(hdr[:4])
		size := int64(binary.LittleEndian.Uint32(hdr[4:8]))
		padded := size + (size & 1)

		switch fourCC {
		case "VP8X":
			if size >= 10 && size <= 64 {
				buf := make([]byte, padded)
				if _, err := io.ReadFull(r, buf); err != nil {
					return
				}
				w := int(buf[4]) | int(buf[5])<<8 | int(buf[6])<<16
				h := int(buf[7]) | int(buf[8])<<8 | int(buf[9])<<16
				info.Width = w + 1
				info.Height = h + 1
				continue
			}
		case "VP8 ":
			if size >= 10 {
				var frame [10]byte
				if _, err := io.ReadFull(r, frame[:]); err != nil {
					return
				}
				if frame[3] == 0x9D && frame[4] == 0x01 && frame[5] == 0x2A {
					info.Width = int(binary.LittleEndian.Uint16(frame[6:8]) & 0x3FFF)
					info.Height = int(binary.LittleEndian.Uint16(frame[8:10]) & 0x3FFF)
				}
				if _, err := r.Seek(padded-10, io.SeekCurrent); err != nil {
					return
				}
				continue
			}
		case "VP8L":
			if size >= 5 {
				var hdr5 [5]byte
				if _, err := io.ReadFull(r, hdr5[:]); err != nil {
					return
				}
				if hdr5[0] == 0x2F {
					bits := binary.LittleEndian.Uint32(hdr5[1:5])
					info.Width = int(bits&0x3FFF) + 1
					info.Height = int((bits>>14)&0x3FFF) + 1
				}
				if _, err := r.Seek(padded-5, io.SeekCurrent); err != nil {
					return
				}
				continue
			}
		case "EXIF":
			if size > 8 && size <= 256*1024 {
				buf := make([]byte, padded)
				if _, err := io.ReadFull(r, buf); err != nil {
					return
				}
				raw := buf[:size]
				if bytes.HasPrefix(raw, []byte("Exif\x00\x00")) {
					raw = raw[6:]
				}
				parseTIFFEXIF(raw, info)
				continue
			}
		}

		if _, err := r.Seek(padded, io.SeekCurrent); err != nil {
			return
		}
	}
}

// extractTIFF reads the header prefix of TIFF/RAW images and parses EXIF + GPS IFDs.
func extractTIFF(r io.ReadSeeker, info *Info) {
	buf, err := io.ReadAll(io.LimitReader(r, 256*1024))
	if err != nil || len(buf) < 8 {
		return
	}
	parseTIFFEXIF(buf, info)
}
