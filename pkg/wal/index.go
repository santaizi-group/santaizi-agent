package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	indexMagic      uint32 = 0x53545a58 // STZX
	indexVersion    uint16 = 1
	indexRecordSize        = 80
)

// Index records sit beside the segment (name.seg.idx). They are appended only
// after the segment bytes are fsynced, so a crash cannot publish an offset that
// is not durable. A torn tail fails CRC and is discarded; duplicate offsets from
// a retried sync are ignored. Payload checksums are still checked on recover so
// a rewritten segment cannot hide behind a stale index. The index does not
// decode State or Host.

func indexPath(segmentPath string) string {
	return segmentPath + ".idx"
}

func appendIndex(path string, frames []scannedFrame) error {
	if len(frames) == 0 {
		return nil
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	valid := info.Size() - info.Size()%indexRecordSize
	if valid != info.Size() {
		if err := file.Truncate(valid); err != nil {
			return err
		}
	}
	if _, err := file.Seek(valid, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, len(frames)*indexRecordSize)
	for i, frame := range frames {
		encodeIndexRecord(buf[i*indexRecordSize:(i+1)*indexRecordSize], frame)
	}
	if _, err := file.Write(buf); err != nil {
		return err
	}
	return file.Sync()
}

func truncateIndexTo(path string, n int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() == n {
		return nil
	}
	if err := file.Truncate(n); err != nil {
		return err
	}
	return file.Sync()
}

// syncIndex keeps the on-disk index equal to frames. A matching prefix is
// truncated to its valid bytes and the new tail is appended. Anything else is
// rewritten, which covers a clipped or torn index.
func syncIndex(path string, frames, loaded []scannedFrame, validBytes int64) error {
	if len(frames) >= len(loaded) && sameFrames(loaded, frames[:len(loaded)]) {
		if err := truncateIndexTo(path, validBytes); err != nil {
			return err
		}
		return appendIndex(path, frames[len(loaded):])
	}
	if err := truncateIndexTo(path, 0); err != nil {
		return err
	}
	return appendIndex(path, frames)
}

func encodeIndexRecord(dst []byte, frame scannedFrame) {
	for i := range dst {
		dst[i] = 0
	}
	binary.BigEndian.PutUint32(dst[0:4], indexMagic)
	binary.BigEndian.PutUint16(dst[4:6], indexVersion)
	dst[6] = frame.kind
	binary.BigEndian.PutUint64(dst[8:16], uint64(frame.offset))
	binary.BigEndian.PutUint32(dst[16:20], frame.length)
	binary.BigEndian.PutUint64(dst[24:32], frame.start)
	binary.BigEndian.PutUint64(dst[32:40], frame.end)
	copy(dst[40:56], frame.nodeUUID)
	copy(dst[56:72], frame.session)
	binary.BigEndian.PutUint32(dst[72:76], crc32.Checksum(dst[:72], frameCRC))
}

func decodeIndexRecord(src []byte) (scannedFrame, bool) {
	if len(src) < indexRecordSize {
		return scannedFrame{}, false
	}
	if binary.BigEndian.Uint32(src[0:4]) != indexMagic || binary.BigEndian.Uint16(src[4:6]) != indexVersion {
		return scannedFrame{}, false
	}
	if crc32.Checksum(src[:72], frameCRC) != binary.BigEndian.Uint32(src[72:76]) {
		return scannedFrame{}, false
	}
	frame := scannedFrame{
		offset:   int64(binary.BigEndian.Uint64(src[8:16])),
		length:   binary.BigEndian.Uint32(src[16:20]),
		kind:     src[6],
		start:    binary.BigEndian.Uint64(src[24:32]),
		end:      binary.BigEndian.Uint64(src[32:40]),
		nodeUUID: append([]byte(nil), src[40:56]...),
		session:  append([]byte(nil), src[56:72]...),
	}
	if frame.offset < 0 || frame.length == 0 {
		return scannedFrame{}, false
	}
	return frame, true
}

// loadIndex returns the contiguous durable prefix, the segment offset it covers,
// and the on-disk byte length of the records that belong to that prefix
// (including duplicate offsets that were ignored).
func loadIndex(path string, segmentSize int64) (frames []scannedFrame, covered, validBytes int64, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, 0, nil
		}
		return nil, 0, 0, err
	}
	seen := make(map[int64]struct{})
	for off := 0; off+indexRecordSize <= len(data); off += indexRecordSize {
		frame, ok := decodeIndexRecord(data[off : off+indexRecordSize])
		if !ok {
			break
		}
		end := frame.offset + int64(frameHeaderSize) + int64(frame.length)
		if end > segmentSize {
			break
		}
		if _, dup := seen[frame.offset]; dup {
			validBytes = int64(off + indexRecordSize)
			continue
		}
		if frame.offset != covered {
			break
		}
		seen[frame.offset] = struct{}{}
		frames = append(frames, frame)
		covered = end
		validBytes = int64(off + indexRecordSize)
	}
	return frames, covered, validBytes, nil
}

func verifySegment(path string, frames []scannedFrame) error {
	if len(frames) == 0 {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	var buf []byte
	for _, frame := range frames {
		var header [frameHeaderSize]byte
		if _, err := file.ReadAt(header[:], frame.offset); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if binary.BigEndian.Uint32(header[0:4]) != frameMagic || binary.BigEndian.Uint16(header[4:6]) != frameVersion {
			return errors.New("invalid wal frame header")
		}
		length := binary.BigEndian.Uint32(header[8:12])
		if length != frame.length || length == 0 {
			return errors.New("invalid wal frame header")
		}
		if cap(buf) < int(length) {
			buf = make([]byte, length)
		} else {
			buf = buf[:length]
		}
		if _, err := file.ReadAt(buf, frame.offset+frameHeaderSize); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if crc32.Checksum(buf, frameCRC) != binary.BigEndian.Uint32(header[12:16]) {
			return errors.New("wal checksum mismatch")
		}
	}
	return nil
}

func identityFromPayload(payload []byte) (node, session []byte, start, end uint64, kind uint8, err error) {
	rest := payload
	var body []byte
	var saw bool
	for len(rest) > 0 {
		num, typ, n := protowire.ConsumeTag(rest)
		if n < 0 {
			return nil, nil, 0, 0, 0, errors.New("invalid telemetry record")
		}
		rest = rest[n:]
		if num == 1 || num == 2 {
			if typ != protowire.BytesType {
				return nil, nil, 0, 0, 0, errors.New("invalid telemetry record")
			}
			value, n := protowire.ConsumeBytes(rest)
			if n < 0 {
				return nil, nil, 0, 0, 0, errors.New("invalid telemetry record")
			}
			rest = rest[n:]
			if num == 1 {
				kind = frameKindEvent
			} else {
				kind = frameKindGap
			}
			body = value
			saw = true
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, rest)
		if n < 0 {
			return nil, nil, 0, 0, 0, errors.New("invalid telemetry record")
		}
		rest = rest[n:]
	}
	if !saw {
		return nil, nil, 0, 0, frameKindEvent, nil
	}
	node, session, start, end, err = identityFromBody(body, kind)
	return node, session, start, end, kind, err
}

func identityFromBody(body []byte, kind uint8) (node, session []byte, start, end uint64, err error) {
	rest := body
	for len(rest) > 0 {
		num, typ, n := protowire.ConsumeTag(rest)
		if n < 0 {
			return nil, nil, 0, 0, errors.New("invalid telemetry record")
		}
		rest = rest[n:]
		switch num {
		case 2, 3:
			if typ != protowire.BytesType {
				return nil, nil, 0, 0, errors.New("invalid telemetry record")
			}
			value, n := protowire.ConsumeBytes(rest)
			if n < 0 {
				return nil, nil, 0, 0, errors.New("invalid telemetry record")
			}
			rest = rest[n:]
			copied := append([]byte(nil), value...)
			if num == 2 {
				node = copied
			} else {
				session = copied
			}
		case 4:
			if typ != protowire.VarintType {
				return nil, nil, 0, 0, errors.New("invalid telemetry record")
			}
			value, n := protowire.ConsumeVarint(rest)
			if n < 0 {
				return nil, nil, 0, 0, errors.New("invalid telemetry record")
			}
			rest = rest[n:]
			start = value
		case 5:
			if kind == frameKindGap && typ == protowire.VarintType {
				value, n := protowire.ConsumeVarint(rest)
				if n < 0 {
					return nil, nil, 0, 0, errors.New("invalid telemetry record")
				}
				rest = rest[n:]
				end = value
				continue
			}
			n = protowire.ConsumeFieldValue(num, typ, rest)
			if n < 0 {
				return nil, nil, 0, 0, errors.New("invalid telemetry record")
			}
			rest = rest[n:]
		default:
			n = protowire.ConsumeFieldValue(num, typ, rest)
			if n < 0 {
				return nil, nil, 0, 0, errors.New("invalid telemetry record")
			}
			rest = rest[n:]
		}
	}
	if kind == frameKindEvent {
		end = start
	}
	return node, session, start, end, nil
}

func sameFrames(a, b []scannedFrame) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].offset != b[i].offset || a[i].length != b[i].length || a[i].kind != b[i].kind || a[i].start != b[i].start || a[i].end != b[i].end {
			return false
		}
		if !bytes.Equal(a[i].nodeUUID, b[i].nodeUUID) || !bytes.Equal(a[i].session, b[i].session) {
			return false
		}
	}
	return true
}

func clipFrames(frames []scannedFrame, limit int64) []scannedFrame {
	out := make([]scannedFrame, 0, len(frames))
	for _, frame := range frames {
		if frame.offset+int64(frameHeaderSize)+int64(frame.length) <= limit {
			out = append(out, frame)
		}
	}
	return out
}
