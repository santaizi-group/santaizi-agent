package wal

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/hi2shark/santaizi-agent/proto"
	"google.golang.org/protobuf/proto"
)

const (
	frameMagic      uint32 = 0x53545a32 // STZ2
	frameVersion    uint16 = 1
	frameHeaderSize        = 16

	DefaultSegmentSize = int64(8 << 20)
	DefaultMaxSize     = int64(256 << 20)
	defaultReserve     = int64(1 << 20)

	frameKindEvent uint8 = 1
	frameKindGap   uint8 = 2

	maxPendingCap = 1024
)

var frameCRC = crc32.MakeTable(crc32.Castagnoli)

// unmarshalPayload is the only full protobuf decode on the read path.
// Recover uses the sidecar index or protowire field walk instead.
var unmarshalPayload = proto.Unmarshal

var (
	ErrDownsampled = errors.New("wal pressure requires optional telemetry downsampling")
	ErrNeedsRollup = errors.New("wal pressure requires telemetry rollup")
	ErrHardLimit   = errors.New("wal hard limit reached")
)

type Pressure int

const (
	PressureHealthy Pressure = iota
	PressureDownsample
	PressureRollup
	PressureCritical
	PressureHardLimit
)

type Config struct {
	Dir           string
	SegmentSize   int64
	MaxSize       int64
	FsyncInterval time.Duration
	FsyncRecords  int
	ReserveBytes  int64
}

func (c *Config) normalize() {
	if c.SegmentSize <= 0 {
		c.SegmentSize = DefaultSegmentSize
	}
	if c.MaxSize <= 0 {
		c.MaxSize = DefaultMaxSize
	}
	if c.FsyncInterval <= 0 {
		c.FsyncInterval = time.Second
	}
	if c.FsyncRecords <= 0 {
		c.FsyncRecords = 64
	}
	if c.ReserveBytes <= 0 {
		c.ReserveBytes = defaultReserve
	}
	if c.ReserveBytes >= c.MaxSize {
		c.ReserveBytes = c.MaxSize / 100
	}
}

type RecoveryIssue struct {
	Segment string
	Reason  string
	Ranges  []SequenceRange
}

type SequenceRange struct {
	NodeUUID      []byte `json:"node_uuid"`
	SessionID     []byte `json:"session_id"`
	StartSequence uint64 `json:"start_sequence"`
	EndSequence   uint64 `json:"end_sequence"`
}

type segmentManifest struct {
	Ranges map[string]SequenceRange `json:"ranges"`
}

// frameRef is a durable-frame index entry. Recover/sync keep these instead of
// decoded protobuf objects. Layout is 32 bytes with alignment (plan estimate
// was 24); an 8MiB segment of ~4.6e4 frames is ~1.4MiB vs ~26MiB of proto.
type frameRef struct {
	offset  int64
	length  uint32
	session uint16
	kind    uint8
	_       uint8
	start   uint64
	end     uint64
}

type pendingWrite struct {
	offset int64
	length uint32
	record *pb.TelemetryRecord
}

type segment struct {
	id          uint64
	path        string
	size        int64
	durableSize int64
	ranges      map[string]SequenceRange
	sessions    []string
	frames      []frameRef
	reader      *os.File
}

type WAL struct {
	mu sync.Mutex

	cfg          Config
	segments     []*segment
	active       *os.File
	buffer       *bufio.Writer
	unsynced     int
	total        int64
	issues       []RecoveryIssue
	pending      []pendingWrite
	durableHeads map[string]uint64

	stopCh chan struct{}
	doneCh chan struct{}
}

func Open(cfg Config) (*WAL, error) {
	cfg.normalize()
	if cfg.Dir == "" {
		return nil, errors.New("wal directory is empty")
	}
	if err := os.MkdirAll(cfg.Dir, 0700); err != nil {
		return nil, fmt.Errorf("create wal directory: %w", err)
	}
	w := &WAL{cfg: cfg, stopCh: make(chan struct{}), doneCh: make(chan struct{}), durableHeads: make(map[string]uint64)}
	if err := w.recover(); err != nil {
		w.closeReaders()
		return nil, err
	}
	if err := w.openActive(); err != nil {
		w.closeReaders()
		return nil, err
	}
	go w.syncLoop()
	return w, nil
}

func (w *WAL) RecoveryIssues() []RecoveryIssue {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]RecoveryIssue(nil), w.issues...)
}

func (w *WAL) Pressure() Pressure {
	w.mu.Lock()
	defer w.mu.Unlock()
	return pressureFor(w.total, w.cfg.MaxSize)
}

func (w *WAL) Size() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.total
}

// Stats returns durable byte size, indexed frame count, and distinct session count.
func (w *WAL) Stats() (bytes int64, frames int, sessions int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	bytes = w.total
	seen := make(map[string]struct{}, len(w.durableHeads))
	for _, item := range w.segments {
		frames += len(item.frames)
		for _, session := range item.sessions {
			if session != "" {
				seen[session] = struct{}{}
			}
		}
	}
	for session := range w.durableHeads {
		seen[session] = struct{}{}
	}
	return bytes, frames, len(seen)
}

func pressureFor(size, max int64) Pressure {
	if max <= 0 || size >= max {
		return PressureHardLimit
	}
	ratio := float64(size) / float64(max)
	switch {
	case ratio >= .95:
		return PressureCritical
	case ratio >= .85:
		return PressureRollup
	case ratio >= .70:
		return PressureDownsample
	default:
		return PressureHealthy
	}
}

func (w *WAL) Append(record *pb.TelemetryRecord, priority pb.TelemetryPriority) error {
	payload, err := proto.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal wal record: %w", err)
	}
	frameSize := int64(frameHeaderSize + len(payload))

	w.mu.Lock()
	defer w.mu.Unlock()
	pressure := pressureFor(w.total+frameSize, w.cfg.MaxSize)
	if pressure == PressureHardLimit {
		return ErrHardLimit
	}
	if w.total+frameSize > w.cfg.MaxSize-w.cfg.ReserveBytes && priority > pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL {
		return ErrHardLimit
	}
	if pressure >= PressureRollup && priority >= pb.TelemetryPriority_TELEMETRY_PRIORITY_P2_NORMAL {
		return ErrNeedsRollup
	}
	if pressure >= PressureDownsample && priority >= pb.TelemetryPriority_TELEMETRY_PRIORITY_P3_OPTIONAL {
		return ErrDownsampled
	}
	if w.segments[len(w.segments)-1].size > 0 && w.segments[len(w.segments)-1].size+frameSize > w.cfg.SegmentSize {
		if err := w.rotateLocked(); err != nil {
			return err
		}
	}

	var header [frameHeaderSize]byte
	binary.BigEndian.PutUint32(header[0:4], frameMagic)
	binary.BigEndian.PutUint16(header[4:6], frameVersion)
	binary.BigEndian.PutUint16(header[6:8], uint16(priority))
	binary.BigEndian.PutUint32(header[8:12], uint32(len(payload)))
	binary.BigEndian.PutUint32(header[12:16], crc32.Checksum(payload, frameCRC))
	if _, err := w.buffer.Write(header[:]); err != nil {
		return err
	}
	if _, err := w.buffer.Write(payload); err != nil {
		return err
	}
	active := w.segments[len(w.segments)-1]
	offset := active.size
	active.size += frameSize
	w.total += frameSize
	w.unsynced++
	w.pending = append(w.pending, pendingWrite{offset: offset, length: uint32(len(payload)), record: record})
	addRecordRange(active, record)
	if w.unsynced >= w.cfg.FsyncRecords {
		return w.syncLocked()
	}
	return nil
}

func (w *WAL) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.syncLocked()
}

func (w *WAL) syncLocked() error {
	if w.unsynced == 0 {
		return nil
	}
	if err := w.buffer.Flush(); err != nil {
		return err
	}
	if err := w.active.Sync(); err != nil {
		return err
	}
	active := w.segments[len(w.segments)-1]
	if err := appendIndex(indexPath(active.path), framesFromPending(w.pending)); err != nil {
		return err
	}
	if err := writeManifest(active.path+".meta", active.ranges); err != nil {
		return err
	}
	active.durableSize = active.size
	for _, item := range w.pending {
		session, start, end := RecordRange(item.record)
		active.frames = append(active.frames, frameRef{
			offset:  item.offset,
			length:  item.length,
			session: active.internSession(session),
			kind:    kindOf(item.record),
			start:   start,
			end:     end,
		})
		w.noteDurable(item.record)
	}
	w.pending = w.pending[:0]
	if cap(w.pending) > maxPendingCap {
		w.pending = nil
	}
	w.unsynced = 0
	return nil
}

func (w *WAL) ReadDurable() ([]*pb.TelemetryRecord, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var n int
	for _, item := range w.segments {
		n += len(item.frames)
	}
	records := make([]*pb.TelemetryRecord, 0, n)
	for _, item := range w.segments {
		for _, frame := range item.frames {
			record, err := item.readRecord(frame)
			if err != nil {
				return records, err
			}
			records = append(records, record)
		}
	}
	return records, nil
}

func (w *WAL) DurableHeads() map[string]uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	heads := make(map[string]uint64, len(w.durableHeads))
	for session, sequence := range w.durableHeads {
		heads[session] = sequence
	}
	return heads
}

func (w *WAL) HasPending(visible func(session string, maxSeq uint64) bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for session, maxSeq := range w.durableHeads {
		if visible(session, maxSeq) {
			return true
		}
	}
	return false
}

func (w *WAL) CollectPending(match func(session string, start, end uint64) bool, limit int) []*pb.TelemetryRecord {
	if limit <= 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	pending := make([]*pb.TelemetryRecord, 0, limit)
	for _, item := range w.segments {
		for _, frame := range item.frames {
			if !match(item.sessionOf(frame), frame.start, frame.end) {
				continue
			}
			record, err := item.readRecord(frame)
			if err != nil {
				continue
			}
			pending = append(pending, record)
			if len(pending) >= limit {
				return pending
			}
		}
	}
	return pending
}

func (w *WAL) noteDurable(record *pb.TelemetryRecord) {
	session, _, end := RecordRange(record)
	w.noteDurableSession(session, end)
}

func (w *WAL) noteDurableSession(session string, end uint64) {
	if session == "" {
		return
	}
	if end > w.durableHeads[session] {
		w.durableHeads[session] = end
	}
}

func (w *WAL) rebuildDurableHeadsLocked() {
	heads := make(map[string]uint64)
	for _, item := range w.segments {
		for _, frame := range item.frames {
			session := item.sessionOf(frame)
			if session == "" {
				continue
			}
			if frame.end > heads[session] {
				heads[session] = frame.end
			}
		}
	}
	w.durableHeads = heads
}

// Reclaim removes only fully acknowledged, inactive segments. It never rewrites
// records, so a crash cannot turn garbage collection into a sequence hole.
func (w *WAL) Reclaim(acknowledged func(session string, start, end uint64) bool) (int64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.syncLocked(); err != nil {
		return 0, err
	}
	var reclaimed int64
	kept := make([]*segment, 0, len(w.segments))
	for index, item := range w.segments {
		if index == len(w.segments)-1 {
			kept = append(kept, item)
			continue
		}
		allAcknowledged := len(item.ranges) > 0
		for _, sequenceRange := range item.ranges {
			session := hex.EncodeToString(sequenceRange.SessionID)
			if !acknowledged(session, sequenceRange.StartSequence, sequenceRange.EndSequence) {
				allAcknowledged = false
				break
			}
		}
		if !allAcknowledged {
			kept = append(kept, item)
			continue
		}
		item.closeReader()
		if err := os.Remove(item.path); err != nil {
			return reclaimed, err
		}
		if err := os.Remove(item.path + ".meta"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return reclaimed, err
		}
		if err := os.Remove(indexPath(item.path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return reclaimed, err
		}
		reclaimed += item.size
	}
	w.segments = kept
	w.total -= reclaimed
	w.rebuildDurableHeadsLocked()
	return reclaimed, nil
}

func (w *WAL) Close() error {
	select {
	case <-w.stopCh:
	default:
		close(w.stopCh)
	}
	<-w.doneCh
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.syncLocked(); err != nil {
		if w.active != nil {
			_ = w.active.Close()
		}
		w.closeReadersLocked()
		return err
	}
	var err error
	if w.active != nil {
		err = w.active.Close()
	}
	w.closeReadersLocked()
	return err
}

func (w *WAL) syncLoop() {
	ticker := time.NewTicker(w.cfg.FsyncInterval)
	defer func() {
		ticker.Stop()
		close(w.doneCh)
	}()
	for {
		select {
		case <-ticker.C:
			_ = w.Sync()
		case <-w.stopCh:
			return
		}
	}
}

func (w *WAL) recover() error {
	entries, err := os.ReadDir(w.cfg.Dir)
	if err != nil {
		return err
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".seg") {
			continue
		}
		paths = append(paths, filepath.Join(w.cfg.Dir, entry.Name()))
	}
	sort.Strings(paths)
	for i, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		loaded, covered, validIdx, err := loadIndex(indexPath(path), info.Size())
		if err != nil {
			return err
		}
		frames := loaded
		validSize := info.Size()
		var scanErr error
		if covered < info.Size() {
			var tail []scannedFrame
			tail, validSize, scanErr = scanFile(path, covered, info.Size())
			frames = append(append([]scannedFrame{}, loaded...), tail...)
		}
		if validSize < info.Size() {
			frames = clipFrames(frames, validSize)
		}
		if scanErr == nil && len(loaded) > 0 {
			if err := verifySegment(path, clipFrames(loaded, validSize)); err != nil {
				scanErr = err
			}
		}
		ranges := rangesFromScanned(frames)
		if scanErr != nil {
			if errors.Is(scanErr, io.ErrUnexpectedEOF) && i == len(paths)-1 {
				if err := os.Truncate(path, validSize); err != nil {
					return err
				}
				frames = clipFrames(frames, validSize)
				ranges = rangesFromScanned(frames)
				w.issues = append(w.issues, RecoveryIssue{Segment: filepath.Base(path), Reason: "truncated_partial_tail"})
				info, _ = os.Stat(path)
			} else {
				if manifestRanges, err := readManifest(path + ".meta"); err == nil {
					ranges = manifestRanges
				}
				quarantine := path + ".corrupt-" + strconv.FormatInt(time.Now().UnixNano(), 10)
				if err := os.Rename(path, quarantine); err != nil {
					return err
				}
				if err := os.Rename(path+".meta", quarantine+".meta"); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				if err := os.Rename(indexPath(path), quarantine+".idx"); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				w.issues = append(w.issues, RecoveryIssue{Segment: filepath.Base(path), Reason: scanErr.Error(), Ranges: rangeValues(ranges)})
				continue
			}
		}
		if err := syncIndex(indexPath(path), frames, loaded, validIdx); err != nil {
			return err
		}
		id, err := segmentID(filepath.Base(path))
		if err != nil {
			return err
		}
		item := &segment{id: id, path: path, size: info.Size(), durableSize: info.Size(), ranges: ranges}
		w.ingestScanned(item, frames)
		if err := writeManifest(path+".meta", ranges); err != nil {
			return err
		}
		if err := item.openReader(); err != nil {
			return err
		}
		w.segments = append(w.segments, item)
		w.total += item.size
	}
	return nil
}

func (w *WAL) ingestScanned(item *segment, frames []scannedFrame) {
	for _, frame := range frames {
		session := hex.EncodeToString(frame.session)
		item.frames = append(item.frames, frameRef{
			offset:  frame.offset,
			length:  frame.length,
			session: item.internSession(session),
			kind:    frame.kind,
			start:   frame.start,
			end:     frame.end,
		})
		w.noteDurableSession(session, frame.end)
	}
}

func (w *WAL) openActive() error {
	var item *segment
	if len(w.segments) == 0 {
		item = &segment{id: 1, path: filepath.Join(w.cfg.Dir, segmentName(1)), ranges: make(map[string]SequenceRange)}
		w.segments = append(w.segments, item)
	} else {
		item = w.segments[len(w.segments)-1]
	}
	file, err := os.OpenFile(item.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	w.active = file
	w.buffer = bufio.NewWriterSize(file, 64<<10)
	return item.openReader()
}

func (w *WAL) rotateLocked() error {
	if err := w.syncLocked(); err != nil {
		return err
	}
	if err := w.active.Close(); err != nil {
		return err
	}
	id := w.segments[len(w.segments)-1].id + 1
	item := &segment{id: id, path: filepath.Join(w.cfg.Dir, segmentName(id)), ranges: make(map[string]SequenceRange)}
	w.segments = append(w.segments, item)
	file, err := os.OpenFile(item.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	w.active = file
	w.buffer = bufio.NewWriterSize(file, 64<<10)
	return item.openReader()
}

func (w *WAL) closeReaders() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeReadersLocked()
}

func (w *WAL) closeReadersLocked() {
	for _, item := range w.segments {
		item.closeReader()
	}
}

func RecordRange(record *pb.TelemetryRecord) (string, uint64, uint64) {
	if event := record.GetEvent(); event != nil {
		return hex.EncodeToString(event.GetSessionId()), event.GetSequence(), event.GetSequence()
	}
	if gap := record.GetGap(); gap != nil {
		return hex.EncodeToString(gap.GetSessionId()), gap.GetStartSequence(), gap.GetEndSequence()
	}
	return "", 0, 0
}

func kindOf(record *pb.TelemetryRecord) uint8 {
	if record.GetGap() != nil {
		return frameKindGap
	}
	return frameKindEvent
}

func recordIdentity(record *pb.TelemetryRecord) (node, session []byte, start, end uint64, kind uint8) {
	if event := record.GetEvent(); event != nil {
		return event.GetNodeUuid(), event.GetSessionId(), event.GetSequence(), event.GetSequence(), frameKindEvent
	}
	if gap := record.GetGap(); gap != nil {
		return gap.GetNodeUuid(), gap.GetSessionId(), gap.GetStartSequence(), gap.GetEndSequence(), frameKindGap
	}
	return nil, nil, 0, 0, frameKindEvent
}

func framesFromPending(pending []pendingWrite) []scannedFrame {
	frames := make([]scannedFrame, 0, len(pending))
	for _, item := range pending {
		node, session, start, end, kind := recordIdentity(item.record)
		frames = append(frames, scannedFrame{
			offset: item.offset, length: item.length, kind: kind, start: start, end: end,
			nodeUUID: append([]byte(nil), node...), session: append([]byte(nil), session...),
		})
	}
	return frames
}

func addRecordRange(item *segment, record *pb.TelemetryRecord) {
	var nodeUUID, sessionID []byte
	var start, end uint64
	if event := record.GetEvent(); event != nil {
		nodeUUID, sessionID, start, end = event.GetNodeUuid(), event.GetSessionId(), event.GetSequence(), event.GetSequence()
	} else if gap := record.GetGap(); gap != nil {
		nodeUUID, sessionID, start, end = gap.GetNodeUuid(), gap.GetSessionId(), gap.GetStartSequence(), gap.GetEndSequence()
	}
	addRawRange(item, nodeUUID, sessionID, start, end)
}

func addRawRange(item *segment, nodeUUID, sessionID []byte, start, end uint64) {
	if item.ranges == nil {
		item.ranges = make(map[string]SequenceRange)
	}
	if len(nodeUUID) != 16 || len(sessionID) != 16 || start == 0 || end < start {
		return
	}
	key := hex.EncodeToString(nodeUUID) + "/" + hex.EncodeToString(sessionID)
	current, ok := item.ranges[key]
	if !ok {
		item.ranges[key] = SequenceRange{NodeUUID: append([]byte(nil), nodeUUID...), SessionID: append([]byte(nil), sessionID...), StartSequence: start, EndSequence: end}
		return
	}
	if start < current.StartSequence {
		current.StartSequence = start
	}
	if end > current.EndSequence {
		current.EndSequence = end
	}
	item.ranges[key] = current
}

func rangesFromScanned(frames []scannedFrame) map[string]SequenceRange {
	item := &segment{ranges: make(map[string]SequenceRange)}
	for _, frame := range frames {
		addRawRange(item, frame.nodeUUID, frame.session, frame.start, frame.end)
	}
	return item.ranges
}

func rangeValues(ranges map[string]SequenceRange) []SequenceRange {
	keys := make([]string, 0, len(ranges))
	for key := range ranges {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	values := make([]SequenceRange, 0, len(keys))
	for _, key := range keys {
		values = append(values, ranges[key])
	}
	return values
}

func writeManifest(path string, ranges map[string]SequenceRange) error {
	data, err := json.Marshal(segmentManifest{Ranges: ranges})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".manifest-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func readManifest(path string) (map[string]SequenceRange, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var manifest segmentManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	if manifest.Ranges == nil {
		manifest.Ranges = make(map[string]SequenceRange)
	}
	return manifest.Ranges, nil
}

func segmentName(id uint64) string {
	return fmt.Sprintf("%012d.seg", id)
}

func segmentID(name string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSuffix(name, ".seg"), 10, 64)
}

type scannedFrame struct {
	offset   int64
	length   uint32
	kind     uint8
	start    uint64
	end      uint64
	nodeUUID []byte
	session  []byte
}

func scanFile(path string, from, limit int64) ([]scannedFrame, int64, error) {
	if from < 0 {
		from = 0
	}
	if from >= limit {
		return nil, from, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, from, err
	}
	defer file.Close()
	if _, err := file.Seek(from, io.SeekStart); err != nil {
		return nil, from, err
	}
	reader := io.LimitReader(file, limit-from)
	var frames []scannedFrame
	var payload []byte
	offset := from
	for offset < limit {
		var header [frameHeaderSize]byte
		n, err := io.ReadFull(reader, header[:])
		if err != nil {
			if errors.Is(err, io.EOF) && n == 0 {
				return frames, offset, nil
			}
			return frames, offset, io.ErrUnexpectedEOF
		}
		if binary.BigEndian.Uint32(header[0:4]) != frameMagic || binary.BigEndian.Uint16(header[4:6]) != frameVersion {
			return frames, offset, fmt.Errorf("invalid wal frame header at offset %d", offset)
		}
		length := binary.BigEndian.Uint32(header[8:12])
		if length == 0 || int64(length) > DefaultSegmentSize*2 {
			return frames, offset, fmt.Errorf("invalid wal frame length %d", length)
		}
		if cap(payload) < int(length) {
			payload = make([]byte, length)
		} else {
			payload = payload[:length]
		}
		if _, err := io.ReadFull(reader, payload); err != nil {
			return frames, offset, io.ErrUnexpectedEOF
		}
		if crc32.Checksum(payload, frameCRC) != binary.BigEndian.Uint32(header[12:16]) {
			return frames, offset, fmt.Errorf("wal checksum mismatch at offset %d", offset)
		}
		nodeUUID, sessionID, start, end, kind, err := identityFromPayload(payload)
		if err != nil {
			return frames, offset, fmt.Errorf("decode wal record at offset %d: %w", offset, err)
		}
		frames = append(frames, scannedFrame{
			offset: offset, length: length, kind: kind, start: start, end: end,
			nodeUUID: nodeUUID, session: sessionID,
		})
		offset += int64(frameHeaderSize) + int64(length)
	}
	return frames, offset, nil
}

func (item *segment) internSession(session string) uint16 {
	for i, existing := range item.sessions {
		if existing == session {
			return uint16(i)
		}
	}
	item.sessions = append(item.sessions, session)
	return uint16(len(item.sessions) - 1)
}

func (item *segment) sessionOf(frame frameRef) string {
	if int(frame.session) >= len(item.sessions) {
		return ""
	}
	return item.sessions[frame.session]
}

func (item *segment) openReader() error {
	if item.reader != nil {
		return nil
	}
	file, err := os.Open(item.path)
	if err != nil {
		return err
	}
	item.reader = file
	return nil
}

func (item *segment) closeReader() {
	if item.reader == nil {
		return
	}
	_ = item.reader.Close()
	item.reader = nil
}

func (item *segment) readRecord(frame frameRef) (*pb.TelemetryRecord, error) {
	if err := item.openReader(); err != nil {
		return nil, err
	}
	payload := make([]byte, frame.length)
	if _, err := item.reader.ReadAt(payload, frame.offset+frameHeaderSize); err != nil {
		return nil, err
	}
	record := new(pb.TelemetryRecord)
	if err := unmarshalPayload(payload, record); err != nil {
		return nil, err
	}
	return record, nil
}
