package wal

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/hi2shark/santaizi-agent/proto"
	"google.golang.org/protobuf/proto"
)

func testRecord(sequence uint64) *pb.TelemetryRecord {
	return &pb.TelemetryRecord{Record: &pb.TelemetryRecord_Event{Event: &pb.TelemetryEvent{
		EventId:   []byte{byte(sequence)},
		NodeUuid:  make([]byte, 16),
		SessionId: append(make([]byte, 15), 1),
		Sequence:  sequence,
		EventType: pb.TelemetryEventType_TELEMETRY_EVENT_TYPE_HEARTBEAT,
		Priority:  pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL,
		Payload:   &pb.TelemetryEvent_Heartbeat{Heartbeat: &pb.HeartbeatPayload{}},
	}}}
}

func testGap(start, end uint64) *pb.TelemetryRecord {
	return &pb.TelemetryRecord{Record: &pb.TelemetryRecord_Gap{Gap: &pb.SequenceGap{
		GapId:         []byte{1},
		NodeUuid:      make([]byte, 16),
		SessionId:     append(make([]byte, 15), 1),
		StartSequence: start,
		EndSequence:   end,
	}}}
}

func testLargeState(sequence uint64, name string) *pb.TelemetryRecord {
	record := testRecord(sequence)
	record.GetEvent().Payload = &pb.TelemetryEvent_State{State: &pb.State{
		Temperatures: []*pb.State_SensorTemperature{{Name: name, Temperature: 40}},
	}}
	return record
}

func countUnmarshal(t *testing.T, fn func()) int {
	t.Helper()
	calls := 0
	prev := unmarshalPayload
	unmarshalPayload = func(b []byte, m proto.Message) error {
		calls++
		return prev(b, m)
	}
	defer func() { unmarshalPayload = prev }()
	fn()
	return calls
}

func TestAppendSyncReadAndRecover(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, SegmentSize: 256, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 5; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	records, err := w.ReadDurable()
	if err != nil || len(records) != 5 {
		t.Fatalf("ReadDurable() count=%d err=%v", len(records), err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	w, err = Open(Config{Dir: dir, SegmentSize: 256, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	records, err = w.ReadDurable()
	if err != nil || len(records) != 5 {
		t.Fatalf("recovered count=%d err=%v", len(records), err)
	}
}

func TestRecoveryTruncatesPartialTail(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Append(testRecord(1), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, segmentName(1))
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write([]byte{0x53, 0x54, 0x5a})
	_ = file.Close()

	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if len(w.RecoveryIssues()) != 1 || w.RecoveryIssues()[0].Reason != "truncated_partial_tail" {
		t.Fatalf("issues = %#v", w.RecoveryIssues())
	}
}

func TestRecoveryQuarantineCarriesManifestRangesForExplicitGap(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(7); sequence <= 9; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, segmentName(1))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	issues := w.RecoveryIssues()
	if len(issues) != 1 || len(issues[0].Ranges) != 1 {
		t.Fatalf("issues=%#v", issues)
	}
	sequenceRange := issues[0].Ranges[0]
	if sequenceRange.StartSequence != 7 || sequenceRange.EndSequence != 9 {
		t.Fatalf("range=%#v", sequenceRange)
	}
	if _, err := os.Stat(indexPath(path)); !os.IsNotExist(err) {
		t.Fatalf("index left beside quarantined segment: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var moved bool
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".corrupt-") && strings.HasSuffix(entry.Name(), ".idx") {
			moved = true
		}
	}
	if !moved {
		t.Fatal("quarantine did not keep the frame index")
	}
}

func TestPressureRejectsOptionalRecords(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), SegmentSize: 4096, MaxSize: 512, ReserveBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var got error
	for i := 0; i < 20; i++ {
		got = w.Append(testRecord(uint64(i+1)), pb.TelemetryPriority_TELEMETRY_PRIORITY_P3_OPTIONAL)
		if got != nil {
			break
		}
	}
	if !errors.Is(got, ErrDownsampled) && !errors.Is(got, ErrNeedsRollup) && !errors.Is(got, ErrHardLimit) {
		t.Fatalf("expected pressure error, got %v", got)
	}
}

func TestEmergencyReserveRejectsP1BeforeP0(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), SegmentSize: 4096, MaxSize: 2048, ReserveBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); ; sequence++ {
		err = w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P1_IMPORTANT)
		if err != nil {
			break
		}
	}
	if !errors.Is(err, ErrHardLimit) {
		t.Fatalf("P1 should stop at emergency reserve: %v", err)
	}
	if err := w.Append(testRecord(1000), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatalf("P0 could not use emergency reserve: %v", err)
	}
}

func TestStateStorePersistsIndependentCursors(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertEndpoint(EndpointState{EndpointID: "primary", Generation: 1, Reliable: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertEndpoint(EndpointState{EndpointID: "hk", Generation: 2, Reliable: true}); err != nil {
		t.Fatal(err)
	}
	session := []byte{1, 2, 3}
	if err := store.UpdateAck("primary", 1, session, 100); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAck("hk", 2, session, 50); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Ack("primary", session); got != 100 {
		t.Fatalf("primary ack=%d", got)
	}
	if got := reopened.Ack("hk", session); got != 50 {
		t.Fatalf("hk ack=%d", got)
	}
}

func TestEndpointActivationSurvivesAddressRefresh(t *testing.T) {
	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := []byte{1, 2, 3}
	key := hex.EncodeToString(session)
	if err := store.UpsertEndpoint(EndpointState{
		EndpointID: "collector-a", Generation: 4, Reliable: true,
		ActivationSession: key, ActivationSequence: 20,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAck("collector-a", 4, session, 25); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertEndpoint(EndpointState{EndpointID: "collector-a", Generation: 4, Reliable: true}); err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot().Endpoints["collector-a"]
	if snapshot.Activations[key] != 20 || snapshot.Cursors[key] != 25 {
		t.Fatalf("activation/cursor lost after same-generation refresh: %#v", snapshot)
	}
}

func TestDeletedEndpointReaddedWithNewGenerationStartsFreshObligation(t *testing.T) {
	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := []byte{7, 8, 9}
	key := hex.EncodeToString(session)
	if err := store.UpsertEndpoint(EndpointState{
		EndpointID: "collector-a", Generation: 1, Reliable: true,
		ActivationSession: key, ActivationSequence: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAck("collector-a", 1, session, 100); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveEndpoint("collector-a"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertEndpoint(EndpointState{
		EndpointID: "collector-a", Generation: 2, Reliable: true,
		ActivationSession: key, ActivationSequence: 150,
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot().Endpoints["collector-a"]
	if snapshot.Generation != 2 || snapshot.Activations[key] != 150 || snapshot.Cursors[key] != 149 {
		t.Fatalf("readded endpoint retained old obligation: %#v", snapshot)
	}
}

func TestSnapshotCloneDoesNotShareMaps(t *testing.T) {
	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	session := []byte{1, 2, 3}
	key := hex.EncodeToString(session)
	if err := store.UpsertEndpoint(EndpointState{EndpointID: "primary", Generation: 1, Reliable: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAck("primary", 1, session, 7); err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot()
	snapshot.Endpoints["primary"].Cursors[key] = 99
	if got := store.Ack("primary", session); got != 7 {
		t.Fatalf("snapshot mutation leaked into store: %d", got)
	}
	cloned := store.Endpoint("primary")
	cloned.Cursors[key] = 100
	if got := store.Ack("primary", session); got != 7 {
		t.Fatalf("endpoint clone leaked into store: %d", got)
	}
}

func TestCollectPendingStopsAtLimit(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), MaxSize: 1 << 20, FsyncInterval: time.Hour, FsyncRecords: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); sequence <= 6; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	got := w.CollectPending(func(session string, start, end uint64) bool {
		return start >= 4
	}, 2)
	if len(got) != 2 || got[0].GetEvent().GetSequence() != 4 || got[1].GetEvent().GetSequence() != 5 {
		t.Fatalf("pending=%#v", got)
	}
	if !w.HasPending(func(session string, maxSeq uint64) bool { return maxSeq > 3 }) {
		t.Fatal("heads should report pending")
	}
	if w.HasPending(func(session string, maxSeq uint64) bool { return maxSeq > 100 }) {
		t.Fatal("caught-up predicate should be empty")
	}
}

func TestPressureWatermarks(t *testing.T) {
	tests := []struct {
		size int64
		want Pressure
	}{
		{0, PressureHealthy}, {699, PressureHealthy}, {700, PressureDownsample},
		{850, PressureRollup}, {950, PressureCritical}, {1000, PressureHardLimit},
	}
	for _, test := range tests {
		if got := pressureFor(test.size, 1000); got != test.want {
			t.Fatalf("size=%d pressure=%v want=%v", test.size, got, test.want)
		}
	}
}

func TestReclaimDeletesOnlyFullyAcknowledgedInactiveSegments(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), SegmentSize: 180, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); sequence <= 12; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	before := w.Size()
	reclaimed, err := w.Reclaim(func(session string, start, end uint64) bool {
		return end <= 8
	})
	if err != nil {
		t.Fatal(err)
	}
	if reclaimed == 0 || w.Size() >= before {
		t.Fatalf("reclaimed=%d before=%d after=%d", reclaimed, before, w.Size())
	}
	for _, record := range mustRead(t, w) {
		if record.GetEvent().GetSequence() <= 8 {
			t.Fatalf("acknowledged record %d remained in a reclaimable segment", record.GetEvent().GetSequence())
		}
	}
}

func TestReadDurableOmitsUnsyncedAndCachesAfterSync(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), MaxSize: 1 << 20, FsyncInterval: time.Hour, FsyncRecords: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Append(testRecord(1), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatal(err)
	}
	if records := mustRead(t, w); len(records) != 0 {
		t.Fatalf("unsynced records leaked: %d", len(records))
	}
	if len(w.DurableHeads()) != 0 {
		t.Fatalf("heads before sync = %#v", w.DurableHeads())
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if records := mustRead(t, w); len(records) != 1 {
		t.Fatalf("synced count=%d", len(records))
	}
	session, _, end := RecordRange(mustRead(t, w)[0])
	if heads := w.DurableHeads(); heads[session] != end || end != 1 {
		t.Fatalf("heads=%#v session=%s end=%d", w.DurableHeads(), session, end)
	}
}

func TestReadDurableAfterRecoverMatchesDisk(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 4; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	records := mustRead(t, w)
	if len(records) != 4 {
		t.Fatalf("recovered count=%d", len(records))
	}
	session, _, end := RecordRange(records[3])
	if w.DurableHeads()[session] != end {
		t.Fatalf("recovered heads=%#v", w.DurableHeads())
	}
}

func BenchmarkReadDurable(b *testing.B) {
	w, err := Open(Config{Dir: b.TempDir(), SegmentSize: 1 << 20, MaxSize: 32 << 20, FsyncInterval: time.Hour, FsyncRecords: 100000})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	const n = 2000
	for sequence := uint64(1); sequence <= n; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		records, err := w.ReadDurable()
		if err != nil || len(records) != n {
			b.Fatalf("count=%d err=%v", len(records), err)
		}
	}
}

func mustRead(t *testing.T, w *WAL) []*pb.TelemetryRecord {
	t.Helper()
	records, err := w.ReadDurable()
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func TestRecoverKeepsNoDecodedRecords(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 5; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.mu.Lock()
	var frames int
	for _, item := range w.segments {
		frames += len(item.frames)
	}
	pending := len(w.pending)
	w.mu.Unlock()
	if frames != 5 {
		t.Fatalf("frames=%d want 5", frames)
	}
	if pending != 0 {
		t.Fatalf("pending writes=%d", pending)
	}
	if records := mustRead(t, w); len(records) != 5 {
		t.Fatalf("ReadDurable count=%d", len(records))
	}
}

func TestCollectPendingReadsPrunedFramesFromDisk(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), MaxSize: 1 << 20, FsyncInterval: time.Hour, FsyncRecords: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); sequence <= 4; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	if len(w.pending) != 0 {
		w.mu.Unlock()
		t.Fatal("expected pending proto objects to be dropped after sync")
	}
	w.mu.Unlock()
	got := w.CollectPending(func(session string, start, end uint64) bool { return true }, 3)
	if len(got) != 3 || got[0].GetEvent().GetSequence() != 1 || got[2].GetEvent().GetSequence() != 3 {
		t.Fatalf("pending=%#v", got)
	}
}

func TestReclaimJudgesSegmentByRanges(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), SegmentSize: 180, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); sequence <= 12; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	before := w.Size()
	session := hex.EncodeToString(append(make([]byte, 15), 1))
	reclaimed, err := w.Reclaim(func(got string, start, end uint64) bool {
		return got == session && end <= 8
	})
	if err != nil {
		t.Fatal(err)
	}
	if reclaimed == 0 || w.Size() >= before {
		t.Fatalf("reclaimed=%d before=%d after=%d", reclaimed, before, w.Size())
	}
	heads := w.DurableHeads()
	if heads[session] == 0 {
		t.Fatalf("durable heads missing after reclaim: %#v", heads)
	}
}

func TestPruneSessionsDropsReclaimedCursors(t *testing.T) {
	store, err := OpenStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	liveID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	staleID := []byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	live := hex.EncodeToString(liveID)
	stale := hex.EncodeToString(staleID)
	if err := store.UpsertEndpoint(EndpointState{
		EndpointID: "primary", Generation: 1, Reliable: true,
		ActivationSession: live, ActivationSequence: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAck("primary", 1, liveID, 9); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertEndpoint(EndpointState{
		EndpointID: "primary", Generation: 1, Reliable: true,
		ActivationSession: stale, ActivationSequence: 20,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAck("primary", 1, staleID, 40); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneSessions(map[string]bool{live: true}); err != nil {
		t.Fatal(err)
	}
	snapshot := store.Snapshot().Endpoints["primary"]
	if _, ok := snapshot.Cursors[stale]; ok {
		t.Fatalf("stale cursor kept: %#v", snapshot.Cursors)
	}
	if _, ok := snapshot.Activations[stale]; ok {
		t.Fatalf("stale activation kept: %#v", snapshot.Activations)
	}
	if snapshot.Cursors[live] != 9 || snapshot.Activations[live] != 1 {
		t.Fatalf("live session dropped: %#v", snapshot)
	}
}

func TestDurableHeadsRebuildAfterReclaim(t *testing.T) {
	w, err := Open(Config{Dir: t.TempDir(), SegmentSize: 180, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); sequence <= 12; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	session := hex.EncodeToString(append(make([]byte, 15), 1))
	if _, err := w.Reclaim(func(got string, start, end uint64) bool { return got == session }); err != nil {
		t.Fatal(err)
	}
	heads := w.DurableHeads()
	if len(heads) != 1 || heads[session] == 0 {
		t.Fatalf("heads=%#v", heads)
	}
}

func TestRecoverIndexSkipsUnmarshal(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("sensor", 11000)
	if err := w.Append(testLargeState(1, name), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var opened *WAL
	calls := countUnmarshal(t, func() {
		opened, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if calls != 0 {
		t.Fatalf("unmarshal during recover: %d", calls)
	}
	got := mustRead(t, opened)
	if len(got) != 1 || got[0].GetEvent().GetState().GetTemperatures()[0].GetName() != name {
		t.Fatal("large state was not readable from the indexed frame")
	}
}

func TestRecoverWithoutIndexRewritesIndex(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 3; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	idx := indexPath(filepath.Join(dir, segmentName(1)))
	if err := os.Remove(idx); err != nil {
		t.Fatal(err)
	}
	var opened *WAL
	calls := countUnmarshal(t, func() {
		opened, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if calls != 0 {
		t.Fatalf("shallow recover unmarshaled %d records", calls)
	}
	info, err := os.Stat(idx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 3*indexRecordSize {
		t.Fatalf("rewritten index size=%d", info.Size())
	}
	if records := mustRead(t, opened); len(records) != 3 {
		t.Fatalf("recovered=%d", len(records))
	}
}

func TestTornIndexTailIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 2; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	idx := indexPath(filepath.Join(dir, segmentName(1)))
	file, err := os.OpenFile(idx, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if records := mustRead(t, w); len(records) != 2 {
		t.Fatalf("recovered=%d", len(records))
	}
	info, err := os.Stat(idx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size()%indexRecordSize != 0 {
		t.Fatalf("torn tail kept, size=%d", info.Size())
	}
}

func TestIndexPastSegmentEndIsDropped(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 3; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	seg := filepath.Join(dir, segmentName(1))
	info, err := os.Stat(seg)
	if err != nil {
		t.Fatal(err)
	}
	frames, _, _, err := loadIndex(indexPath(seg), info.Size())
	if err != nil || len(frames) != 3 {
		t.Fatalf("frames=%d err=%v", len(frames), err)
	}
	if err := os.Truncate(seg, frames[2].offset); err != nil {
		t.Fatal(err)
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if records := mustRead(t, w); len(records) != 2 || records[1].GetEvent().GetSequence() != 2 {
		t.Fatalf("recovered=%d", len(records))
	}
	idx, err := os.Stat(indexPath(seg))
	if err != nil {
		t.Fatal(err)
	}
	if idx.Size() != 2*indexRecordSize {
		t.Fatalf("index size=%d", idx.Size())
	}
}

func TestUnsyncedRecordStaysOutOfIndex(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour, FsyncRecords: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Append(testRecord(1), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatal(err)
	}
	idx := indexPath(filepath.Join(dir, segmentName(1)))
	if _, err := os.Stat(idx); !os.IsNotExist(err) {
		t.Fatalf("index exists before sync: %v", err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(idx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != indexRecordSize {
		t.Fatalf("index size=%d", info.Size())
	}
}

func TestReclaimRemovesIndex(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, SegmentSize: 180, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for sequence := uint64(1); sequence <= 12; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	session := hex.EncodeToString(append(make([]byte, 15), 1))
	if _, err := w.Reclaim(func(got string, start, end uint64) bool { return got == session && end <= 8 }); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var segs, idxs int
	for _, entry := range entries {
		switch {
		case strings.HasSuffix(entry.Name(), ".idx"):
			idxs++
		case strings.HasSuffix(entry.Name(), ".seg"):
			segs++
		}
	}
	if segs == 0 || segs != idxs {
		t.Fatalf("segments=%d indexes=%d", segs, idxs)
	}
}

func TestIndexKeepsEventAndGapBounds(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Append(testRecord(3), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(testGap(4, 9), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	events := w.CollectPending(func(session string, start, end uint64) bool { return start == 3 && end == 3 }, 10)
	if len(events) != 1 || events[0].GetEvent().GetSequence() != 3 {
		t.Fatalf("event=%#v", events)
	}
	gaps := w.CollectPending(func(session string, start, end uint64) bool { return start == 4 && end == 9 }, 10)
	if len(gaps) != 1 || gaps[0].GetGap().GetStartSequence() != 4 || gaps[0].GetGap().GetEndSequence() != 9 {
		t.Fatalf("gap=%#v", gaps)
	}
}

func TestLoadIndexDropsDuplicateOffsets(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(Config{Dir: dir, MaxSize: 1 << 20, FsyncInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 2; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	seg := filepath.Join(dir, segmentName(1))
	idx := indexPath(seg)
	data, err := os.ReadFile(idx)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(idx, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(seg)
	if err != nil {
		t.Fatal(err)
	}
	frames, _, valid, err := loadIndex(idx, info.Size())
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || valid != int64(len(data)*2) {
		t.Fatalf("frames=%d valid=%d data=%d", len(frames), valid, len(data))
	}
	w, err = Open(Config{Dir: dir, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if records := mustRead(t, w); len(records) != 2 {
		t.Fatalf("recovered=%d", len(records))
	}
}

func BenchmarkCollectPendingColdSegment(b *testing.B) {
	w, err := Open(Config{Dir: b.TempDir(), SegmentSize: 1 << 20, MaxSize: 32 << 20, FsyncInterval: time.Hour, FsyncRecords: 100000})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	const n = 2000
	for sequence := uint64(1); sequence <= n; sequence++ {
		if err := w.Append(testRecord(sequence), pb.TelemetryPriority_TELEMETRY_PRIORITY_P0_CRITICAL); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	match := func(session string, start, end uint64) bool { return true }
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		records := w.CollectPending(match, 256)
		if len(records) != 256 {
			b.Fatalf("count=%d", len(records))
		}
	}
}
