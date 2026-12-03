// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// transformers require a registered translator, so these tests use the JSON one.

//go:build json

package transformer

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testWriter struct {
	mu     sync.Mutex
	writes []string
}

func (w *testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes = append(w.writes, string(p))
	return len(p), nil
}

func (w *testWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.writes)
}

func newTestTCPPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	return newTestPacket(t,
		newTestEthernetLayer(layers.EthernetTypeIPv4),
		newTestIPv4Layer(layers.IPProtocolTCP),
		&layers.TCP{SrcPort: 40000, DstPort: 8080, Seq: 1, SYN: true, Window: 65535})
}

func newTestUDPPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	return newTestPacket(t,
		newTestEthernetLayer(layers.EthernetTypeIPv4),
		newTestIPv4Layer(layers.IPProtocolUDP),
		&layers.UDP{SrcPort: 5000, DstPort: 6000},
		gopacket.Payload("payload"))
}

// TestTransformersRollbackUntranslatedPackets verifies that packets which are not translated ( `Run` yields `nil` )
// neither crash the process, nor prevent all other packets from being written, nor block graceful termination.
func TestTransformersRollbackUntranslatedPackets(t *testing.T) {
	type newTransformerFn = func(
		context.Context, PcapVerbosity, *PcapIface, *PcapEphemeralPorts,
		PcapFilters, []io.Writer, *string, bool, bool,
	) (IPcapTransformer, error)

	tests := []struct {
		name           string
		newTransformer newTransformerFn
	}{
		{name: "default", newTransformer: NewTransformer},
		{name: "ordered", newTransformer: NewOrderedTransformer},
		{name: "conntrack", newTransformer: NewConnTrackTransformer},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			// UDP packets are filtered out, so they are not translated
			filters := NewPcapFilters()
			filters.AddL4Protos(L4_PROTO_TCP)

			writer := &testWriter{}
			format := "json"
			transformer, err := tt.newTransformer(ctx, VERBOSITY_INFO, newTestIface(), newTestEphemerals(),
				filters, []io.Writer{writer}, &format, false /* debug */, false /* compat */)
			require.NoError(t, err)

			const numPackets = 10
			pending := transformer.(*PcapTransformer).counter
			for i := 1; i <= numPackets; i++ {
				serial := uint64(i)
				packet := newTestUDPPacket(t)
				if i%2 == 0 {
					packet = newTestTCPPacket(t)
				}
				require.NoError(t, transformer.Apply(ctx, &packet, &serial))
				// `Apply` commits to write the translation: it must be either written or rolled back.
				// Applying 1 packet at a time also prevents translations from completing out of order,
				// which `ordered-concurrently` may hold back until more translations are available.
				require.Eventually(t, func() bool { return pending.Load() == 0 },
					5*time.Second, time.Millisecond, "packet #%d was neither written nor rolled back", i)
			}

			// only TCP packets are translated and written
			assert.Equal(t, numPackets/2, writer.count())

			// gracefully terminate as `gopacket_engine` does: cancel, and then wait.
			cancel()
			// allow writers to observe the cancellation before waiting for termination
			time.Sleep(100 * time.Millisecond)

			timeout := 5 * time.Second
			start := time.Now()
			transformer.WaitDone(ctx, &timeout)

			// all packets must have been either written or rolled back, so termination must not time out.
			assert.Less(t, time.Since(start), timeout/2, "graceful termination timed out")
			assert.Equal(t, numPackets/2, writer.count())
		})
	}
}
