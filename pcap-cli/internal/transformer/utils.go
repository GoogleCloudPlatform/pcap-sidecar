// Copyright 2024 Google LLC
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

package transformer

import (
	"context"
	"strings"

	"github.com/google/gopacket/layers"
)

const ellipsis = "..."

// evictingQueue is a fixed capacity FIFO queue:
//   - adding an element to a full queue evicts its oldest element.
//   - it is not safe for concurrent use.
type evictingQueue[T any] struct {
	elements []T
	head     int // index of the oldest element
	size     int
}

func newEvictingQueue[T any](capacity int) *evictingQueue[T] {
	return &evictingQueue[T]{elements: make([]T, max(capacity, 1))}
}

// push adds `element` to the queue; if the queue is full, its oldest element is evicted and returned.
func (q *evictingQueue[T]) push(element T) (evicted T, ok bool) {
	capacity := len(q.elements)
	if q.size < capacity {
		q.elements[(q.head+q.size)%capacity] = element
		q.size++
		return evicted, false
	}
	evicted = q.elements[q.head]
	q.elements[q.head] = element
	q.head = (q.head + 1) % capacity
	return evicted, true
}

func (q *evictingQueue[T]) Len() int {
	return q.size
}

func (q *evictingQueue[T]) clear() {
	clear(q.elements)
	q.head, q.size = 0, 0
}

// truncateString returns a copy of `s` that is at most `maxSize` bytes long; truncated copies end with `...`.
// The returned string never shares memory with `s`, so it does not keep alive the ( possibly larger ) memory backing `s`.
func truncateString(s string, maxSize int) string {
	if len(s) <= maxSize {
		return strings.Clone(s)
	}
	if maxSize <= len(ellipsis) {
		return strings.Clone(s[:max(maxSize, 0)])
	}
	return s[:maxSize-len(ellipsis)] + ellipsis
}

func parseTCPflags(tcp *layers.TCP) uint8 {
	var setFlags uint8 = 0b00000000

	if tcp.SYN {
		setFlags = setFlags | tcpSyn
	}
	if tcp.ACK {
		setFlags = setFlags | tcpAck
	}
	if tcp.PSH {
		setFlags = setFlags | tcpPsh
	}
	if tcp.FIN {
		setFlags = setFlags | tcpFin
	}
	if tcp.RST {
		setFlags = setFlags | tcpRst
	}
	if tcp.URG {
		setFlags = setFlags | tcpUrg
	}
	if tcp.ECE {
		setFlags = setFlags | tcpEce
	}
	if tcp.CWR {
		setFlags = setFlags | tcpCwr
	}

	return setFlags
}

func (eph *PcapEphemeralPorts) isEphemeralPort(port *uint16) bool {
	return *port >= eph.Min && *port <= eph.Max
}

func (eph *PcapEphemeralPorts) isEphemeralUDPPort(udpPort *layers.UDPPort) bool {
	port := uint16(*udpPort)
	return eph.isEphemeralPort(&port)
}

func (eph *PcapEphemeralPorts) isEphemeralTCPPort(tcpPort *layers.TCPPort) bool {
	port := uint16(*tcpPort)
	return eph.isEphemeralPort(&port)
}

func isConnectionTermination(tcpFlags *uint8) bool {
	return *tcpFlags&(tcpFin|tcpRst) != 0
}

func isDebug(
	ctx context.Context,
	translator *pcapTranslator,
) bool {
	if debug := ctx.Value(ContextDebug); debug != nil {
		return debug.(bool)
	}
	return translator.debug
}

func verbosity(
	ctx context.Context,
	translator *pcapTranslator,
) PcapVerbosity {
	if verbosity := ctx.Value(ContextVerbosity); verbosity != nil {
		return verbosity.(PcapVerbosity)
	}
	return translator.verbosity
}

func isDebugVerbosity(
	ctx context.Context,
	translator *pcapTranslator,
) bool {
	return verbosity(ctx, translator) == VERBOSITY_DEBUG
}

func atDebugVerbosity(
	ctx context.Context,
	translator *pcapTranslator,
	debugFunc func(context.Context, *pcapTranslator),
) {
	if isDebugVerbosity(ctx, translator) {
		debugFunc(ctx, translator)
	}
}
