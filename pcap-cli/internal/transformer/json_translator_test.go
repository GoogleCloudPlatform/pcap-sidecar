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

//go:build json

package transformer

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jeffail/gabs/v2"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestIface() *PcapIface {
	return &PcapIface{Index: 1, Name: "eth0", Addrs: mapset.NewSet("10.0.0.2")}
}

func newTestEphemerals() *PcapEphemeralPorts {
	return &PcapEphemeralPorts{Min: 32768, Max: 60999}
}

func newTestJSONTranslator(t *testing.T) *JSONPcapTranslator {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	translator := newJSONPcapTranslator(ctx, false /* debug */, VERBOSITY_DEBUG, newTestIface(), newTestEphemerals())
	return translator.(*JSONPcapTranslator)
}

func newTestPacket(t *testing.T, packetLayers ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, packetLayers...))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().Timestamp = time.Now()
	return packet
}

func newTestEthernetLayer(ethernetType layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: ethernetType,
	}
}

func newTestIPv4Layer(protocol layers.IPProtocol) *layers.IPv4 {
	return &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: protocol,
		SrcIP:    net.IP{203, 0, 113, 7},
		DstIP:    net.IP{10, 0, 0, 2},
	}
}

func newTestIPv6Layer(nextHeader layers.IPProtocol) *layers.IPv6 {
	return &layers.IPv6{
		Version:    6,
		HopLimit:   64,
		NextHeader: nextHeader,
		SrcIP:      net.ParseIP("2001:db8::7"),
		DstIP:      net.ParseIP("2001:db8::2"),
	}
}

func newTestICMPv4Layer(t *testing.T, typeCode layers.ICMPv4TypeCode, rest [4]byte, payload []byte) *layers.ICMPv4 {
	t.Helper()
	data := append([]byte{typeCode.Type(), typeCode.Code(), 0x00, 0x00, rest[0], rest[1], rest[2], rest[3]}, payload...)
	icmp4 := &layers.ICMPv4{}
	require.NoError(t, icmp4.DecodeFromBytes(data, gopacket.NilDecodeFeedback))
	return icmp4
}

func newTestICMPv6Layer(t *testing.T, typeCode layers.ICMPv6TypeCode, payload []byte) *layers.ICMPv6 {
	t.Helper()
	data := append([]byte{typeCode.Type(), typeCode.Code(), 0x00, 0x00}, payload...)
	icmp6 := &layers.ICMPv6{}
	require.NoError(t, icmp6.DecodeFromBytes(data, gopacket.NilDecodeFeedback))
	return icmp6
}

// translateTestPacket runs the whole translation pipeline: filtering, layers translation, and `finalize`.
func translateTestPacket(t *testing.T, translator PcapTranslator, packet gopacket.Packet) *gabs.Container {
	t.Helper()
	serial := uint64(1)
	worker := newPcapTranslatorWorker(netIfaceIndex{}, newTestIface(), nil /* filters */, &serial, &packet, translator, false /* conntrack */, false /* compat */)
	translation, _ := worker.Run(context.Background()).(*fmt.Stringer)
	require.NotNil(t, translation, "packet translation failed")
	return (*translation).(*gabs.Container)
}

// TestTranslateICMPv4LayerWithTruncatedOriginalIPv4Header verifies that ICMPv4 error messages
// carrying less than a full IPv4 header are translated without reading out of bounds.
func TestTranslateICMPv4LayerWithTruncatedOriginalIPv4Header(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	typeCodes := []layers.ICMPv4TypeCode{
		layers.CreateICMPv4TypeCode(layers.ICMPv4TypeDestinationUnreachable, layers.ICMPv4CodeHost),
		layers.CreateICMPv4TypeCode(layers.ICMPv4TypeTimeExceeded, layers.ICMPv4CodeTTLExceeded),
		layers.CreateICMPv4TypeCode(layers.ICMPv4TypeRedirect, layers.ICMPv4CodeHost),
	}

	for _, typeCode := range typeCodes {
		for _, size := range []int{0, 1, 4, 6, 9, 12, 16, 19} {
			t.Run(fmt.Sprintf("%s/%d", typeCode, size), func(t *testing.T) {
				t.Parallel()

				icmp4 := newTestICMPv4Layer(t, typeCode, [4]byte{10, 0, 0, 254}, make([]byte, size))

				var translation fmt.Stringer
				require.NotPanics(t, func() {
					translation = translator.translateICMPv4Layer(context.Background(), icmp4)
				})

				json := translation.(*gabs.Container)
				assert.Equal(t, typeCode.String(), json.Path("ICMP.msg").Data())
				assert.Equal(t, size, json.Path("ICMP.IPv4.truncated").Data())
				assert.False(t, json.ExistsP("ICMP.IPv4.src"))
				assert.False(t, json.ExistsP("ICMP.IPv4.dst"))
				if typeCode.Type() == layers.ICMPv4TypeRedirect {
					// the gateway address is carried by the ICMP header, so it must be available
					assert.Equal(t, "10.0.0.254", json.Path("ICMP.tgt").Data())
				}
			})
		}
	}
}

// TestTranslateICMPv4LayerWithOriginalIPv4Header verifies that complete original IPv4 headers are still translated.
func TestTranslateICMPv4LayerWithOriginalIPv4Header(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	originalIPv4Header := []byte{
		0x45, 0x00, 0x00, 0x3c, // version + IHL, TOS, total length
		0x12, 0x34, 0x40, 0x00, // ID, flags + fragment offset
		0x01, 0x06, 0xab, 0xcd, // TTL, protocol ( TCP ), checksum
		10, 0, 0, 2, // source address
		203, 0, 113, 7, // destination address
	}
	originalTCPPorts := []byte{0x9c, 0x40, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01}

	tests := []struct {
		name     string
		typeCode layers.ICMPv4TypeCode
		payload  []byte
	}{
		{
			name:     "time_exceeded_with_IPv4_header",
			typeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeTimeExceeded, layers.ICMPv4CodeTTLExceeded),
			payload:  originalIPv4Header,
		},
		{
			name:     "destination_unreachable_with_IPv4_header_and_TCP_ports",
			typeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeDestinationUnreachable, layers.ICMPv4CodeHost),
			payload:  append(append([]byte{}, originalIPv4Header...), originalTCPPorts...),
		},
		{
			name:     "redirect_with_IPv4_header",
			typeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeRedirect, layers.ICMPv4CodeHost),
			payload:  originalIPv4Header,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			icmp4 := newTestICMPv4Layer(t, tt.typeCode, [4]byte{10, 0, 0, 254}, tt.payload)

			json := translator.translateICMPv4Layer(context.Background(), icmp4).(*gabs.Container)

			assert.Equal(t, tt.typeCode.String(), json.Path("ICMP.msg").Data())
			assert.False(t, json.ExistsP("ICMP.IPv4.truncated"))
			assert.Equal(t, uint16(0x1234), json.Path("ICMP.IPv4.id").Data())
			assert.Equal(t, uint8(1), json.Path("ICMP.IPv4.ttl").Data())
			assert.Equal(t, uint8(6), json.Path("ICMP.IPv4.proto").Data())
			assert.Equal(t, uint16(0xabcd), json.Path("ICMP.IPv4.xsum").Data())
			assert.Equal(t, "10.0.0.2", json.Path("ICMP.IPv4.src").Data())
			assert.Equal(t, "203.0.113.7", json.Path("ICMP.IPv4.dst").Data())
			if tt.typeCode.Type() == layers.ICMPv4TypeRedirect {
				assert.Equal(t, "10.0.0.254", json.Path("ICMP.tgt").Data())
			} else {
				assert.False(t, json.ExistsP("ICMP.tgt"))
			}
		})
	}
}

// TestTranslateICMPv6L3HeaderLayerWithTruncatedInvokingIPv6Header verifies that ICMPv6 error messages
// carrying less than a full IPv6 header are translated without reading out of bounds.
func TestTranslateICMPv6L3HeaderLayerWithTruncatedInvokingIPv6Header(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	typeCodes := []layers.ICMPv6TypeCode{
		layers.CreateICMPv6TypeCode(layers.ICMPv6TypeDestinationUnreachable, layers.ICMPv6CodeNoRouteToDst),
		layers.CreateICMPv6TypeCode(layers.ICMPv6TypeTimeExceeded, layers.ICMPv6CodeHopLimitExceeded),
	}

	for _, typeCode := range typeCodes {
		// ICMPv6 error messages carry 4 bytes followed by the invoking packet's IPv6 header ( 40 bytes ).
		for _, size := range []int{0, 2, 4, 6, 8, 12, 28, 43} {
			t.Run(fmt.Sprintf("%s/%d", typeCode, size), func(t *testing.T) {
				t.Parallel()

				ctx := context.Background()
				icmp6 := newTestICMPv6Layer(t, typeCode, make([]byte, size))

				var translation fmt.Stringer
				require.NotPanics(t, func() {
					translation = translator.translateICMPv6L3HeaderLayer(ctx, translator.translateICMPv6Layer(ctx, icmp6), icmp6)
				})

				json := translation.(*gabs.Container)
				assert.Equal(t, typeCode.String(), json.Path("ICMP.msg").Data())
				assert.Equal(t, max(size-4, 0), json.Path("ICMP.IPv6.truncated").Data())
				assert.False(t, json.ExistsP("ICMP.IPv6.src"))
				assert.False(t, json.ExistsP("ICMP.IPv6.dst"))
			})
		}
	}
}

// TestTranslateICMPv6L3HeaderLayerWithInvokingIPv6Header verifies that complete invoking IPv6 headers are still translated.
func TestTranslateICMPv6L3HeaderLayerWithInvokingIPv6Header(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	payload := []byte{
		0x00, 0x00, 0x00, 0x00, // unused
		0x6a, 0xbc, 0xde, 0xf1, // version ( 6 ), traffic class ( 0xab ), flow label ( 0xcdef1 )
		0x00, 0x14, 0x06, 0x01, // payload length, next header ( TCP ), hop limit
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, // source address
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07, // destination address
	}
	typeCode := layers.CreateICMPv6TypeCode(layers.ICMPv6TypeTimeExceeded, layers.ICMPv6CodeHopLimitExceeded)
	ctx := context.Background()
	icmp6 := newTestICMPv6Layer(t, typeCode, payload)

	json := translator.translateICMPv6L3HeaderLayer(ctx, translator.translateICMPv6Layer(ctx, icmp6), icmp6).(*gabs.Container)

	assert.Equal(t, typeCode.String(), json.Path("ICMP.msg").Data())
	assert.False(t, json.ExistsP("ICMP.IPv6.truncated"))
	assert.Equal(t, uint32(6), json.Path("ICMP.IPv6.v").Data())
	assert.Equal(t, uint32(0xcdef1), json.Path("ICMP.IPv6.lbl").Data())
	assert.Equal(t, uint32(0xab>>2), json.Path("ICMP.IPv6.dsf").Data())
	assert.Equal(t, uint32(0xab&0x03), json.Path("ICMP.IPv6.ecn").Data())
	assert.Equal(t, uint32(1), json.Path("ICMP.IPv6.ttl").Data())
	assert.Equal(t, "TCP", json.Path("ICMP.IPv6.proto").Data())
	assert.Equal(t, "2001:db8::2", json.Path("ICMP.IPv6.src").Data())
	assert.Equal(t, "2001:db8::7", json.Path("ICMP.IPv6.dst").Data())
}

// TestTranslateTruncatedICMPErrorMessages verifies that whole packets carrying truncated ICMP error messages
// are translated: layers translation must not fail, and `finalize` must produce the summary.
func TestTranslateTruncatedICMPErrorMessages(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)

	tests := []struct {
		name        string
		packet      gopacket.Packet
		wantPath    string
		wantSummary string
	}{
		{
			name: "ICMPv4",
			packet: newTestPacket(t,
				newTestEthernetLayer(layers.EthernetTypeIPv4),
				newTestIPv4Layer(layers.IPProtocolICMPv4),
				&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeDestinationUnreachable, layers.ICMPv4CodeHost)},
				gopacket.Payload(make([]byte, 4))),
			wantPath:    "ICMP.IPv4.truncated",
			wantSummary: "| ICMPv4 |",
		},
		{
			name: "ICMPv6",
			packet: newTestPacket(t,
				newTestEthernetLayer(layers.EthernetTypeIPv6),
				newTestIPv6Layer(layers.IPProtocolICMPv6),
				&layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeDestinationUnreachable, layers.ICMPv6CodeNoRouteToDst)},
				gopacket.Payload(make([]byte, 6))),
			wantPath:    "ICMP.IPv6.truncated",
			wantSummary: "| ICMPv6 |",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			json := translateTestPacket(t, translator, tt.packet)

			assert.False(t, json.Exists("err"), "layers translation must not fail: %s", json.String())
			assert.True(t, json.ExistsP(tt.wantPath), "missing %s: %s", tt.wantPath, json.String())
			assert.Contains(t, json.Path("message").Data(), tt.wantSummary)
		})
	}
}

// TestTranslateUndecodableICMPv4Layer verifies that packets whose IP protocol is ICMP,
// but whose ICMP layer cannot be decoded ( < 8 bytes ), are still finalized.
func TestTranslateUndecodableICMPv4Layer(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	packet := newTestPacket(t,
		newTestEthernetLayer(layers.EthernetTypeIPv4),
		newTestIPv4Layer(layers.IPProtocolICMPv4),
		gopacket.Payload([]byte{0x03, 0x01, 0x00, 0x00}))
	require.Nil(t, packet.Layer(layers.LayerTypeICMPv4), "ICMPv4 layer must not be decodable")

	json := translateTestPacket(t, translator, packet)

	assert.False(t, json.Exists("ICMP"))
	assert.Contains(t, json.Path("message").Data(), "| ICMPv4 |")
}

func newTestPacketAt(timestamp time.Time) gopacket.Packet {
	packet := gopacket.NewPacket(nil, layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().Timestamp = timestamp
	return packet
}

func recordTestHTTP11Request(translator *JSONPcapTranslator, traceID, method, host, url string, timestamp time.Time) {
	packet := newTestPacketAt(timestamp)
	spanID := "0000000000000001"
	streamID := http11StreamID
	ts := &traceAndSpan{traceID: &traceID, spanID: &spanID, streamID: &streamID}
	translator.recordHTTP11Request(&packet, nil /* flowID */, nil /* sequence */, ts, &method, &host, &url)
}

func isTestHTTP11RequestTracked(translator *JSONPcapTranslator, traceID string) bool {
	_, tracked := translator.traceToHttpRequestMap.Get(traceID)
	return tracked
}

func newTestTraceID(i int) string {
	return fmt.Sprintf("%032x", i)
}

// newTestJSONTranslatorWithCapacity returns a translator that tracks at most `capacity` HTTP/1.1 requests:
// eviction works the same for any capacity, so this avoids having to track `maxTrackedHTTP11Requests` requests.
func newTestJSONTranslatorWithCapacity(t *testing.T, capacity uint) *JSONPcapTranslator {
	t.Helper()
	translator := newTestJSONTranslator(t)
	translator.tracedRequests = newEvictingQueue(capacity)
	return translator
}

// TestRecordHTTP11RequestIsBounded verifies that the number of tracked HTTP/1.1 requests is bounded,
// and that the oldest tracked requests are evicted first.
func TestRecordHTTP11RequestIsBounded(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	const numEvicted = 100

	for i := 0; i < maxTrackedHTTP11Requests+numEvicted; i++ {
		recordTestHTTP11Request(translator, newTestTraceID(i), "GET", "example.com", "/"+strconv.Itoa(i), time.Unix(int64(i), 0))
	}

	assert.Equal(t, uintptr(maxTrackedHTTP11Requests), translator.traceToHttpRequestMap.Len())
	assert.Equal(t, uint(maxTrackedHTTP11Requests), translator.tracedRequests.Len())
	for i := 0; i < maxTrackedHTTP11Requests+numEvicted; i++ {
		assert.Equal(t, i >= numEvicted, isTestHTTP11RequestTracked(translator, newTestTraceID(i)),
			"only the newest requests must be tracked: %d", i)
	}

	translator.done(context.Background())
	assert.Zero(t, translator.traceToHttpRequestMap.Len())
	assert.Zero(t, translator.tracedRequests.Len())
}

// TestRecordHTTP11RequestWithRepeatedAndUntrackedTraceIDs verifies that re-tracking a request does not
// consume capacity, and that requests untracked by `untrackConnection` do not break the bound.
func TestRecordHTTP11RequestWithRepeatedAndUntrackedTraceIDs(t *testing.T) {
	t.Parallel()

	const capacity = 256
	translator := newTestJSONTranslatorWithCapacity(t, capacity)

	for i := 0; i < 10; i++ {
		recordTestHTTP11Request(translator, "repeated", "GET", "example.com", "/"+strconv.Itoa(i), time.Unix(int64(i), 0))
	}
	assert.Equal(t, uintptr(1), translator.traceToHttpRequestMap.Len())
	assert.Equal(t, uint(1), translator.tracedRequests.Len())
	request, tracked := translator.traceToHttpRequestMap.Get("repeated")
	require.True(t, tracked)
	assert.Equal(t, "example.com/9", *request.url, "the most recent request must be tracked")

	for i := 0; i < 3*capacity; i++ {
		traceID := newTestTraceID(i)
		recordTestHTTP11Request(translator, traceID, "GET", "example.com", "/", time.Unix(int64(i), 0))
		if i%2 == 0 {
			// this is what `untrackConnection` does on `FIN`/`RST`
			translator.traceToHttpRequestMap.Del(traceID)
		}
		require.LessOrEqual(t, translator.traceToHttpRequestMap.Len(), uintptr(capacity))
	}
	assert.True(t, isTestHTTP11RequestTracked(translator, newTestTraceID(3*capacity-1)))
}

// TestRecordHTTP11RequestBoundsEntriesSize verifies that client controlled values are bounded, and that
// tracked requests do not hold references to the packet nor to the parsed HTTP request.
func TestRecordHTTP11RequestBoundsEntriesSize(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)

	recordTestHTTP11Request(translator, "", "GET", "example.com", "/", time.Now())
	assert.False(t, isTestHTTP11RequestTracked(translator, ""))
	assert.Zero(t, translator.traceToHttpRequestMap.Len())
	assert.Zero(t, translator.tracedRequests.Len())

	oversizedTraceID := strings.Repeat("a", maxTrackedTraceIDSize+1)
	recordTestHTTP11Request(translator, oversizedTraceID, "GET", "example.com", "/", time.Now())
	assert.False(t, isTestHTTP11RequestTracked(translator, oversizedTraceID))
	assert.Zero(t, translator.traceToHttpRequestMap.Len())
	assert.Zero(t, translator.tracedRequests.Len())

	traceID := strings.Repeat("b", maxTrackedTraceIDSize)
	timestamp := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	recordTestHTTP11Request(translator, traceID, strings.Repeat("M", 1024), "example.com", "/"+strings.Repeat("u", 64*1024), timestamp)

	request, tracked := translator.traceToHttpRequestMap.Get(traceID)
	require.True(t, tracked)
	assert.Len(t, *request.method, maxTrackedHTTP11RequestMethodSize)
	assert.Len(t, *request.url, maxTrackedHTTP11RequestURLSize)
	assert.True(t, strings.HasPrefix(*request.url, "example.com/uuu"))
	assert.True(t, strings.HasSuffix(*request.url, ellipsis))
	assert.Equal(t, timestamp, *request.timestamp)
}

// TestLinkHTTP11ResponseToTrackedRequest verifies that HTTP/1.1 responses are still linked to their requests.
func TestLinkHTTP11ResponseToTrackedRequest(t *testing.T) {
	t.Parallel()

	translator := newTestJSONTranslator(t)
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	requestTimestamp := time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	recordTestHTTP11Request(translator, traceID, "POST", "example.com", "/api", requestTimestamp)

	response := gabs.New()
	responsePacket := newTestPacketAt(requestTimestamp.Add(1500 * time.Millisecond))
	err := translator.linkHTTP11ResponseToRequest(&responsePacket, nil /* flowID */, response, &traceAndSpan{traceID: &traceID})

	require.NoError(t, err)
	assert.Equal(t, "POST", response.Path("request.method").Data())
	assert.Equal(t, "example.com/api", response.Path("request.url").Data())
	assert.Equal(t, int64(1500), response.Path("request.latency").Data())
}

// TestRecordHTTP11RequestConcurrently verifies that the bound holds when requests are tracked concurrently.
func TestRecordHTTP11RequestConcurrently(t *testing.T) {
	t.Parallel()

	const capacity = 256
	translator := newTestJSONTranslatorWithCapacity(t, capacity)
	var wg sync.WaitGroup

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				recordTestHTTP11Request(translator, fmt.Sprintf("%08x%024x", g, i), "GET", "example.com", "/", time.Now())
				if i%3 == 0 {
					recordTestHTTP11Request(translator, "shared", "GET", "example.com", "/", time.Now())
				}
			}
		}(g)
	}
	wg.Wait()

	assert.Equal(t, uintptr(capacity), translator.traceToHttpRequestMap.Len())
	assert.Equal(t, uint(capacity), translator.tracedRequests.Len())
}

func newTestHTTP11RequestPacket(t *testing.T, sequence uint32, request string) gopacket.Packet {
	t.Helper()
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 8080, Seq: sequence, Ack: 1, PSH: true, ACK: true, Window: 65535}
	return newTestPacket(t,
		newTestEthernetLayer(layers.EthernetTypeIPv4),
		newTestIPv4Layer(layers.IPProtocolTCP),
		tcp,
		gopacket.Payload(request))
}

// TestPipelinedHTTP11RequestsWithUniqueTraceIDs verifies that a single connection carrying many HTTP/1.1
// requests, each one with a unique `traceparent`, does not grow the tracked requests without bound.
func TestPipelinedHTTP11RequestsWithUniqueTraceIDs(t *testing.T) {
	t.Parallel()

	const capacity = 256
	translator := newTestJSONTranslatorWithCapacity(t, capacity)
	sequence := uint32(1)

	for i := 0; i < capacity+100; i++ {
		traceID := newTestTraceID(i)
		request := "GET /" + strconv.Itoa(i) + " HTTP/1.1\r\nHost: example.com\r\nTraceparent: 00-" + traceID + "-0000000000000001-01\r\n\r\n"

		json := translateTestPacket(t, translator, newTestHTTP11RequestPacket(t, sequence, request))
		sequence += uint32(len(request))

		require.Equal(t, "request", json.Path("HTTP.kind").Data(), "not translated as an HTTP request: %s", json.String())
		require.True(t, strings.HasSuffix(json.S("logging.googleapis.com/trace").Data().(string), "/traces/"+traceID))
	}

	assert.Equal(t, uintptr(capacity), translator.traceToHttpRequestMap.Len())
	assert.True(t, isTestHTTP11RequestTracked(translator, newTestTraceID(capacity+99)))
	assert.False(t, isTestHTTP11RequestTracked(translator, newTestTraceID(0)))
}
