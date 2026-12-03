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
