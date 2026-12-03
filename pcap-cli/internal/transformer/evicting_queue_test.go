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

package transformer

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestEvictingQueue verifies that the queue is bounded and evicts its oldest elements first.
func TestEvictingQueue(t *testing.T) {
	t.Parallel()

	q := newEvictingQueue(3)

	for _, element := range []string{"a", "b", "c"} {
		assert.Empty(t, q.push(element), "no element should be evicted while the queue is not full")
	}
	assert.Equal(t, uint(3), q.Len())

	// pushing into a full queue evicts elements in insertion order
	for _, tt := range []struct{ push, evicted string }{
		{push: "d", evicted: "a"},
		{push: "e", evicted: "b"},
		{push: "f", evicted: "c"},
		{push: "g", evicted: "d"},
	} {
		assert.Equal(t, tt.evicted, q.push(tt.push))
		assert.Equal(t, uint(3), q.Len())
	}

	q.clear()
	assert.Equal(t, uint(0), q.Len())
	assert.Empty(t, q.push("e"), "no element should be evicted after clearing the queue")
	assert.Equal(t, uint(1), q.Len())
}

// TestEvictingQueueMinimumCapacity verifies that a queue always holds at least 1 element.
func TestEvictingQueueMinimumCapacity(t *testing.T) {
	t.Parallel()

	for _, capacity := range []uint{0, 1} {
		q := newEvictingQueue(capacity)

		assert.Empty(t, q.push("a"))
		assert.Equal(t, "a", q.push("b"))
		assert.Equal(t, uint(1), q.Len())
	}
}

// TestEvictingQueueIgnoresEmptyElements verifies that empty elements are neither stored nor evict other elements.
func TestEvictingQueueIgnoresEmptyElements(t *testing.T) {
	t.Parallel()

	q := newEvictingQueue(1)

	assert.Empty(t, q.push(""))
	assert.Equal(t, uint(0), q.Len())

	assert.Empty(t, q.push("a"))
	assert.Empty(t, q.push(""), "an empty element must not evict other elements")
	assert.Equal(t, uint(1), q.Len())
	assert.Equal(t, "a", q.push("b"))
}
