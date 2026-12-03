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

// evictingQueue is a fixed capacity FIFO queue of non-empty strings:
//   - adding an element to a full queue evicts its oldest element.
//   - it is not safe for concurrent use.
type evictingQueue struct {
	elements []string
	head     uint // index of the oldest element
	size     uint
}

func newEvictingQueue(capacity uint) *evictingQueue {
	return &evictingQueue{elements: make([]string, max(capacity, 1))}
}

// push adds `element` to the queue; if the queue is full, its oldest element is evicted and returned.
// Empty elements are ignored, so an empty result always means that nothing was evicted.
func (q *evictingQueue) push(element string) (evicted string) {
	if element == "" {
		return ""
	}
	capacity := uint(len(q.elements))
	if q.size < capacity {
		q.elements[(q.head+q.size)%capacity] = element
		q.size++
		return ""
	}
	evicted = q.elements[q.head]
	q.elements[q.head] = element
	q.head = (q.head + 1) % capacity
	return evicted
}

func (q *evictingQueue) Len() uint {
	return q.size
}

func (q *evictingQueue) clear() {
	clear(q.elements)
	q.head, q.size = 0, 0
}
