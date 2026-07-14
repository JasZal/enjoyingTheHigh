package utils

import (
	"fmt"
	"math/big"
	"math/rand"
	"strconv"
	"strings"
)

// ordered sequence of pairs
type Pair struct {
	I int
	J int
}

type Sequence []Pair

type SequenceSet struct {
	pairs   []Pair
	indices []int
	d       int
}

// produces a new ordered set of sequences of length d, where each pair is in [n]x[m]
// the set is ordered lexicographically, so that the first pair is the smallest and the last pair is the largest
func NewSequenceSet(n, m, d int) *SequenceSet {
	numSeqs := Binomial(int64(n*m+d-1), int64(d))
	allPairs := make([]Pair, 0, int(numSeqs)*d)
	indices := make([]int, 0, int(numSeqs)+1)
	indices = append(indices, 0)

	IterateSequences(n, m, d, func(seq Sequence) {
		allPairs = append(allPairs, seq...)
		indices = append(indices, len(allPairs))
	})

	return &SequenceSet{
		pairs:   allPairs,
		indices: indices,
		d:       d,
	}
}

// produces a random sequence of length d, where each pair is in [n]x[m]
// still ordered lexicographically
func RandomSequence(n, m, d int) Sequence {
	seq := make(Sequence, d)

	seq[0] = Pair{
		I: rand.Intn(n) + 1,
		J: rand.Intn(m) + 1,
	}

	for i := 1; i < d; i++ {
		for {
			pair := Pair{
				I: rand.Intn(n) + 1,
				J: rand.Intn(m) + 1,
			}

			//Check if it preserves the order
			if pair.I > seq[i-1].I ||
				(pair.I == seq[i-1].I && pair.J >= seq[i-1].J) {
				seq[i] = pair
				break
			}
		}
	}

	return seq
}

// counts how often the pair appears in the lexicographically ordered sequence,
// returns 0 if the pair is not in the sequence
func (seq Sequence) Count(p Pair) int {

	count := 0
	for i := 0; i < len(seq); i++ {
		if seq[i].Comp(p) == 0 {
			count++
		} else if seq[i].Comp(p) == 1 {
			return count
		}
	}
	return count
}

// Compares this Pair to another Pair
//
//	returns 0, if Pairs are equal, -1 if this is smaller and +1 if this is bigger
func (this Pair) Comp(other Pair) int {
	if this.I == other.I {
		if this.J == other.J {
			return 0
		} else if this.J < other.J {
			return -1
		}
	} else if this.I < other.I {
		return -1
	}
	return 1
}

// Returns Sequence of SequenceSet at index seqIdx
func (fss *SequenceSet) Get(seqIdx int) Sequence {
	start := fss.indices[seqIdx]
	end := fss.indices[seqIdx+1]
	return fss.pairs[start:end]
}

// Return Length of sequenceSet, if it is nil, return 0
func (fss *SequenceSet) Len() int {
	if fss == nil {
		return 0
	}
	return len(fss.indices) - 1
}

// Prints Sequence Set in nice format
func (fss *SequenceSet) Print() {
	for i := 0; i < fss.Len(); i++ {
		fmt.Printf("%v;", fss.Get(i))
	}
	fmt.Println()
}

// Merges to ordered sequences I, J to a new ordered sequence that contains all pairs of I and J.
func MergeSequences(I, J Sequence) Sequence {
	merged := make(Sequence, len(I)+len(J))

	//since I and J are ordered, we can merge them this way
	i, j, k := 0, 0, 0
	for i < len(I) && j < len(J) {
		if I[i].Comp(J[j]) <= 0 {
			merged[k] = I[i]
			i++
		} else {
			merged[k] = J[j]
			j++
		}
		k++
	}

	copy(merged[k:], I[i:])
	copy(merged[k+len(I)-i:], J[j:])

	return merged
}

// Returns Key of a Sequence
func (seq Sequence) Key() string {
	var buf strings.Builder
	for _, p := range seq {
		fmt.Fprintf(&buf, "%d,%d;", p.I, p.J)
	}
	return buf.String()
}

// Return the Pair to a Key, if the key has format "I,J;" otherwise return err
func KeyToPair(key string) (Pair, error) {

	key = strings.TrimSuffix(key, ";")
	parts := strings.Split(key, ",")

	if len(parts) != 2 {
		return Pair{}, fmt.Errorf("invalid key format: expected 'I,J;' but got '%s'", key)
	}

	I, _ := strconv.Atoi(parts[0])
	J, _ := strconv.Atoi(parts[1])

	return Pair{I, J}, nil
}

// Return Sequence to Key key.
func KeyToSeq(key string) Sequence {
	keys := strings.Split(key, ";")
	seq := make(Sequence, len(keys)-1)
	for i := 0; i < len(keys)-1; i++ {
		seq[i], _ = KeyToPair(keys[i])
	}
	return seq
}

// Iterates over all ordered Sequences with length d, where each pair is in [n]x[m],
// and calls the callback function for each sequence.
func IterateSequences(n, m, d int, callback func(Sequence)) {
	seq := make(Sequence, d)

	// Initialize the first sequence to the smallest lexicographical sequence
	for i := range seq {
		seq[i] = Pair{1, 1}
	}

	for {
		callback(seq)

		//nex sequence, increment the last pair, if it is at the end, reset it and increment the previous pair, and so on
		pos := d - 1
		for pos >= 0 {
			seq[pos].J++
			if seq[pos].J <= m {
				break
			}

			seq[pos].J = 1
			seq[pos].I++
			if seq[pos].I <= n {
				break
			}
			if pos == 0 {
				return
			}

			seq[pos] = Pair{1, 1}
			pos--
		}

		// All pairs after the incremented position should be set to the same value as the incremented pair to maintain lexicographical order
		for i := pos + 1; i < d; i++ {
			seq[i] = seq[pos]
		}
	}
}

// Returns Binomial coefficient C(n, k) = n! / (k! * (n-k)!)
func Binomial(n, k int64) int64 {
	if k > n {
		return 0
	}
	if k == 0 || k == n {
		return 1
	}

	result := int64(1)
	for i := int64(0); i < k; i++ {
		result = result * (n - i) / (i + 1)
	}
	return result
}

// Add two disjoint Maps
func AddMaps(this, other map[string]*big.Int) map[string]*big.Int {
	newMap := make(map[string]*big.Int)
	for key, value := range this {
		newMap[key] = new(big.Int).Set(value)
	}
	for key, value := range other {
		newMap[key] = new(big.Int).Set(value)
	}
	return newMap
}

// Compute the intersection of a SequenceSet and a map of sequences,
//
//	returning a new SequenceSet containing only the sequences present in both.
func (fss *SequenceSet) Intersec(m map[string]*big.Int) *SequenceSet {

	if fss == nil || fss.Len() == 0 || len(m) == 0 {
		return &SequenceSet{
			pairs:   []Pair{},
			indices: []int{0},
			d:       fss.d,
		}
	}

	resultPairs := make([]Pair, 0)
	resultIndices := make([]int, 0)
	resultIndices = append(resultIndices, 0)

	// Iterate through SequenceSet
	for i := 0; i < fss.Len(); i++ {
		seq := fss.Get(i)
		key := seq.Key()

		if _, exists := m[key]; exists {
			resultPairs = append(resultPairs, seq...)
			resultIndices = append(resultIndices, len(resultPairs))
		}
	}

	return &SequenceSet{
		pairs:   resultPairs,
		indices: resultIndices,
		d:       fss.d,
	}
}
