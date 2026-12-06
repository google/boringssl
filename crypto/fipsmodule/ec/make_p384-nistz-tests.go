// Copyright 2026 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build ignore

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
)

var (
	p384                  elliptic.Curve
	zero, one, p, R, Rinv *big.Int
	deterministicRand     io.Reader
)

type coordinates int

const (
	affine coordinates = iota
	jacobian
)

func init() {
	p384 = elliptic.P384()

	zero = new(big.Int)
	one = new(big.Int).SetInt64(1)

	p = p384.Params().P

	R = new(big.Int)
	R.SetBit(R, 384, 1)
	R.Mod(R, p)

	Rinv = new(big.Int).ModInverse(R, p)

	deterministicRand = newDeterministicRand()
}

func modMul(z, x, y *big.Int) *big.Int {
	z.Mul(x, y)
	return z.Mod(z, p)
}

func toMontgomery(z, x *big.Int) *big.Int {
	return modMul(z, x, R)
}

func fromMontgomery(z, x *big.Int) *big.Int {
	return modMul(z, x, Rinv)
}

func isAffineInfinity(x, y *big.Int) bool {
	// Infinity, in affine coordinates, is represented as (0, 0) by
	// both Go, p384-x86_64-asm.pl and p384-armv8-asm.pl.
	return x.Sign() == 0 && y.Sign() == 0
}

func randNonZeroInt(max *big.Int) *big.Int {
	for {
		r, err := rand.Int(deterministicRand, max)
		if err != nil {
			panic(err)
		}
		if r.Sign() != 0 {
			return r
		}
	}
}

func randPoint() (x, y *big.Int) {
	k := randNonZeroInt(p384.Params().N)
	return p384.ScalarBaseMult(k.Bytes())
}

func toJacobian(xIn, yIn *big.Int) (x, y, z *big.Int) {
	if isAffineInfinity(xIn, yIn) {
		// The Jacobian representation of infinity has Z = 0. Depending
		// on the implementation, X and Y may be further constrained.
		// Generalizing the curve equation to Jacobian coordinates for
		// non-zero Z gives:
		//
		//   y² = x³ - 3x + b, where x = X/Z² and y = Y/Z³
		//   Y² = X³ + aXZ⁴ + bZ⁶
		//
		// Taking that formula at Z = 0 gives Y² = X³. This constraint
		// allows removing a special case in the point-on-curve check.
		//
		// BoringSSL, however, historically generated infinities with
		// arbitrary X and Y and include the special case. We also have
		// not verified that add and double preserve this
		// property. Thus, generate test vectors with unrelated X and Y,
		// to test that p384-x86_64-asm.pl and p384-armv8-asm.pl correctly
		// handle unconstrained representations of infinity.
		x = randNonZeroInt(p)
		y = randNonZeroInt(p)
		z = zero
		return
	}

	z = randNonZeroInt(p)

	// X = xZ²
	y = modMul(new(big.Int), z, z)
	x = modMul(new(big.Int), xIn, y)

	// Y = yZ³
	modMul(y, y, z)
	modMul(y, y, yIn)
	return
}

func printMontgomery(name string, a *big.Int) {
	a = toMontgomery(new(big.Int), a)
	fmt.Printf("%s = %096x\n", name, a)
}

func printFieldElement(name string, a *big.Int) {
	fmt.Printf("%s = %096x\n", name, a)
}

func printTestCase(ax, ay *big.Int, aCoord coordinates, bx, by *big.Int, bCoord coordinates, final bool) {
	rx, ry := p384.Add(ax, ay, bx, by)

	var az *big.Int
	if aCoord == jacobian {
		ax, ay, az = toJacobian(ax, ay)
	} else if isAffineInfinity(ax, ay) {
		az = zero
	} else {
		az = one
	}

	var bz *big.Int
	if bCoord == jacobian {
		bx, by, bz = toJacobian(bx, by)
	} else if isAffineInfinity(bx, by) {
		bz = zero
	} else {
		bz = one
	}

	fmt.Printf("Test = PointAdd\n")
	printMontgomery("A.X", ax)
	printMontgomery("A.Y", ay)
	printMontgomery("A.Z", az)
	printMontgomery("B.X", bx)
	printMontgomery("B.Y", by)
	printMontgomery("B.Z", bz)
	printMontgomery("Result.X", rx)
	printMontgomery("Result.Y", ry)
	if !final {
		fmt.Printf("\n")
	}
}

func printMulMont(a, b *big.Int) {
	result := new(big.Int).Mul(a, b)
	result.Mul(result, Rinv)
	result.Mod(result, p)
	fmt.Printf("Test = MulMont\n")
	printFieldElement("A", a)
	printFieldElement("B", b)
	printFieldElement("Result", result)
}

type mulMontCase struct {
	comment string
	a, b    *big.Int
}

func fromWords(words ...uint64) *big.Int {
	var ret big.Int
	for i := len(words) - 1; i >= 0; i-- {
		ret.Lsh(&ret, 64)
		ret.Or(&ret, new(big.Int).SetUint64(words[i]))
	}
	return &ret
}

// printMulMontTests prints the multiplication and squaring tests modulo P.
func printMulMontTests(extra []mulMontCase) {
	fmt.Printf("# Montgomery multiplication tests.\n#\n")
	fmt.Printf("# The following tests satisfy A * B * 2^-384 = Result (mod P).\n\n")
	values := []*big.Int{zero, R, new(big.Int).Sub(p, one)}
	for range 9 {
		values = append(values, randNonZeroInt(p))
	}
	for i, a := range values {
		printMulMont(a, values[(i+5)%len(values)])
		fmt.Printf("\n")
	}

	fmt.Printf("# Test cases where A == B to test squaring.\n\n")
	for _, a := range values {
		printMulMont(a, a)
		fmt.Printf("\n")
	}

	const kMax = ^uint64(0)
	maxAll := fromWords(kMax, kMax, kMax, kMax, kMax, kMax-1)
	maxAlt := fromWords(0, kMax, 0, kMax, 0, kMax-1)
	minusOne := new(big.Int).Sub(p, R)
	pMinusOne := new(big.Int).Sub(p, one)

	edgeCases := []mulMontCase{
		{
			comment: "# Simultaneous carries from doubling cross terms and adding diagonal terms.",
			a:       maxAll,
			b:       maxAll,
		},
		{
			comment: "# Alternating maximal limbs exercising carries in squaring.",
			a:       maxAlt,
			b:       maxAlt,
		},
		{
			comment: "# Montgomery -1 times raw 1 lands at P - 1 before conditional subtraction.",
			a:       minusOne,
			b:       one,
		},
		{
			comment: "# Montgomery -1 times P - 1 lands at P + 1 before conditional subtraction.",
			a:       minusOne,
			b:       pMinusOne,
		},
		{
			comment: "# Squaring Montgomery -1 lands at 2^384 before conditional subtraction,\n# wrapping all six low words to zero.",
			a:       minusOne,
			b:       minusOne,
		},
	}
	edgeCases = append(edgeCases, extra...)

	for _, tc := range edgeCases {
		if tc.comment != "" {
			fmt.Printf("%s\n", tc.comment)
		}
		printMulMont(tc.a, tc.b)
		fmt.Printf("\n")
	}
}

func main() {
	fmt.Printf("# Negation tests.\n#\n")
	fmt.Printf("# The following tests satisfy A = -B (mod P).\n\n")
	for k := 0; k < 384; k++ {
		a := new(big.Int).Sub(new(big.Int).Lsh(one, uint(k)), one)
		fmt.Printf("Test = Negate\n")
		printFieldElement("A", a)
		printFieldElement("B", new(big.Int).Mod(new(big.Int).Neg(a), p))
		fmt.Printf("\n")
	}

	fieldEdgeCases := []mulMontCase{
		{
			comment: "# (2^16)^2 makes L zero and H nonzero in field_redc_slice, so L-H-c borrows\n# from the next word.",
			a:       fromWords(0x10000),
			b:       fromWords(0x10000),
		},
		{
			comment: "# Multiplying by raw 1 makes m+H equal 2^64 in two consecutive slices, with\n# the second also consuming the first slice's deferred borrow.",
			a:       fromWords(0xfffffffe00000001, 0xfffffffe00000002),
			b:       one,
		},
		{
			comment: "# Squaring combines the carry into the third high word with a deferred\n# borrow, and the final borrow sign-extends through the high words.",
			a:       fromWords(0xfffe, 0xaaaad555),
			b:       fromWords(0xfffe, 0xaaaad555),
		},
		{
			comment: "# The second slice's third high word absorbs a product carry and both kinds\n# of borrow.",
			a:       fromWords(1, 0x1fffffffd, 1),
			b:       fromWords(1, 1),
		},
		{
			comment: "# The final borrow of this square propagates into the untouched high words\n# and stops at the word for 2^640.",
			a:       fromWords(1, 0, 0, 0, 0, 1),
			b:       fromWords(1, 0, 0, 0, 0, 1),
		},
	}
	printMulMontTests(fieldEdgeCases)

	fmt.Printf("# Point adding tests.\n#\n")
	fmt.Printf("# The following tests satisfy Result = A + B. Result is in affine coordinates,\n")
	fmt.Printf("# with infinity represented as (0, 0). A and B are in Jacobian coordinates. All\n")
	fmt.Printf("# field elements are fully reduced and in the Montgomery domain.\n\n")

	fmt.Printf("# ∞ + ∞ = ∞.\n")
	printTestCase(zero, zero, affine, zero, zero, affine, false)

	fmt.Printf("# ∞ + ∞ = ∞, with an alternate representation of ∞.\n")
	printTestCase(zero, zero, jacobian, zero, zero, jacobian, false)

	gx, gy := p384.Params().Gx, p384.Params().Gy
	fmt.Printf("# g + ∞ = g.\n")
	printTestCase(gx, gy, affine, zero, zero, affine, false)

	fmt.Printf("# g + ∞ = g, with an alternate representation of ∞.\n")
	printTestCase(gx, gy, affine, zero, zero, jacobian, false)

	fmt.Printf("# g + -g = ∞.\n")
	minusGy := new(big.Int).Sub(p, gy)
	printTestCase(gx, gy, affine, gx, minusGy, affine, false)

	fmt.Printf("# Test some random Jacobian sums.\n")
	for range 4 {
		ax, ay := randPoint()
		bx, by := randPoint()
		printTestCase(ax, ay, jacobian, bx, by, jacobian, false)
	}

	fmt.Printf("# Test some random Jacobian doublings.\n")
	for range 4 {
		ax, ay := randPoint()
		printTestCase(ax, ay, jacobian, ax, ay, jacobian, false)
	}

	fmt.Printf("# Test some random affine sums.\n")
	for range 4 {
		ax, ay := randPoint()
		bx, by := randPoint()
		printTestCase(ax, ay, affine, bx, by, affine, false)
	}

	fmt.Printf("# Test some random affine doublings.\n")
	for i := range 4 {
		ax, ay := randPoint()
		printTestCase(ax, ay, affine, ax, ay, affine, i == 3)
	}
}

type deterministicRandom struct {
	stream cipher.Stream
}

func newDeterministicRand() io.Reader {
	block, err := aes.NewCipher(make([]byte, 128/8))
	if err != nil {
		panic(err)
	}
	stream := cipher.NewCTR(block, make([]byte, block.BlockSize()))
	return &deterministicRandom{stream}
}

func (r *deterministicRandom) Read(b []byte) (n int, err error) {
	for i := range b {
		b[i] = 0
	}
	r.stream.XORKeyStream(b, b)
	return len(b), nil
}
