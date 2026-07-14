/*
 * Copyright (c) 2018 XLAB d.o.o
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package schemes_test

import (
	"fmt"
	"higher/enjoyingTheHigh/schemes"
	"higher/enjoyingTheHigh/utils"
	"math/big"
	"math/rand"
	"testing"
	"time"

	"github.com/JasZal/gofe/data"
	"github.com/JasZal/gofe/sample"
	"github.com/stretchr/testify/assert"
)

func TestHigherPartially(t *testing.T) {

	// func testingHigherPartially() {

	// choose the parameters for the scheme
	modulusLength := 1024
	boundX := big.NewInt(3)
	boundY := big.NewInt(3)
	boundN := big.NewInt(5)
	d := 3 //degree
	m := 2
	n := 5
	fhbool := true //if false this is not function hiding, if true, this test is partially fh
	fhpartially := true
	boundT := new(big.Int).Add(new(big.Int).Mul(new(big.Int).Mul(new(big.Int).Exp(boundX, big.NewInt(int64(d)), nil), boundY), big.NewInt(int64(n*m))), boundN)

	fmt.Println("===================== Testing HigherPartially =====================")
	fmt.Printf("==== numClients: %v\n", n)
	fmt.Printf("==== vecLen: %v \n", m)
	fmt.Printf("==== degree: %v\n", d)
	fmt.Printf("==== boundT: %v\n", boundT)
	fmt.Println("==========================================================")

	// build the scheme
	start := time.Now()
	utils.UNUSED(start)
	fe, err := schemes.NewHigherPartially(m, n, modulusLength, d, boundT, fhbool)

	if err != nil {
		fmt.Printf("err: %v\n", err)
	}
	fmt.Println("time Setup: ", time.Since(start))

	// generate master secret key, encryption keys and public key
	start = time.Now()
	msk, ekeys, err := fe.GenerateMasterKeys()
	fmt.Println("time Generate Keys: ", time.Since(start))
	if err != nil {
		//t.Fatalf("Error during keys generation: %v\n", err)
		return
	}

	// sample vectors that will be encrypted
	sampler := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundX), big.NewInt(1)), boundX)
	x, _ := data.NewRandomMatrix(n, m, sampler)

	// fmt.Printf("x: %v\n", x)

	// encrypt vectors
	start = time.Now()
	cipher := make([]*schemes.HigherPartiallyCT, n)
	for i := 0; i < n; i++ {
		cipher[i], err = fe.Encrypt(ekeys[i], x[i])
		if err != nil {
			//t.Fatalf("Error during encryption: %v", err)
		}
	}
	fmt.Println("time Encryption total: ", time.Since(start))

	// sample functions

	coeffPub, coeffPriv := make(map[string]*big.Int), make(map[string]*big.Int)
	samplerY := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundY), big.NewInt(1)), boundY)

	for i := 1; i <= d; i++ {
		//sample random sequenzes
		numSeqs := utils.Binomial(int64(n*m+i-1), int64(i))
		numb, _ := sample.NewUniformRange(big.NewInt(0), big.NewInt(numSeqs)).Sample()

		for k := 0; k < int(numb.Int64()); k++ {
			I := utils.RandomSequence(n, m, i)
			bit := 0
			if fhpartially == true {
				bit = rand.Intn(2)
			}

			if fhbool == true && bit == 0 {
				//make sure maps are disjoint
				if coeffPub[I.Key()] == nil {
					coeffPriv[I.Key()], _ = samplerY.Sample()
				}
			} else {
				//make sure maps are disjoint
				if coeffPriv[I.Key()] == nil {
					coeffPub[I.Key()], _ = samplerY.Sample()
				}
			}

		}

	}

	// coeffPriv = make(map[string]*big.Int)
	// coeffPriv["1,1;1,1;"] = big.NewInt(-3)
	// coeffPriv["1,2;"] = big.NewInt(1)

	// coeffPub = make(map[string]*big.Int)
	// coeffPub["1,1;1,2;"] = big.NewInt(3)
	// coeffPub["1,1;"] = big.NewInt(4)

	// fmt.Printf("coeffPub: %v\n", coeffPub)
	// fmt.Printf("coeffPriv: %v\n", coeffPriv)

	//sampler = sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundN), big.NewInt(1)), boundN)
	//noise, _ := sampler.Sample()
	noise := big.NewInt(0)

	//fmt.Printf("noise: %v\n", noise)
	// derive a functional key for matrix y
	start = time.Now()
	key, err := fe.KeyGen(msk, coeffPub, coeffPriv, noise)

	if err != nil {
		// fmt.Printf("Error during derive key: %v", err)
	}
	fmt.Println("time Derive Keys: ", time.Since(start))

	// decryptor decrypts the function without knowing
	// vectors x and c
	// check the correctness of the result

	coeff := utils.AddMaps(coeffPub, coeffPriv)
	//todo comupte check sum
	sumCheck := new(big.Int).Set(noise)
	// compute check term
	for key, val := range coeff {
		seq := utils.KeyToSeq(key)
		prod := new(big.Int).Set(val)
		for i := 0; i < len(seq); i++ {
			pair := seq[i]
			prod.Mul(prod, x[pair.I-1][pair.J-1])
		}
		sumCheck.Add(sumCheck, prod)
	}

	start = time.Now()
	sum, err := fe.Decrypt(cipher, key)
	if err != nil {
		fmt.Printf("Error during decryption: %v\n", err)
		//t.Error()
		return
	}

	fmt.Println("time Decryption total:", time.Since(start))
	fmt.Printf("sumCheck: %v, ", sumCheck)
	fmt.Printf("sum: %v\n", sum)

	assert.Equal(t, sum.Cmp(sumCheck), 0, "obtained incorrect sum")

}
