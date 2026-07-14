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
	"higher/enjoyingTheHigh/schemes"
	"math/big"
	"testing"

	"github.com/JasZal/gofe/data"
	"github.com/JasZal/gofe/sample"
	"github.com/stretchr/testify/assert"
)

func TestDDHALS(t *testing.T) {
	vecLen := 1
	numClients := 1
	noisy := false
	boundX := 10
	boundY := 55
	boundN := 45
	boundR := big.NewInt(int64(vecLen*numClients*boundX*boundY*2 + 2*boundN))
	modulusLength := 1024

	samplerX := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(big.NewInt(int64(boundX))), big.NewInt(1)), big.NewInt(int64(boundX)))
	samplerY := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(big.NewInt(int64(boundY))), big.NewInt(1)), big.NewInt(int64(boundY)))
	samplerN := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(big.NewInt(int64(boundN))), big.NewInt(1)), big.NewInt(int64(boundN)))

	// fmt.Println("===================== Testing DDHALS =====================")
	// fmt.Printf("==== numClients: %v\n", numClients)
	// fmt.Printf("==== vecLen: %v \n", vecLen)
	// fmt.Printf("==== boundX: %v\n", boundX)
	// fmt.Printf("==== boundY: %v\n", boundY)
	// fmt.Println("==========================================================")

	fe, err := schemes.NewFHALSPrecomp(vecLen, numClients, modulusLength, boundR)

	if err != nil {
		t.Fatalf("Error during setup of scheme: %v", err)
	}

	msk, enckeys, err := fe.GenerateMasterKeys()
	if err != nil {
		t.Fatalf("Error during key generation during setup: %v", err)
	}

	//sample random plaintexts
	x, err := data.NewRandomMatrix(numClients, vecLen, samplerX)
	//x = data.NewConstantMatrix(numClients, vecLen, big.NewInt(1))

	if err != nil {
		t.Fatalf("Error during random generation: %v", err)
	}

	//sample random coefficients
	y, err := data.NewRandomMatrix(numClients, vecLen, samplerY)
	//y = data.NewConstantMatrix(numClients, vecLen, big.NewInt(0))
	if err != nil {
		t.Fatalf("Error during random generation: %v", err)
	}

	var nu *big.Int
	if noisy {
		//ToDo sample noise!
		nu, err = samplerN.Sample()
		if err != nil {
			t.Fatalf("Error during random generation: %v", err)
		}
		//// fmt.Println("nu: ", nu)
	} else {
		nu = big.NewInt(0)
	}

	xyCheck, err := x.Dot(y)
	if err != nil {
		t.Fatalf("Error during inner product calculation")
	}
	xyCheck.Add(xyCheck, nu)

	// simulate the instantiation of encryptor
	encryptor := schemes.NewFHALSFromParams(fe.Params)
	cts := make([]*schemes.FHALSCT, numClients)
	for i := 0; i < numClients; i++ {
		cts[i], err = encryptor.Encrypt(enckeys[i], x[i])
		if err != nil {
			t.Fatalf("Error during encryption: %v", err)
		}

	}

	//generate decryption key
	dk, err := fe.KeyGen(msk, y, nu)

	if err != nil {
		t.Fatalf("Error during key derivation: %v", err)
	}

	//decrypt
	decryptor := schemes.NewFHALSFromParams(fe.Params)
	xy, err := decryptor.Decrypt(cts, dk)

	if err != nil {
		t.Fatalf("Error during decryption: %v", err)
	}

	// fmt.Printf("x: %v\n", x)
	// fmt.Printf("y: %v\n", y)
	// fmt.Printf("xyCheck: %v\n", xyCheck)
	// fmt.Printf("xy Computed: %v\n", xy)

	assert.Equal(t, xy.Cmp(xyCheck), 0, "obtained incorrect inner product")
}
