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

	"github.com/JasZal/gofe/sample"
	"github.com/stretchr/testify/assert"
)

func TestSingleFHHALS(t *testing.T) {
	noisy := false
	boundX := int64(128)
	boundY := int64(128)
	boundN := int64(10)
	boundR := big.NewInt(2*boundX*boundY + 2*boundN)
	modulusLength := 1024

	samplerX := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(big.NewInt(boundX)), big.NewInt(1)), big.NewInt(boundX))
	samplerY := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(big.NewInt(boundY)), big.NewInt(1)), big.NewInt(boundY))
	samplerN := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(big.NewInt(boundN)), big.NewInt(1)), big.NewInt(boundN))

	// fmt.Println("===================== Testing single-input, vecLen = 1 DDHALS =====================")
	// fmt.Printf("==== boundX: %v\n", boundX)
	// fmt.Printf("==== boundY: %v\n", boundY)
	// fmt.Println("==========================================================")

	fe, err := schemes.NewSIFHALSPrecomp(modulusLength, boundR)

	if err != nil {
		t.Fatalf("Error during setup of scheme: %v", err)
	}

	msk, enckey, err := fe.GenerateMasterKeys()
	if err != nil {
		t.Fatalf("Error during key generation during setup: %v", err)
	}

	//sample random plaintexts
	x, err := samplerX.Sample()
	//x = data.NewConstantMatrix(numClients, vecLen, big.NewInt(1))

	if err != nil {
		t.Fatalf("Error during random generation: %v", err)
	}

	//sample random coefficients
	y, err := samplerY.Sample()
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

	xyCheck := new(big.Int).Mul(x, y)
	xyCheck.Add(xyCheck, nu)

	// simulate the instantiation of encryptor
	encryptor := schemes.NewSIFHALSFromParams(fe.Params)

	ct, err := encryptor.Encrypt(enckey, x)
	if err != nil {
		t.Fatalf("Error during encryption: %v", err)
	}

	//generate decryption key
	dk, err := fe.KeyGen(msk, y, nu)

	if err != nil {
		t.Fatalf("Error during key derivation: %v", err)
	}

	//decrypt
	decryptor := schemes.NewSIFHALSFromParams(fe.Params)
	xy, err := decryptor.Decrypt(ct, dk)

	if err != nil {
		t.Fatalf("Error during decryption: %v", err)
	}

	// fmt.Printf("x: %v\n", x)
	// fmt.Printf("y: %v\n", y)
	// fmt.Printf("xyCheck: %v\n", xyCheck)
	// fmt.Printf("xy Computed: %v\n", xy)

	assert.Equal(t, xy.Cmp(xyCheck), 0, "obtained incorrect inner product")
}
