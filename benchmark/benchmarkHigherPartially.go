package main

import (
	"fmt"
	"higher/enjoyingTheHigh/schemes"
	"math/big"
	"sync"
	"time"

	"github.com/JasZal/gofe/data"
)

func runHigherPartially(modulusLength, vecLen, numClient, deg int, boundR, noise *big.Int, coeffPub, coeffPriv map[string]*big.Int, x data.Matrix, debug, fhbool bool) (time.Duration, time.Duration, time.Duration, time.Duration, time.Duration) {
	// if debug {
	// 	fmt.Println("=== FH Partially deg: ", deg)
	// }

	// build the scheme
	fe, _ := schemes.NewHigherPartially(vecLen, numClient, modulusLength, deg, boundR, fhbool)

	// generate master secret key, encryption keys and public key
	start := time.Now()
	masterSecKey, enckeys, _ := fe.GenerateMasterKeys()
	timeSetup := time.Since(start)
	if debug {
		fmt.Println("time Setup: ", timeSetup)
	}

	//Perform Encryption
	cipher := make([]*schemes.HigherPartiallyCT, numClient)
	var wg sync.WaitGroup
	// var timeEnc time.Duration
	startT := time.Now()

	for i := 0; i < numClient; i++ {
		i := i
		wg.Add(1)

		go func(i int) {
			defer wg.Done()

			// if i == 0 {
			// 	start = time.Now()
			cipher[i], _ = fe.Encrypt(enckeys[i], x[i])
			// 	timeEnc = time.Since(start)
			// 	if debug {
			// 		fmt.Println("Time for one encryption:", timeEnc)
			// 	}
			// } else {
			// 	// For other encryptions
			// 	cipher[i], _ = fe.Encrypt(enckeys[i], x[i])

			// }
		}(i)

	}
	wg.Wait()
	timeEncTotal := time.Since(startT)
	if debug {
		fmt.Println("Time encryption total:", timeEncTotal)
	}

	if debug {
		fmt.Println("starting Function Key generation")
	}
	// derive a functional key for vector c
	start = time.Now()
	key, _ := fe.KeyGen(masterSecKey, coeffPub, coeffPriv, noise)
	timeDK := time.Since(start)

	if debug {
		fmt.Println("time Function Key generation: ", timeDK)
	}

	// decryptor decrypts the quadratic function without knowing
	//vectors x and c
	start = time.Now()
	fe.DecryptWOSearch(cipher, key)
	timeDecWOSearch := time.Since(start)
	if debug {
		fmt.Println("time Decryption WO Search: ", timeDecWOSearch)
	}

	// start = time.Now()
	// res, err := fe.Decrypt(cipher, key)
	// if err != nil {
	// 	fmt.Println(err)
	// }
	// timeDec := time.Since(start)
	// fmt.Printf("res: %v\n", res)

	// if debug {
	// 	fmt.Println("time Decryption WITH Search: ", timeDec)
	// }

	return timeSetup, timeEncTotal, timeDK, 0, timeDecWOSearch
}
