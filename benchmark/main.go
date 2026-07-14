package main

import (
	"fmt"
	"higher/enjoyingTheHigh/utils"
	"math"
	"math/big"
	"os"

	"github.com/JasZal/gofe/data"
	"github.com/JasZal/gofe/sample"
)

// This benchmarks the higher scheme.
func main() {

	debug := true
	appendB := true
	rounds := 4 //number of rounds to average over

	// choose the parameters for the scheme
	modulusLength := 1024
	bx := 128
	by := 128
	bn := 10
	boundX := big.NewInt(int64(bx))
	boundY := big.NewInt(int64(by))

	configurations := [][]int{[]int{20, 1}} //, []int{40, 1}}
	deg := []int{2, 3, 4}                   // 5, 6}
	functhiding := []bool{true, false}

	fileFHFull := "results/HigherFHFull.txt"
	fileNonFHFull := "results/HigherNonFHFull.txt"
	var fileRes string

	sizes := [][]int{}
	for k := 0; k < len(deg); k++ {
		for i := 0; i < len(configurations); i++ {
			sizes = append(sizes, []int{deg[k], configurations[i][0], configurations[i][1]})
		}
	}
	if debug {
		fmt.Printf("sizes: %v\n", sizes)
	}

	if !appendB {
		for _, file := range []string{fileFHFull, fileNonFHFull} {
			utils.Write(file, fmt.Sprintln("#degree, #numClient, #vecLen,  Setup, Encryption, KeyGeneration, Decryption, in Nanoseconds"), appendB)
		}
	} else {
		for _, file := range []string{fileFHFull, fileNonFHFull} {
			if _, err := os.Stat(file); os.IsNotExist(err) {
				utils.Write(file, fmt.Sprintln("#degree, #numClient, #vecLen,  Setup, Encryption, KeyGeneration, Decryption, in Nanoseconds"), appendB)
			}
		}
	}

	for i := 0; i < len(sizes); i++ {
		d := sizes[i][0]
		n := sizes[i][1]
		m := sizes[i][2]

		br := 2*n*m*int(math.Pow(float64(bx), float64(d)))*by + 2*bn
		boundR := big.NewInt(int64(br))
		for _, functionhiding := range functhiding {

			if functionhiding {
				fileRes = fileFHFull
			} else {
				fileRes = fileNonFHFull
			}
			if debug {
				fmt.Println("==================================================================================")
				fmt.Println("======================== Higher Degree ========")
				fmt.Printf("=== numClients: %v", n)
				fmt.Printf("=== vecLen: %v", m)
				fmt.Printf("=== degree: %v", d)
				fmt.Printf("=== function hiding: %v", functionhiding)
				fmt.Println("============")
			}

			for j := 0; j < int(rounds); j++ {
				sampler := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundX), big.NewInt(1)), boundX)
				x, _ := data.NewRandomMatrix(n, m, sampler)

				// sample coefficients and put them in a map
				samplerY := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundY), big.NewInt(1)), boundY)
				coeffPriv, coeffPub := make(map[string]*big.Int), make(map[string]*big.Int)
				yCon, _ := sampler.Sample()

				for l := 1; l <= d; l++ {
					//fill all sequences
					setL := utils.NewSequenceSet(n, m, d)
					for k := 0; k < setL.Len(); k++ {
						if functionhiding {
							coeffPriv[setL.Get(k).Key()], _ = samplerY.Sample()
						} else {
							coeffPub[setL.Get(k).Key()], _ = samplerY.Sample()
						}

					}
				}

				timeSetup, timeEnc, timeDK, _, timeDecWoSearch := runHigherPartially(modulusLength, m, n, d, boundR, yCon, coeffPub, coeffPriv, x, debug, true)
				// #degree, #numClient, #vecLen,, Setup, Encryption, DeriveKey, Decryption TimeWOSearch, Dec With Search in Nanoseconds"
				utils.Write(fileRes, fmt.Sprintln(d, ",", n, ",", m, ",", timeSetup.Nanoseconds(), ",", timeEnc.Nanoseconds(), ",", timeDK.Nanoseconds(), ",", timeDecWoSearch.Nanoseconds()), true)

				if debug {
					fmt.Println("==================================================================================")
				}
			}

			if debug {
				fmt.Println("==================================================================================")
			}

		}
	}

}
