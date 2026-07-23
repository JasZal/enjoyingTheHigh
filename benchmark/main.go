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
	//either generate fulll coefficients or partially
	debug := true
	appendB := false
	rounds := 1                      //number of rounds to average over
	deg := []int{2, 3}               //, 4, 5, 6}
	configs := [][]int{[]int{20, 1}} //, []int{40, 1}}

	//generate full coefficients for function hiding and non-function hiding

	fileFH := "results/HigherFHFull.txt"
	fileNonFH := "results/HigherNonFHFull.txt"
	functhiding := []bool{true, false}
	mainFullCoefficients(debug, appendB, functhiding, rounds, deg, configs, []int{100}, fileFH, fileNonFH)

	//generate sparse polynomials
	fileNonFH = "results/HigherNonFHSparse.txt"
	coeffNonZero := []int{20, 80} //percentage
	mainFullCoefficients(debug, appendB, []bool{false}, rounds, deg, configs, coeffNonZero, "", fileNonFH)
}

func mainFullCoefficients(debug, appendB bool, functhiding []bool, rounds int, deg []int, sizesD [][]int, coeffNonZero []int, fileFH, fileNonFH string) {

	// choose the parameters for the scheme
	modulusLength := 1024
	bx := 128
	by := 128
	bn := 10
	boundX := big.NewInt(int64(bx))
	boundY := big.NewInt(int64(by))

	var fileRes string

	sizes := [][]int{}

	for k := 0; k < len(deg); k++ {
		for i := 0; i < len(sizesD); i++ {
			for j := 0; j < len(coeffNonZero); j++ {
				sizes = append(sizes, []int{deg[k], sizesD[i][0], sizesD[i][1], coeffNonZero[j]})
			}
		}
	}
	if debug {
		fmt.Printf("sizes: %v\n", sizes)
	}

	if !appendB {
		for _, file := range []string{fileFH, fileNonFH} {
			if file != "" {
				utils.Write(file, fmt.Sprintln("#degree, #numClient, #vecLen, #coeffNZ,  Setup, Encryption, KeyGeneration, Decryption,  in Nanoseconds"), appendB)
			}

		}
	} else {

		for _, file := range []string{fileFH, fileNonFH} {
			if file != "" {
				if _, err := os.Stat(file); os.IsNotExist(err) {
					utils.Write(file, fmt.Sprintln("#degree, #numClient, #vecLen, #coeffNZ,  Setup, Encryption, KeyGeneration, Decryption, in Nanoseconds"), appendB)
				}
			}
		}
	}

	for i := 0; i < len(sizes); i++ {
		d := sizes[i][0]
		n := sizes[i][1]
		m := sizes[i][2]

		coeffNZ := int(math.Ceil(float64(utils.Binomial(int64(n*m+d-1), int64(d)))) * float64(float64(sizes[i][3])/100.0))
		br := 2*n*m*int(math.Pow(float64(bx), float64(d)))*by + 2*bn
		boundR := big.NewInt(int64(br))
		for _, functionhiding := range functhiding {

			if functionhiding {
				fileRes = fileFH
			} else {
				fileRes = fileNonFH
			}
			if debug {
				fmt.Println("==================================================================================")
				fmt.Println("======================== Higher Degree ========")
				fmt.Printf("=== numClients: %v", n)
				fmt.Printf("=== vecLen: %v", m)
				fmt.Printf("=== degree: %v", d)
				fmt.Printf("=== function hiding: %v", functionhiding)
				fmt.Printf("=== coeff!=0: %v -- %v perc.", coeffNZ, sizes[i][3])
				fmt.Println("============")
			}

			for j := 0; j < int(rounds); j++ {
				sampler := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundX), big.NewInt(1)), boundX)
				x, _ := data.NewRandomMatrix(n, m, sampler)

				// sample coefficients and put them in a map
				samplerY := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundY), big.NewInt(1)), boundY)
				coeffPriv, coeffPub := make(map[string]*big.Int), make(map[string]*big.Int)
				yCon, _ := samplerY.Sample()
				if sizes[i][3] == 100 {
					//fill all sequences
					for l := 1; l <= d; l++ {

						setL := utils.NewSequenceSet(n, m, d)
						for k := 0; k < setL.Len(); k++ {
							if functionhiding {
								coeffPriv[setL.Get(k).Key()], _ = samplerY.Sample()
							} else {
								coeffPub[setL.Get(k).Key()], _ = samplerY.Sample()
							}

						}
					}
				} else {
					//generate only coefficienct of deg d, exactly coeffNZ
					for k := 0; k < coeffNZ; k++ {
						var I utils.Sequence

						for {
							I = utils.RandomSequence(n, m, d)

							if _, exists := coeffPub[I.Key()]; !exists {
								break
							}
						}
						coeffPub[I.Key()], _ = samplerY.Sample()

					}

				}

				timeSetup, timeEnc, timeDK, _, timeDecWoSearch := runHigherPartially(modulusLength, m, n, d, boundR, yCon, coeffPub, coeffPriv, x, debug, true)
				// #degree, #numClient, #vecLen, #coeffNZ,  Setup, Encryption, DeriveKey, Decryption TimeWOSearch, Dec With Search in Nanoseconds"
				utils.Write(fileRes, fmt.Sprintln(d, ",", n, ",", m, ",", sizes[i][3], ",", timeSetup.Nanoseconds(), ",", timeEnc.Nanoseconds(), ",", timeDK.Nanoseconds(), ",", timeDecWoSearch.Nanoseconds()), true)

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
