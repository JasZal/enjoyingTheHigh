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

package schemes

import (
	"fmt"
	"higher/enjoyingTheHigh/utils"
	"runtime"
	"sync"

	"math/big"

	"github.com/JasZal/gofe/data"
	"github.com/JasZal/gofe/innerprod/noisy"
	"github.com/JasZal/gofe/sample"
)

// HigherPartiallyParams includes public parameters for the Partially FH FE scheme for polynomials of degree d.
// numCLient: The number of clients that will be encrypting vectors.
// vecLen: The length of vectors to be encrypted.
// BoundR: The value by which the result is bounded.
// G: Generator of a cyclic group Z_P: G**(Q) = 1 (mod P).
// H: Generator of a cyclic group Z_P: H**(Q) = 1 (mod P).
// P: Modulus - we are operating in a cyclic group Z_P.
// Q : Multiplicative order of G and H.
// deg: Degree of the polynomial.
// Modulus: The modulus P of the underlying cyclic group Z_P.
// paramsFH, paramsSife, fh1Params, paramsOT: parameters of underlying FE building blocks
// fhbool: determines if this is has private coefficients or if it is completly public (== non function-hiding)
type HigherPartiallyParams struct {
	NumClients   int
	VecLen       int
	BoundR       *big.Int
	G            *big.Int
	H            *big.Int
	P            *big.Int
	Q            *big.Int
	deg          int
	Modulus      *big.Int //modulus p
	paramsFH     *HigherPartiallyParams
	paramsOT     *noisy.OTPRFParams
	paramsSife   *SIFHALSParams
	fh1Params    *FHALSParams
	fhbool       bool //check if this needs to be (partially) function hiding
	sequenceSets map[int]*utils.SequenceSet
}

// HigherPartially represents a partially function-hiding  one-time functional encryption scheme for polynomials of arbitrary degree.
type HigherPartially struct {
	Params *HigherPartiallyParams
}

// NewHigherPartially creates a new instance of the HigherPartially scheme with the given parameters.
func NewHigherPartially(vecLen, numClients, modulusLength, deg int, boundR *big.Int, fhbool bool) (*HigherPartially, error) {
	if deg == 1 {
		fh, err := NewFHALS(vecLen, numClients, modulusLength, boundR)
		if err != nil {
			return nil, err
		}
		return &HigherPartially{
			Params: &HigherPartiallyParams{
				NumClients: numClients,
				VecLen:     vecLen,
				BoundR:     boundR,
				G:          fh.Params.G,
				H:          fh.Params.H,
				P:          fh.Params.P,
				Q:          fh.Params.Q,
				deg:        deg,
				fh1Params:  fh.Params,
				fhbool:     fhbool,
			},
		}, nil
	}

	//NewHigherPartially Deg. D-1
	fhmife, err := NewHigherPartially(vecLen, numClients, modulusLength, deg-1, boundR, true)
	if err != nil {
		return nil, err
	}

	//Zeta Values
	otmife := noisy.NewOTPRFModPrime(numClients, vecLen, fhmife.Params.Q, true)

	var siFe *SIFHALS
	//FH Single-Input
	if fhbool == true {
		siFe, err = NewSIFHALS(modulusLength, boundR)
		if err != nil {
			return nil, err
		}
	}

	sets := make(map[int]*utils.SequenceSet)
	//create sorted Sequence Sets once ([n]x[m])^d_<= for all d = 1..deg
	for d := 1; d <= deg; d++ {
		sets[d] = utils.NewSequenceSet(numClients, vecLen, d)

	}

	if fhbool == true {
		params := &HigherPartiallyParams{NumClients: numClients,
			VecLen: vecLen, BoundR: boundR, paramsOT: otmife.Params, paramsFH: fhmife.Params, paramsSife: siFe.Params,
			Modulus: fhmife.Params.Q, deg: deg, sequenceSets: sets, Q: fhmife.Params.Q, P: fhmife.Params.P, G: fhmife.Params.G, fhbool: fhbool}
		return &HigherPartially{Params: params}, nil
	} else {

		params := &HigherPartiallyParams{NumClients: numClients,
			VecLen: vecLen, BoundR: boundR, paramsOT: otmife.Params, paramsFH: fhmife.Params, paramsSife: nil,
			Modulus: fhmife.Params.Q, deg: deg, sequenceSets: sets, Q: fhmife.Params.Q, P: fhmife.Params.P, G: fhmife.Params.G, fhbool: fhbool}
		return &HigherPartially{Params: params}, nil

	}
}

// NewHigherPartiallyFromParams takes configuration parameters of an existing
// HigherPartially scheme instance, and reconstructs the scheme with same configuration
// parameters. It returns a new HigherPartially instance.
func NewHigherPartiallyFromParams(params *HigherPartiallyParams) *HigherPartially {
	return &HigherPartially{
		Params: params,
	}
}

// HigherPartiallySecKey is a secret key for HigherPartially scheme.
type HigherPartiallySecKey struct {
	fhMSK   *HigherPartiallySecKey
	otMSK   [][]byte
	sifeMSK [][]*SIFHALSSecKey
	fh1MSK  *FHALSSecKey
}

// HigherPartiallyEncKey is a encryption key for HigherPartially scheme.
type HigherPartiallyEncKey struct {
	fhEK   *HigherPartiallyEncKey
	sifeEK []*SIFHALSEncKey
	otEK   []byte
	fh1EK  *FHALSEncKey
}

// HigherPartiallyCT is a ciphertext of the HigherPartially scheme.
type HigherPartiallyCT struct {
	ct1   data.Vector
	ct2   *HigherPartiallyCT
	ct3   []*SIFHALSCT
	fh1ct *FHALSCT
}

// HigherPartiallyDK is a decryption key of the HigherPartially scheme.
type HigherPartiallyDK struct {
	coeff      map[string]*big.Int
	fhDecKey   *HigherPartiallyDK
	sifeDecKey map[string]*SIFHALSDK
	fh1DecKey  *FHALSDK
}

// GenerateMasterKeys generates a master secret key and master
// public key for the scheme. It returns an error in case master keys
// could not be generated.
func (f *HigherPartially) GenerateMasterKeys() (*HigherPartiallySecKey, []*HigherPartiallyEncKey, error) {
	if f.Params.deg == 1 {
		fh1 := NewFHALSFromParams(f.Params.fh1Params)
		msk, ek, err := fh1.GenerateMasterKeys()
		if err != nil {
			return nil, nil, err
		}
		ekeys := make([]*HigherPartiallyEncKey, f.Params.NumClients)
		for i := 0; i < len(ekeys); i++ {
			ekeys[i] = &HigherPartiallyEncKey{fh1EK: ek[i]}

		}
		return &HigherPartiallySecKey{fh1MSK: msk}, ekeys, nil
	}

	//generate keys from underlying building blocks if deg > 1

	//OTP:
	//zeta values
	otmife := noisy.NewOTPRFFromParams(f.Params.paramsOT)
	otMSK := otmife.GenerateKeys()

	//FH Scheme:
	fhmife := NewHigherPartiallyFromParams(f.Params.paramsFH)
	fhMSK, fhEncKeys, err := fhmife.GenerateMasterKeys()

	if err != nil {
		return nil, nil, err
	}

	var wg sync.WaitGroup
	var wgJ sync.WaitGroup

	//fh part
	var siFeMSK [][]*SIFHALSSecKey
	var siFeEK [][]*SIFHALSEncKey
	if f.Params.fhbool == true {
		sife := NewSIFHALSFromParams(f.Params.paramsSife)
		siFeMSK = make([][]*SIFHALSSecKey, f.Params.NumClients)
		siFeEK = make([][]*SIFHALSEncKey, f.Params.NumClients)

		for i := 0; i < f.Params.NumClients; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				siFeMSK[i] = make([]*SIFHALSSecKey, f.Params.VecLen)
				siFeEK[i] = make([]*SIFHALSEncKey, f.Params.VecLen)
				for j := 0; j < f.Params.VecLen; j++ {
					wgJ.Add(1)
					go func(j int) {
						defer wgJ.Done()
						siFeMSK[i][j], siFeEK[i][j], _ = sife.GenerateMasterKeys()
						// if err != nil {
						// 	return nil, nil, err
						// }
					}(j)
				}
				wgJ.Wait()
			}(i)
		}
		wg.Wait()
	}

	//master secret key
	seckeys := HigherPartiallySecKey{fhMSK: fhMSK, otMSK: otMSK, sifeMSK: siFeMSK}

	//encryption keys
	enckeys := make([]*HigherPartiallyEncKey, f.Params.NumClients)

	for i := 0; i < f.Params.NumClients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if f.Params.fhbool == false {
				enckeys[i] = &HigherPartiallyEncKey{fhEK: fhEncKeys[i], otEK: otMSK[i]}
			} else {
				enckeys[i] = &HigherPartiallyEncKey{fhEK: fhEncKeys[i], otEK: otMSK[i], sifeEK: siFeEK[i]}
			}
		}(i)
	}
	wg.Wait()

	return &seckeys, enckeys, nil

}

// Encrypt takes an encryption key and input vector x, and returns the
// ciphertext. If encryption failed, error is returned.
func (f *HigherPartially) Encrypt(ek *HigherPartiallyEncKey, x data.Vector) (*HigherPartiallyCT, error) {
	if f.Params.deg == 1 {
		fh1 := NewFHALSFromParams(f.Params.fh1Params)
		ct, err := fh1.Encrypt(ek.fh1EK, x)
		if err != nil {
			return nil, err
		}
		return &HigherPartiallyCT{fh1ct: ct}, nil
	}

	//if deg > 1
	// build ot.ct_i
	//one-time pad enc
	otmife := noisy.NewOTPRFFromParams(f.Params.paramsOT)
	ct1, err := otmife.Encrypt(x, make([]byte, 16), ek.otEK)

	if err != nil {
		return nil, err
	}

	//fh mife scheme
	fhmife := NewHigherPartiallyFromParams(f.Params.paramsFH)
	ct2, err := fhmife.Encrypt(ek.fhEK, x)
	if err != nil {
		return nil, err
	}

	//fh part sife
	var ct3 []*SIFHALSCT
	if f.Params.fhbool == true {
		sife := NewSIFHALSFromParams(f.Params.paramsSife)
		ct3 = make([]*SIFHALSCT, f.Params.VecLen)

		var wg sync.WaitGroup

		for j := 0; j < f.Params.VecLen; j++ {
			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				ct3[j], err = sife.Encrypt(ek.sifeEK[j], x[j])
				// if err != nil {
				// 	return nil, err
				// }
			}(j)
		}
		wg.Wait()
	}

	return &HigherPartiallyCT{ct1: ct1, ct2: ct2, ct3: ct3}, nil
}

// KeyGen generates a decryption key for a function associated with a coefficient map and a constant value nu, with the provided master secret key.
// It returns either the decytption key or an error.
func (f *HigherPartially) KeyGen(msk *HigherPartiallySecKey, coeffPub, coeffPriv map[string]*big.Int, nu *big.Int) (*HigherPartiallyDK, error) {
	if f.Params.deg == 1 {

		fh1 := NewFHALSFromParams(f.Params.fh1Params)
		dk, err := fh1.KeyGenCoeffMap(msk.fh1MSK, utils.AddMaps(coeffPub, coeffPriv), nu)
		if err != nil {
			return nil, err
		}
		return &HigherPartiallyDK{fh1DecKey: dk}, nil
	}

	dkCoeffTildeD := make(map[string]*big.Int) //\tilde{c_I}, coefficients of degree D
	var err error

	//build blocks if deg > 1

	rand := make(map[string][]*big.Int) //holds alpha and theta values
	sifeDK := make(map[string]*SIFHALSDK)

	if f.Params.fhbool == true {
		setDPriv := f.Params.sequenceSets[f.Params.deg].Intersec(coeffPriv)
		sampler := sample.NewUniformRange(big.NewInt(2), f.Params.Q)
		sife := NewSIFHALSFromParams(f.Params.paramsSife)

		// compute randomness parallelized
		var mu sync.Mutex
		var wg sync.WaitGroup
		errChan := make(chan error, setDPriv.Len())

		numWorkers := runtime.NumCPU()
		jobs := make(chan int, numWorkers)

		// start workers
		for w := 0; w < numWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					seqI := setDPriv.Get(i)
					alpha, _ := sampler.Sample()
					theta, _ := sampler.Sample()

					dk, err := sife.KeyGen(msk.sifeMSK[seqI[0].I-1][seqI[0].J-1],
						new(big.Int).Mod(new(big.Int).Neg(alpha), f.Params.Modulus), theta)
					if err != nil {
						errChan <- err
						continue
					}

					coeff := new(big.Int).Mod(
						new(big.Int).Add(coeffPriv[seqI.Key()], alpha),
						f.Params.Modulus)

					mu.Lock()
					rand[seqI.Key()] = []*big.Int{alpha, theta}
					sifeDK[seqI.Key()] = dk
					dkCoeffTildeD[seqI.Key()] = coeff
					mu.Unlock()
				}
			}()
		}

		for i := 0; i < setDPriv.Len(); i++ {
			jobs <- i
		}

		close(jobs)
		wg.Wait()
		close(errChan)

		// Error handling
		for err := range errChan {
			if err != nil {
				return nil, err
			}
		}
	}

	//construct public coefficients dkCoeffTildeD
	var wg sync.WaitGroup
	setDPub := f.Params.sequenceSets[f.Params.deg].Intersec(coeffPub)
	for i := 0; i < setDPub.Len(); i++ {
		//wg.Add(1)
		//go func(i int) {
		//defer wg.Done()
		seqI := setDPub.Get(i)
		dkCoeffTildeD[seqI.Key()] = new(big.Int).Set(coeffPub[seqI.Key()])
		//}(i)
	}
	//	wg.Wait()

	//exract zeta values
	zeta := data.NewConstantMatrix(f.Params.NumClients, f.Params.VecLen, big.NewInt(0))
	otmife := noisy.NewOTPRFFromParams(f.Params.paramsOT)

	for i := 0; i < f.Params.NumClients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			zeta[i], _ = otmife.ReturnZeta(make([]byte, 16), msk.otMSK[i])
		}(i)
	}
	wg.Wait()

	// build coefficients for fh mife scheme of deg D-1 (parallized)
	fhCoeffPub, fhCoeffPriv := make(map[string]*big.Int), make(map[string]*big.Int)
	coeffFull := utils.AddMaps(coeffPriv, coeffPub)

	for d := 1; d < f.Params.deg; d++ {
		setd := f.Params.sequenceSets[d]

		var mu sync.Mutex
		var wg sync.WaitGroup

		numWorkers := runtime.NumCPU()
		jobs := make(chan int, numWorkers)

		for w := 0; w < numWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				localFHCoeffPub := make(map[string]*big.Int)
				localFHCoeffPriv := make(map[string]*big.Int)
				binomialCache := make(map[string]int64)

				for i := range jobs {
					seqI := setd.Get(i)
					sum := big.NewInt(0)

					//-cI
					if coeffFull[seqI.Key()] != nil {
						// - c_I mod q
						sum.Neg(coeffFull[seqI.Key()])
						sum.Mod(sum, f.Params.Modulus)
					}

					//first part of sum, (not FH))
					//sum c(I+J)*prod zetaK
					setJ := f.Params.sequenceSets[f.Params.deg-d]
					for j := 0; j < setJ.Len(); j++ {
						seqJ := setJ.Get(j)
						mergedIJ := utils.MergeSequences(seqI, seqJ)

						//check if c_I+J != 0
						if coeffFull[mergedIJ.Key()] != nil {
							//compute occurence of element
							prodC := big.NewInt(1)
							current := utils.Pair{-1, -1}
							for _, l := range mergedIJ {
								if current.Comp(l) != 0 {
									// Cache binomial berechnung
									cacheKey := fmt.Sprintf("%d,%d,%v", mergedIJ.Count(l), seqI.Count(l), l)
									var binom int64
									if val, ok := binomialCache[cacheKey]; ok {
										binom = val
									} else {
										binom = int64(utils.Binomial(int64(mergedIJ.Count(l)), int64(seqI.Count(l))))
										binomialCache[cacheKey] = binom
									}
									prodC.Mul(prodC, big.NewInt(binom))
								}
								current = l
							}

							//compute product of zeta multiplied to c_I+J * prodC
							prodZ := new(big.Int).Mul(coeffFull[mergedIJ.Key()], prodC)
							for _, k := range seqJ {
								prodZ.Mul(prodZ, zeta[k.I-1][k.J-1])
							}
							prodZ.Mod(prodZ, f.Params.Modulus)

							sum.Add(sum, prodZ)
							sum.Mod(sum, f.Params.Modulus)
						}
					}

					//second part of sum, FH part -- only if fhbool == true
					//(alpha_K(I+J)*zeta_K + theta_K(I+J))*Prod counts... *prod zetaJ
					sumFH := big.NewInt(0)

					if f.Params.fhbool == true {
						setJ = f.Params.sequenceSets[f.Params.deg-d-1]
						setK := f.Params.sequenceSets[1]

						var mergedIJ utils.Sequence
						var prod *big.Int

						//check default if setJ is empty set, then prod = 1
						for j := -1; j < setJ.Len(); j++ {

							if j == -1 && setJ.Len() == 0 {
								mergedIJ = seqI
								prod = big.NewInt(1)

							} else if j == -1 {
								continue

							} else {
								prod = big.NewInt(1)
								seqJ := setJ.Get(j)
								mergedIJ = utils.MergeSequences(seqI, seqJ)

								//compute count/occurence of element
								current := utils.Pair{-1, -1}
								for _, l := range mergedIJ {
									if current.Comp(l) != 0 {
										// Cache binomial berechnung
										cacheKey := fmt.Sprintf("%d,%d,%v", mergedIJ.Count(l), seqI.Count(l), l)
										var binom int64
										if val, ok := binomialCache[cacheKey]; ok {
											binom = val
										} else {
											binom = int64(utils.Binomial(int64(mergedIJ.Count(l)), int64(seqI.Count(l))))
											binomialCache[cacheKey] = binom
										}
										prod.Mul(prod, big.NewInt(binom))
										prod.Mod(prod, f.Params.Modulus)
									}
									current = l
								}

								//compute Prod zeta_J
								prodZ := big.NewInt(1)
								for _, indx := range seqJ {
									prodZ.Mul(prodZ, zeta[indx.I-1][indx.J-1])
								}

								prod.Mul(prod, prodZ)
								prod.Mod(prod, f.Params.Modulus)
							}

							for k := 0; k < setK.Len(); k++ {
								pairK := setK.Get(k)[0]
								//check if K <= I+J(1)
								if pairK.Comp(mergedIJ[0]) < 1 {
									mergedKIJ := utils.MergeSequences(setK.Get(k), mergedIJ)
									if coeffPriv[mergedKIJ.Key()] != nil {
										// rand[x][0] = alpha_x, rand[x][1] = theta_x
										temp1 := new(big.Int).Add(rand[mergedKIJ.Key()][1], new(big.Int).Mul(rand[mergedKIJ.Key()][0], zeta[pairK.I-1][pairK.J-1]))
										temp1.Mul(temp1, prod)
										temp1.Mod(temp1, f.Params.Modulus)
										sumFH.Add(sumFH, temp1)
										sumFH.Mod(sumFH, f.Params.Modulus)
									}
								} else {
									break //if pairK > mergedIJ[0], then it will be always bigger for all other j's, because they are sorted lexicographically
								}
							}
						}
					}

					sum.Add(sum, sumFH)
					sum.Mod(sum, f.Params.Modulus)

					//compute fh coefficients for deg D-1
					setJ = f.Params.sequenceSets[f.Params.deg-d]
					pubBool := true
					for j := 0; j < setJ.Len(); j++ {
						seqJ := setJ.Get(j)

						mergedIJ := utils.MergeSequences(seqI, seqJ)

						//check if merged element is public (== does not exist in private set) and if it is 0 (where not beeing esplicitly in pub means zero)
						if (coeffPriv != nil && coeffPriv[mergedIJ.Key()] != nil) || (coeffFull[mergedIJ.Key()] != nil && coeffFull[mergedIJ.Key()].Sign() != 0) {
							pubBool = false
							break
						}
					}

					if pubBool { //I is pub
						localFHCoeffPub[seqI.Key()] = new(big.Int).Set(sum)
					} else {
						localFHCoeffPriv[seqI.Key()] = new(big.Int).Set(sum)
					}
				}

				mu.Lock()
				for k, v := range localFHCoeffPub {
					fhCoeffPub[k] = v
				}
				for k, v := range localFHCoeffPriv {
					fhCoeffPriv[k] = v
				}
				mu.Unlock()
			}()
		}

		for i := 0; i < setd.Len(); i++ {
			jobs <- i
		}

		close(jobs)
		wg.Wait()
	}

	// c^0
	// assume constant c^0 already encoded in noise nu!
	//parllelized
	sumc0 := new(big.Int).Neg(nu)
	sumc0.Mod(sumc0, f.Params.Modulus)
	setD := f.Params.sequenceSets[f.Params.deg]

	// -c0 -v mod q
	// first part of sum, same as not FH
	for i := 0; i < setD.Len(); i++ {
		seqI := setD.Get(i)
		//check if c_I != 0
		if coeffFull[seqI.Key()] != nil {
			//compute product
			prod := new(big.Int).Set(coeffFull[seqI.Key()])

			for _, k := range seqI {
				prod.Mul(prod, zeta[k.I-1][k.J-1])
			}
			prod.Mod(prod, f.Params.Modulus)

			sumc0.Add(sumc0, prod)
			sumc0.Mod(sumc0, f.Params.Modulus)
		}
	}

	// second part of sum FH part -- only if FHbool == true
	sumFH := big.NewInt(0)
	if f.Params.fhbool == true {
		setJ := f.Params.sequenceSets[f.Params.deg-1]

		var wg sync.WaitGroup
		numWorkers := runtime.NumCPU()
		jobs := make(chan int, numWorkers)

		// Channel für Worker-Results
		resultsChan := make(chan *big.Int, numWorkers)

		for w := 0; w < numWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				workerSum := big.NewInt(0)

				for j := range jobs {
					seqJ := setJ.Get(j)

					setK := f.Params.sequenceSets[1]
					//compute product of zeta_J
					prodZ := big.NewInt(1)
					for _, indx := range seqJ {
						prodZ.Mul(prodZ, zeta[indx.I-1][indx.J-1])
					}
					prodZ.Mod(prodZ, f.Params.Modulus)

					for k := 0; k < setK.Len(); k++ {
						pairK := setK.Get(k)[0]
						tempSum := big.NewInt(0)
						//check if K <= J(1)
						if pairK.Comp(seqJ[0]) < 1 {
							mergedKJ := utils.MergeSequences(setK.Get(k), seqJ)
							if coeffPriv[mergedKJ.Key()] != nil {
								//rand[mergedKJ][0] = alphaK+J
								temp1 := new(big.Int).Add(rand[mergedKJ.Key()][1], new(big.Int).Mul(zeta[pairK.I-1][pairK.J-1], rand[mergedKJ.Key()][0]))
								tempSum.Add(tempSum, temp1)
								tempSum.Mod(tempSum, f.Params.Modulus)
							}
						} else {
							break
						}
						workerSum.Add(workerSum, new(big.Int).Mul(tempSum, prodZ))
						workerSum.Mod(workerSum, f.Params.Modulus)
					}
				}

				resultsChan <- workerSum
			}()
		}

		for j := 0; j < setJ.Len(); j++ {
			jobs <- j
		}

		close(jobs)
		wg.Wait()
		close(resultsChan)

		// Sammle Results ohne Locks
		for workerSum := range resultsChan {
			sumFH.Add(sumFH, workerSum)
			sumFH.Mod(sumFH, f.Params.Modulus)
		}
	}

	sumc0.Add(sumc0, sumFH)
	sumc0.Mod(sumc0, f.Params.Modulus)

	// make key for FH MIFE
	fhmife := NewHigherPartiallyFromParams(f.Params.paramsFH)

	//c0 is encoded in constant value of fhCoeff
	fhdk, err := fhmife.KeyGen(msk.fhMSK, fhCoeffPub, fhCoeffPriv, sumc0)
	if err != nil {
		return nil, err
	}

	return &HigherPartiallyDK{coeff: dkCoeffTildeD, fhDecKey: fhdk, sifeDecKey: sifeDK}, nil

}

// Decrypt accepts the encrypted vector, functional encryption key, and
// a plaintext vector y. It returns the inner product of x and y.
// If decryption failed, error is returned.
func (f *HigherPartially) DecryptWOSearch(ciphers []*HigherPartiallyCT, dk *HigherPartiallyDK) *big.Int {
	if f.Params.deg == 1 {
		fh1 := NewFHALSFromParams(f.Params.fh1Params)
		cts := make([]*FHALSCT, f.Params.NumClients)
		for i := 0; i < len(cts); i++ {
			cts[i] = ciphers[i].fh1ct
		}
		res := fh1.DecryptWOSearch(cts, dk.fh1DecKey)
		return res
	}

	//parallelized
	sumRI := big.NewInt(1)

	// for private coefficients
	// sife encryption to remove randomness
	sife := NewSIFHALSFromParams(f.Params.paramsSife)
	setD := f.Params.sequenceSets[f.Params.deg]

	var wg sync.WaitGroup
	numWorkers := runtime.NumCPU()
	jobs := make(chan int, numWorkers)

	// Channel for results
	resultsChan := make(chan *big.Int, setD.Len())

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			for i := range jobs {
				seqI := setD.Get(i)

				//check first, if sife key exists at all or for this sequence, if not, then it is public and we can skip it
				if dk.sifeDecKey != nil && dk.sifeDecKey[seqI.Key()] != nil {
					rHat := sife.DecryptWOSearch(ciphers[seqI[0].I-1].ct3[seqI[0].J-1], dk.sifeDecKey[seqI.Key()])

					//compute prod ct1_I without the first I value.
					prodCT := big.NewInt(1)
					//starting by 1
					for j := 1; j < len(seqI); j++ {
						prodCT.Mul(prodCT, ciphers[seqI[j].I-1].ct1[seqI[j].J-1])
						prodCT.Mod(prodCT, f.Params.Modulus)
					}

					//compute ct1_I[0]*~c_I
					tempCT := ciphers[seqI[0].I-1].ct1[seqI[0].J-1]

					tempCT = new(big.Int).Mul(tempCT, dk.coeff[seqI.Key()])
					tempCT.Mod(tempCT, f.Params.Modulus)

					//convert to fh structure
					tempCTGroup := utils.ModExp(f.Params.paramsFH.G, tempCT, f.Params.paramsFH.P)

					//multiply with rHat == adding components
					tempR1Group := new(big.Int).Mod(new(big.Int).Mul(tempCTGroup, rHat), f.Params.paramsFH.P)

					// multiplication with prodCT ==> exponentiation in group
					temprI := utils.ModExp(tempR1Group, prodCT, f.Params.paramsFH.P)

					resultsChan <- temprI

				} else {
					//for all public values
					if dk.coeff[seqI.Key()] != nil {
						//compute prod ct1_J
						prodCT := dk.coeff[seqI.Key()]

						for j := 0; j < len(seqI); j++ {
							prodCT.Mul(prodCT, ciphers[seqI[j].I-1].ct1[seqI[j].J-1])
							prodCT.Mod(prodCT, f.Params.Modulus)
						}

						//convert to fh structure
						ProdCTGroup := utils.ModExp(f.Params.paramsFH.G, prodCT, f.Params.paramsFH.P)

						resultsChan <- ProdCTGroup
					}
				}
			}
		}()
	}

	go func() {
		for i := 0; i < setD.Len(); i++ {
			jobs <- i
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// multiply all results
	for temprI := range resultsChan {
		if temprI != nil {
			sumRI.Mul(sumRI, temprI)
			sumRI.Mod(sumRI, f.Params.paramsFH.P)
		}
	}

	//decrypt fhmife (r2)
	fhmife := NewHigherPartiallyFromParams(f.Params.paramsFH)
	//generate slices of ciphertexts
	fhCTs := make([]*HigherPartiallyCT, f.Params.NumClients)

	for i := 0; i < f.Params.NumClients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			fhCTs[i] = ciphers[i].ct2
		}(i)
	}
	wg.Wait()
	r2 := fhmife.DecryptWOSearch(fhCTs, dk.fhDecKey)

	//compute final result r
	denomInv := new(big.Int).ModInverse(r2, f.Params.paramsFH.P)
	r := new(big.Int).Mod(new(big.Int).Mul(sumRI, denomInv), f.Params.paramsFH.P)

	return r
}

// Decrypt accepts the encrypted vector, functional encryption key, and
// a plaintext vector y. It returns the inner product of x and y.
// If decryption failed, error is returned.
func (f *HigherPartially) Decrypt(ciphers []*HigherPartiallyCT, dk *HigherPartiallyDK) (*big.Int, error) {

	prod := f.DecryptWOSearch(ciphers, dk)

	calc, err := utils.NewCalc().InZp(f.Params.P, f.Params.Q)
	if err != nil {
		return nil, err
	}
	calc = calc.WithNeg()

	res, err := calc.WithBound(f.Params.BoundR).BabyStepGiantStep(prod, f.Params.G)
	if err != nil {
		return nil, err
	}
	return res, nil
}
