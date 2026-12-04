package stats

import (
	"math"
	"sort"
)

// ConfidenceInterval represents a bounded binomial proportion estimate.
type ConfidenceInterval struct {
	Rate  float64 `json:"rate"`
	Lower float64 `json:"lower"`
	Upper float64 `json:"upper"`
	Z     float64 `json:"z"`
}

// WilsonInterval computes the exact Wilson score confidence interval for binomial proportions.
// Unlike Wald intervals, Wilson remains well-behaved near p=0 or p=1.
func WilsonInterval(successes, total int, z float64) ConfidenceInterval {
	if total <= 0 {
		return ConfidenceInterval{Z: z}
	}
	n := float64(total)
	p := float64(successes) / n
	z2 := z * z
	denom := 1.0 + z2/n
	center := (p + z2/(2.0*n)) / denom
	half := (z * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)) / denom
	lo := math.Max(0.0, center-half)
	hi := math.Min(1.0, center+half)
	return ConfidenceInterval{
		Rate:  p,
		Lower: lo,
		Upper: hi,
		Z:     z,
	}
}

// CalibrationBin summarizes predicted confidence vs empirical positive frequency for reliability diagrams.
type CalibrationBin struct {
	BinIndex       int     `json:"bin_index"`
	LowerBound     float64 `json:"lower_bound"`
	UpperBound     float64 `json:"upper_bound"`
	Count          int     `json:"count"`
	MeanConfidence float64 `json:"mean_confidence"`
	EmpiricalFreq  float64 `json:"empirical_freq"`
}

// CalibrationReport captures discriminative and calibration performance on out-of-sample data.
type CalibrationReport struct {
	SampleCount int              `json:"sample_count"`
	Positives   int              `json:"positives"`
	Precision   float64          `json:"precision"`
	Recall      float64          `json:"recall"`
	F1          float64          `json:"f1"`
	PRAUC       float64          `json:"pr_auc"`
	BrierScore  float64          `json:"brier_score"`
	ECE         float64          `json:"ece"`
	MCE         float64          `json:"mce"`
	Bins        []CalibrationBin `json:"bins"`
}

// EvaluateCalibration computes ECE, MCE, Brier score, Precision/Recall/F1 (at threshold), and PR-AUC.
func EvaluateCalibration(probs []float64, labels []bool, threshold float64, numBins int) CalibrationReport {
	n := len(probs)
	if n == 0 || len(labels) != n {
		return CalibrationReport{}
	}
	if numBins <= 0 {
		numBins = 10
	}

	bins := make([]CalibrationBin, numBins)
	binSumProb := make([]float64, numBins)
	binSumPos := make([]int, numBins)
	for i := 0; i < numBins; i++ {
		bins[i] = CalibrationBin{
			BinIndex:   i,
			LowerBound: float64(i) / float64(numBins),
			UpperBound: float64(i+1) / float64(numBins),
		}
	}

	var tp, fp, fn, positives int
	brierSum := 0.0
	type pair struct {
		p float64
		y bool
	}
	pairs := make([]pair, n)

	for i := 0; i < n; i++ {
		p := probs[i]
		if p < 0 {
			p = 0
		} else if p > 1 {
			p = 1
		}
		y := labels[i]
		pairs[i] = pair{p: p, y: y}
		yVal := 0.0
		if y {
			yVal = 1.0
			positives++
		}
		brierSum += (p - yVal) * (p - yVal)

		predPos := p >= threshold
		if predPos && y {
			tp++
		} else if predPos && !y {
			fp++
		} else if !predPos && y {
			fn++
		}

		bIdx := int(p * float64(numBins))
		if bIdx >= numBins {
			bIdx = numBins - 1
		}
		bins[bIdx].Count++
		binSumProb[bIdx] += p
		if y {
			binSumPos[bIdx]++
		}
	}

	ece := 0.0
	mce := 0.0
	for i := 0; i < numBins; i++ {
		c := bins[i].Count
		if c == 0 {
			continue
		}
		meanConf := binSumProb[i] / float64(c)
		empFreq := float64(binSumPos[i]) / float64(c)
		bins[i].MeanConfidence = meanConf
		bins[i].EmpiricalFreq = empFreq
		gap := math.Abs(empFreq - meanConf)
		ece += (float64(c) / float64(n)) * gap
		if gap > mce {
			mce = gap
		}
	}

	prec := safeDiv(float64(tp), float64(tp+fp))
	rec := safeDiv(float64(tp), float64(tp+fn))
	f1 := safeDiv(2*prec*rec, prec+rec)

	// Compute exact trapezoidal PR-AUC
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].p > pairs[j].p })
	prAUC := 0.0
	if positives > 0 {
		cumTP := 0
		cumFP := 0
		prevRec := 0.0
		prevPrec := 1.0
		for _, pr := range pairs {
			if pr.y {
				cumTP++
			} else {
				cumFP++
			}
			r := float64(cumTP) / float64(positives)
			p := float64(cumTP) / float64(cumTP+cumFP)
			prAUC += (r - prevRec) * (p + prevPrec) * 0.5
			prevRec = r
			prevPrec = p
		}
	}

	return CalibrationReport{
		SampleCount: n,
		Positives:   positives,
		Precision:   prec,
		Recall:      rec,
		F1:          f1,
		PRAUC:       prAUC,
		BrierScore:  brierSum / float64(n),
		ECE:         ece,
		MCE:         mce,
		Bins:        bins,
	}
}

func safeDiv(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}

// CUSUMStatus reports sequential drift detection for a single agent model version.
type CUSUMStatus struct {
	ModelVersion      string    `json:"model_version"`
	TotalObserved     int       `json:"total_observed"`
	ViolationCount    int       `json:"violation_count"`
	ObservedRate      float64   `json:"observed_rate"`
	MaxCUSUM          float64   `json:"max_cusum"`
	AlertTriggered    bool      `json:"alert_triggered"`
	TimeToDetectCalls int       `json:"time_to_detect_calls"` // 1-indexed call count when alert fired, 0 if none
	Trajectory        []float64 `json:"trajectory,omitempty"` // downsampled CUSUM trace for visualization
}

// CUSUMDetector implements a Binomial Log-Likelihood Ratio Sequential Change-Point Detector (Page 1954).
type CUSUMDetector struct {
	p0        float64
	p1        float64
	h         float64
	wPos      float64
	wNeg      float64
	s         float64
	maxS      float64
	count     int
	viols     int
	alerted   bool
	ttd       int
	model     string
	trace     []float64
	sampleGap int
}

// NewCUSUMDetector initializes a sequential Bernoulli CUSUM detector from H0: p0 vs H1: p1 with threshold h.
func NewCUSUMDetector(modelVersion string, p0, p1, thresholdH float64, expectedN int) *CUSUMDetector {
	wPos := math.Log(p1 / p0)
	wNeg := math.Log((1.0 - p1) / (1.0 - p0))
	gap := expectedN / 60
	if gap < 1 {
		gap = 1
	}
	return &CUSUMDetector{
		p0:        p0,
		p1:        p1,
		h:         thresholdH,
		wPos:      wPos,
		wNeg:      wNeg,
		model:     modelVersion,
		sampleGap: gap,
	}
}

// Observe updates the CUSUM statistic with a binary violation indicator.
func (d *CUSUMDetector) Observe(isViolation bool) {
	d.count++
	if isViolation {
		d.viols++
		d.s = math.Max(0, d.s+d.wPos)
	} else {
		d.s = math.Max(0, d.s+d.wNeg)
	}
	if d.s > d.maxS {
		d.maxS = d.s
	}
	if !d.alerted && d.s >= d.h {
		d.alerted = true
		d.ttd = d.count
	}
	if d.count%d.sampleGap == 0 {
		d.trace = append(d.trace, d.s)
	}
}

// Status returns the final sequential drift report.
func (d *CUSUMDetector) Status() CUSUMStatus {
	rate := 0.0
	if d.count > 0 {
		rate = float64(d.viols) / float64(d.count)
	}
	return CUSUMStatus{
		ModelVersion:      d.model,
		TotalObserved:     d.count,
		ViolationCount:    d.viols,
		ObservedRate:      rate,
		MaxCUSUM:          d.maxS,
		AlertTriggered:    d.alerted,
		TimeToDetectCalls: d.ttd,
		Trajectory:        d.trace,
	}
}

// LatencySummary reports distribution percentiles in microseconds.
type LatencySummary struct {
	Count    int     `json:"count"`
	MeanUs   float64 `json:"mean_us"`
	P50Us    float64 `json:"p50_us"`
	P95Us    float64 `json:"p95_us"`
	P99Us    float64 `json:"p99_us"`
	P999Us   float64 `json:"p999_us"`
	MaxUs    float64 `json:"max_us"`
}

// ComputeLatencyPercentiles sorts a copy of nanosecond timings and computes exact percentiles.
func ComputeLatencyPercentiles(latenciesNs []int64) LatencySummary {
	n := len(latenciesNs)
	if n == 0 {
		return LatencySummary{}
	}
	cp := make([]int64, n)
	copy(cp, latenciesNs)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })

	var sum int64
	for _, v := range cp {
		sum += v
	}
	pct := func(q float64) float64 {
		idx := int(math.Ceil(q*float64(n))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return float64(cp[idx]) / 1000.0
	}
	return LatencySummary{
		Count:  n,
		MeanUs: (float64(sum) / float64(n)) / 1000.0,
		P50Us:  pct(0.50),
		P95Us:  pct(0.95),
		P99Us:  pct(0.99),
		P999Us: pct(0.999),
		MaxUs:  float64(cp[n-1]) / 1000.0,
	}
}
