package sidecar_test

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/scrubcorpus"
)

func init() {
	sidecar.LoadRedactCorpusForTest = func() (*sidecar.RedactCorpusForTest, error) {
		read, err := scrubcorpus.Load()
		if err != nil {
			return nil, err
		}
		corpus := &sidecar.RedactCorpusForTest{FalsePositiveCap: read.FalsePositiveCap, Negatives: read.Negatives, Expand: scrubcorpus.Expand, Forms: scrubcorpus.Forms}
		for _, specimen := range read.Positives {
			corpus.Positives = append(corpus.Positives, sidecar.RedactSpecimenForTest(specimen))
		}
		return corpus, nil
	}
}
